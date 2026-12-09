package com.vilk.codearts2api;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 前台保活服务：在 App 私有 filesDir 下启动内嵌的 Go 网关可执行库，
 * 维护常驻通知、排空子进程输出并轮询 /health 上报就绪状态。
 */
public class GatewayService extends Service {
    private static final String TAG = "CodeArts2API";

    public static final String LISTEN_ADDR = "127.0.0.1:8888";
    public static final String BASE_URL = "http://" + LISTEN_ADDR;
    public static final String HEALTH_URL = BASE_URL + "/health";

    public static final String ACTION_START = "com.vilk.codearts2api.action.START";
    public static final String ACTION_STOP = "com.vilk.codearts2api.action.STOP";
    public static final String ACTION_STATE_CHANGED = "com.vilk.codearts2api.action.STATE_CHANGED";
    public static final String EXTRA_STATE = "state";
    public static final String EXTRA_ERROR = "error";

    public static final String STATE_STOPPED = "stopped";
    public static final String STATE_STARTING = "starting";
    public static final String STATE_RUNNING = "running";
    public static final String STATE_ERROR = "error";

    private static final String CHANNEL_ID = "codearts2api_gateway";
    private static final int NOTIFICATION_ID = 1001;

    private static volatile String sState = STATE_STOPPED;
    private static volatile String sLastError = "";

    private final Object procLock = new Object();
    private Process gatewayProc;
    private volatile boolean stopping = false;

    public static String getCurrentState() {
        return sState;
    }

    public static String getLastError() {
        return sLastError;
    }

    public static void startGateway(Context ctx) {
        Intent intent = new Intent(ctx, GatewayService.class);
        intent.setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(intent);
        } else {
            ctx.startService(intent);
        }
    }

    public static void stopGateway(Context ctx) {
        Intent intent = new Intent(ctx, GatewayService.class);
        intent.setAction(ACTION_STOP);
        ctx.startService(intent);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ensureNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            shutdownAndStop();
            return START_NOT_STICKY;
        }

        promoteToForeground("CodeArts2API 启动中 · " + LISTEN_ADDR, "正在拉起本地多协议 AI 网关…");
        startProcessIfNeeded();
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void onDestroy() {
        terminateProcess();
        updateState(STATE_STOPPED, "");
        super.onDestroy();
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "CodeArts2API 网关保活",
                NotificationManager.IMPORTANCE_LOW
        );
        ch.setDescription("保持本地 AI 反代网关在后台稳定运行");
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }

    private Notification buildNotification(String title, String text) {
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            piFlags |= PendingIntent.FLAG_IMMUTABLE;
        }

        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentPi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Intent stopIntent = new Intent(this, GatewayService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        return builder
                .setSmallIcon(R.drawable.ic_notif)
                .setContentTitle(title)
                .setContentText(text)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(contentPi)
                .addAction(new Notification.Action.Builder(
                        android.R.drawable.ic_menu_close_clear_cancel,
                        "停止服务",
                        stopPi
                ).build())
                .build();
    }

    private void promoteToForeground(String title, String text) {
        Notification notif = buildNotification(title, text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notif);
        }
    }

    private void updateNotification(String title, String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(title, text));
        }
    }

    private void startProcessIfNeeded() {
        synchronized (procLock) {
            if (gatewayProc != null && gatewayProc.isAlive()) {
                if (STATE_RUNNING.equals(sState)) {
                    broadcastState();
                    return;
                }
            }
            stopping = false;
        }

        updateState(STATE_STARTING, "");

        Thread starter = new Thread(() -> {
            try {
                File workDir = getFilesDir();
                if (!workDir.exists()) {
                    workDir.mkdirs();
                }
                File configFile = new File(workDir, "config.json");
                File binary = new File(getApplicationInfo().nativeLibraryDir, "libcodearts2api.so");
                if (!binary.exists() || !binary.canExecute()) {
                    String msg = "未找到可执行网关核心: " + binary.getAbsolutePath();
                    Log.e(TAG, msg);
                    updateState(STATE_ERROR, msg);
                    stopSelf();
                    return;
                }

                List<String> cmd = new ArrayList<>();
                cmd.add(binary.getAbsolutePath());
                cmd.add("-config");
                cmd.add(configFile.getAbsolutePath());
                cmd.add("-listen");
                cmd.add(LISTEN_ADDR);

                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(workDir);
                Map<String, String> env = pb.environment();
                env.put("HOME", workDir.getAbsolutePath());
                env.put("TMPDIR", getCacheDir().getAbsolutePath());
                String dnsList = collectActiveDnsServers();
                if (!dnsList.isEmpty()) {
                    env.put("CODEARTS_ANDROID_DNS", dnsList);
                }

                Process proc;
                synchronized (procLock) {
                    if (stopping) {
                        return;
                    }
                    if (gatewayProc != null && gatewayProc.isAlive()) {
                        return;
                    }
                    proc = pb.start();
                    gatewayProc = proc;
                }

                startStreamDrain(proc.getInputStream(), "stdout");
                startStreamDrain(proc.getErrorStream(), "stderr");
                watchProcessExit(proc);
                pollUntilReady(proc);
            } catch (Throwable t) {
                Log.e(TAG, "Failed to start gateway process", t);
                updateState(STATE_ERROR, "网关启动异常: " + t.getMessage());
                shutdownAndStop();
            }
        }, "gateway-starter");
        starter.setDaemon(true);
        starter.start();
    }

    private String collectActiveDnsServers() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return "";
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return "";
            }
            LinkProperties lp = cm.getLinkProperties(active);
            if (lp == null) {
                return "";
            }
            List<InetAddress> servers = lp.getDnsServers();
            if (servers == null || servers.isEmpty()) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (InetAddress addr : servers) {
                String host = addr.getHostAddress();
                if (host == null || host.isEmpty()) {
                    continue;
                }
                if (sb.length() > 0) {
                    sb.append(',');
                }
                sb.append(host);
            }
            return sb.toString();
        } catch (Throwable t) {
            Log.w(TAG, "Unable to inspect system DNS servers: " + t.getMessage());
            return "";
        }
    }

    private void startStreamDrain(final InputStream in, final String tag) {
        Thread t = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if ("stderr".equals(tag)) {
                        Log.w(TAG, "[core/err] " + line);
                    } else {
                        Log.d(TAG, "[core] " + line);
                    }
                }
            } catch (Throwable ignored) {
                // 进程退出时关闭管道属正常现象
            }
        }, "gateway-drain-" + tag);
        t.setDaemon(true);
        t.start();
    }

    private void watchProcessExit(final Process proc) {
        Thread watcher = new Thread(() -> {
            try {
                int code = proc.waitFor();
                synchronized (procLock) {
                    if (gatewayProc == proc) {
                        gatewayProc = null;
                    }
                }
                if (!stopping) {
                    Log.w(TAG, "Gateway process exited unexpectedly with code=" + code);
                    updateState(STATE_ERROR, "网关进程异常退出 (exit=" + code + ")");
                    stopForegroundCompat();
                    stopSelf();
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }, "gateway-watcher");
        watcher.setDaemon(true);
        watcher.start();
    }

    private void pollUntilReady(final Process proc) {
        long deadline = System.currentTimeMillis() + 15000L;
        while (!stopping && proc.isAlive() && System.currentTimeMillis() < deadline) {
            if (checkHealth()) {
                updateState(STATE_RUNNING, "");
                updateNotification("CodeArts2API 运行中 · " + LISTEN_ADDR, "本地网关已就绪 · 点击进入控制台");
                return;
            }
            try {
                Thread.sleep(250L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        if (!stopping && proc.isAlive()) {
            // 超时但进程仍在运行，仍尝试交由 WebView 加载并提示
            updateState(STATE_RUNNING, "");
            updateNotification("CodeArts2API 运行中 · " + LISTEN_ADDR, "点击进入控制台查看状态");
        }
    }

    private boolean checkHealth() {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(HEALTH_URL);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(1000);
            conn.setReadTimeout(1000);
            conn.setUseCaches(false);
            return conn.getResponseCode() == 200;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private void shutdownAndStop() {
        stopping = true;
        terminateProcess();
        updateState(STATE_STOPPED, "");
        stopForegroundCompat();
        stopSelf();
    }

    private void stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
    }

    private void terminateProcess() {
        Process p;
        synchronized (procLock) {
            p = gatewayProc;
            gatewayProc = null;
        }
        if (p == null) {
            return;
        }
        try {
            p.destroy();
            long end = System.currentTimeMillis() + 1500L;
            while (p.isAlive() && System.currentTimeMillis() < end) {
                Thread.sleep(80L);
            }
            if (p.isAlive()) {
                p.destroyForcibly();
            }
        } catch (Throwable ignored) {
        }
    }

    private void updateState(String nextState, String errMsg) {
        sState = nextState;
        sLastError = errMsg != null ? errMsg : "";
        broadcastState();
    }

    private void broadcastState() {
        Intent intent = new Intent(ACTION_STATE_CHANGED);
        intent.setPackage(getPackageName());
        intent.putExtra(EXTRA_STATE, sState);
        intent.putExtra(EXTRA_ERROR, sLastError);
        sendBroadcast(intent);
    }
}
