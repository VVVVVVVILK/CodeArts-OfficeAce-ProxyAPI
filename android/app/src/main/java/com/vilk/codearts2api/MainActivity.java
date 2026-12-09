package com.vilk.codearts2api;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Message;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/**
 * 主界面：顶部精简原生控制条 + 全屏 WebView 加载内嵌控制台，
 * 注入 CodeArtsAndroid JS 桥接并在系统浏览器打开外部华为云 OAuth 授权页。
 */
public class MainActivity extends Activity {
    private static final int REQ_POST_NOTIFICATIONS = 2001;
    private static final int REQ_FILE_CHOOSER = 2002;
    private static final String V1_ENDPOINT = GatewayService.BASE_URL + "/v1";

    private View statusDot;
    private TextView addrLabel;
    private Button toggleBtn;
    private WebView webView;
    private LinearLayout placeholderBox;
    private TextView placeholderTitle;
    private TextView placeholderDesc;
    private Button placeholderAction;

    private boolean webLoaded = false;
    private ValueCallback<Uri[]> fileUploadCallback;

    private final BroadcastReceiver stateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String st = intent.getStringExtra(GatewayService.EXTRA_STATE);
            String err = intent.getStringExtra(GatewayService.EXTRA_ERROR);
            applyGatewayState(st != null ? st : GatewayService.STATE_STOPPED, err != null ? err : "");
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUI();
        requestNotificationPermissionIfNeeded();

        String cur = GatewayService.getCurrentState();
        applyGatewayState(cur, GatewayService.getLastError());
        if (GatewayService.STATE_STOPPED.equals(cur) || GatewayService.STATE_ERROR.equals(cur)) {
            GatewayService.startGateway(this);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter filter = new IntentFilter(GatewayService.ACTION_STATE_CHANGED);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(stateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(stateReceiver, filter);
        }
        applyGatewayState(GatewayService.getCurrentState(), GatewayService.getLastError());
    }

    @Override
    protected void onPause() {
        super.onPause();
        try {
            unregisterReceiver(stateReceiver);
        } catch (IllegalArgumentException ignored) {
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.getVisibility() == View.VISIBLE && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER && fileUploadCallback != null) {
            Uri[] results = null;
            if (resultCode == RESULT_OK && data != null) {
                Uri single = data.getData();
                if (single != null) {
                    results = new Uri[]{single};
                }
            }
            fileUploadCallback.onReceiveValue(results);
            fileUploadCallback = null;
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIFICATIONS);
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void buildUI() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#171629"));
        root.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // 顶部精简原生控制条
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(Color.parseColor("#242239"));
        topBar.setPadding(dp(12), dp(8), dp(12), dp(8));

        statusDot = new View(this);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(10), dp(10));
        dotLp.setMarginEnd(dp(8));
        statusDot.setLayoutParams(dotLp);
        topBar.addView(statusDot);

        addrLabel = new TextView(this);
        addrLabel.setText(GatewayService.LISTEN_ADDR);
        addrLabel.setTextColor(Color.parseColor("#F7F1FF"));
        addrLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        addrLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        addrLabel.setSingleLine(true);
        LinearLayout.LayoutParams addrLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        addrLp.setMarginEnd(dp(8));
        addrLabel.setLayoutParams(addrLp);
        topBar.addView(addrLabel);

        Button copyBtn = createControlButton("复制 /v1", "#B7A0FF", "#171629");
        LinearLayout.LayoutParams copyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        copyLp.setMarginEnd(dp(8));
        copyBtn.setLayoutParams(copyLp);
        copyBtn.setOnClickListener(v -> copyToClipboard(V1_ENDPOINT, "已复制接口地址: " + V1_ENDPOINT));
        topBar.addView(copyBtn);

        toggleBtn = createControlButton("启动", "#A8F0C6", "#171629");
        toggleBtn.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(32)));
        toggleBtn.setOnClickListener(v -> {
            String st = GatewayService.getCurrentState();
            if (GatewayService.STATE_RUNNING.equals(st) || GatewayService.STATE_STARTING.equals(st)) {
                GatewayService.stopGateway(this);
            } else {
                GatewayService.startGateway(this);
            }
        });
        topBar.addView(toggleBtn);

        root.addView(topBar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // 分割线
        View divider = new View(this);
        divider.setBackgroundColor(Color.parseColor("#4C4967"));
        root.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(2)));

        // 下方内容容器（WebView + 状态占位层）
        FrameLayout body = new FrameLayout(this);
        body.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#171629"));
        webView.setVisibility(View.GONE);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setBuiltInZoomControls(false);
        ws.setDisplayZoomControls(false);

        webView.addJavascriptInterface(new AndroidBridge(), "CodeArtsAndroid");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request != null ? request.getUrl() : null;
                return handleNavigationUri(uri);
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleNavigationUri(url != null ? Uri.parse(url) : null);
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog, boolean isUserGesture, Message resultMsg) {
                if (resultMsg == null || !(resultMsg.obj instanceof WebView.WebViewTransport)) {
                    return false;
                }
                final WebView temp = new WebView(MainActivity.this);
                temp.setWebViewClient(new WebViewClient() {
                    @Override
                    public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                        if (req != null && req.getUrl() != null) {
                            openInExternalBrowser(req.getUrl().toString());
                        }
                        v.destroy();
                        return true;
                    }

                    @Override
                    @SuppressWarnings("deprecation")
                    public boolean shouldOverrideUrlLoading(WebView v, String url) {
                        if (url != null) {
                            openInExternalBrowser(url);
                        }
                        v.destroy();
                        return true;
                    }
                });
                WebView.WebViewTransport transport = (WebView.WebViewTransport) resultMsg.obj;
                transport.setWebView(temp);
                resultMsg.sendToTarget();
                return true;
            }

            @Override
            public boolean onShowFileChooser(WebView webView, ValueCallback<Uri[]> filePathCallback, FileChooserParams fileChooserParams) {
                if (fileUploadCallback != null) {
                    fileUploadCallback.onReceiveValue(null);
                }
                fileUploadCallback = filePathCallback;
                try {
                    Intent chooser = new Intent(Intent.ACTION_GET_CONTENT);
                    chooser.addCategory(Intent.CATEGORY_OPENABLE);
                    chooser.setType("*/*");
                    startActivityForResult(Intent.createChooser(chooser, "选择凭据文件"), REQ_FILE_CHOOSER);
                    return true;
                } catch (Throwable t) {
                    fileUploadCallback = null;
                    Toast.makeText(MainActivity.this, "无法打开文件选择器", Toast.LENGTH_SHORT).show();
                    return false;
                }
            }
        });

        body.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // 占位状态视图
        placeholderBox = new LinearLayout(this);
        placeholderBox.setOrientation(LinearLayout.VERTICAL);
        placeholderBox.setGravity(Gravity.CENTER);
        placeholderBox.setPadding(dp(28), dp(28), dp(28), dp(28));
        placeholderBox.setBackgroundColor(Color.parseColor("#171629"));

        placeholderTitle = new TextView(this);
        placeholderTitle.setText("正在启动本地网关…");
        placeholderTitle.setTextColor(Color.parseColor("#A8F0C6"));
        placeholderTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        placeholderTitle.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        placeholderTitle.setGravity(Gravity.CENTER);
        placeholderBox.addView(placeholderTitle);

        placeholderDesc = new TextView(this);
        placeholderDesc.setText("监听地址: " + GatewayService.LISTEN_ADDR);
        placeholderDesc.setTextColor(Color.parseColor("#AAA4BC"));
        placeholderDesc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        placeholderDesc.setTypeface(Typeface.MONOSPACE);
        placeholderDesc.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams descLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        descLp.topMargin = dp(10);
        placeholderDesc.setLayoutParams(descLp);
        placeholderBox.addView(placeholderDesc);

        placeholderAction = createControlButton("立即启动服务", "#A8F0C6", "#171629");
        LinearLayout.LayoutParams actLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(38));
        actLp.topMargin = dp(18);
        placeholderAction.setLayoutParams(actLp);
        placeholderAction.setVisibility(View.GONE);
        placeholderAction.setOnClickListener(v -> GatewayService.startGateway(this));
        placeholderBox.addView(placeholderAction);

        body.addView(placeholderBox, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        root.addView(body);
        setContentView(root);
    }

    private Button createControlButton(String label, String bgHex, String textHex) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.parseColor(textHex));
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        b.setPadding(dp(12), 0, dp(12), 0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        styleButtonBg(b, bgHex);
        return b;
    }

    private void styleButtonBg(Button b, String bgHex) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(Color.parseColor(bgHex));
        gd.setStroke(dp(2), Color.parseColor("#171629"));
        gd.setCornerRadius(dp(2));
        b.setBackground(gd);
    }

    private void applyGatewayState(String state, String error) {
        if (GatewayService.STATE_RUNNING.equals(state)) {
            statusDot.setBackgroundColor(Color.parseColor("#A8F0C6"));
            toggleBtn.setText("停止");
            styleButtonBg(toggleBtn, "#FF91BD");
            placeholderBox.setVisibility(View.GONE);
            webView.setVisibility(View.VISIBLE);
            if (!webLoaded) {
                webLoaded = true;
                webView.loadUrl(GatewayService.BASE_URL + "/");
            }
            return;
        }

        webLoaded = false;
        webView.setVisibility(View.GONE);
        placeholderBox.setVisibility(View.VISIBLE);

        if (GatewayService.STATE_STARTING.equals(state)) {
            statusDot.setBackgroundColor(Color.parseColor("#FFAD75"));
            toggleBtn.setText("停止");
            styleButtonBg(toggleBtn, "#FFAD75");
            placeholderTitle.setTextColor(Color.parseColor("#FFAD75"));
            placeholderTitle.setText("正在启动本地网关…");
            placeholderDesc.setText("等待 " + GatewayService.HEALTH_URL + " 就绪");
            placeholderAction.setVisibility(View.GONE);
        } else if (GatewayService.STATE_ERROR.equals(state)) {
            statusDot.setBackgroundColor(Color.parseColor("#FF91BD"));
            toggleBtn.setText("启动");
            styleButtonBg(toggleBtn, "#A8F0C6");
            placeholderTitle.setTextColor(Color.parseColor("#FF91BD"));
            placeholderTitle.setText("网关启动失败");
            placeholderDesc.setText(error != null && !error.isEmpty() ? error : "请点击下方按钮重试启动");
            placeholderAction.setVisibility(View.VISIBLE);
        } else {
            statusDot.setBackgroundColor(Color.parseColor("#FF91BD"));
            toggleBtn.setText("启动");
            styleButtonBg(toggleBtn, "#A8F0C6");
            placeholderTitle.setTextColor(Color.parseColor("#AAA4BC"));
            placeholderTitle.setText("网关服务已停止");
            placeholderDesc.setText("点击右上角或下方按钮重新启动 " + GatewayService.LISTEN_ADDR);
            placeholderAction.setVisibility(View.VISIBLE);
        }
    }

    private boolean handleNavigationUri(Uri uri) {
        if (uri == null) {
            return false;
        }
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "";
        String host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
        int port = uri.getPort();
        boolean isLocalGateway = ("http".equals(scheme) || "https".equals(scheme))
                && ("127.0.0.1".equals(host) || "localhost".equals(host))
                && (port == 8888 || port == -1);
        if (isLocalGateway) {
            return false;
        }
        openInExternalBrowser(uri.toString());
        return true;
    }

    private void openInExternalBrowser(String url) {
        if (url == null || url.trim().isEmpty()) {
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url.trim()));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (Throwable t) {
            Toast.makeText(this, "无法打开外部浏览器: " + t.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private void copyToClipboard(String text, String toastMsg) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("CodeArts2API", text));
                if (toastMsg != null && !toastMsg.isEmpty()) {
                    Toast.makeText(this, toastMsg, Toast.LENGTH_SHORT).show();
                }
            }
        } catch (Throwable t) {
            Toast.makeText(this, "复制失败: " + t.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    /**
     * 注入给内嵌控制台前端的原生桥接对象（window.CodeArtsAndroid）。
     */
    private final class AndroidBridge {
        @JavascriptInterface
        public void copyText(final String text) {
            runOnUiThread(() -> copyToClipboard(text != null ? text : "", null));
        }

        @JavascriptInterface
        public void openExternalUrl(final String url) {
            runOnUiThread(() -> openInExternalBrowser(url));
        }
    }
}
