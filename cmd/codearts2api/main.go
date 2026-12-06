package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/banner"
	"codearts2api/internal/config"
	"codearts2api/internal/gateway"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/scheduler"
)

func main() {
	cfgPath := flag.String("config", "config.json", "配置文件路径（不存在时自动生成默认配置）")
	listenOverride := flag.String("listen", "", "临时覆盖监听地址（如 0.0.0.0:8888）")
	flag.Parse()

	cfgMgr, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Startup] 加载配置失败: %v\n", err)
		os.Exit(1)
	}
	if *listenOverride != "" {
		_, _ = cfgMgr.Update(func(c *config.Config) error {
			c.Listen = *listenOverride
			return nil
		})
	}
	cfg := cfgMgr.Get()

	logger := logging.New(cfg.LogLevel, 600)
	httpFac := netx.NewFactory(cfg.Proxy)

	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Startup] 初始化账号池失败: %v\n", err)
		os.Exit(1)
	}
	router := accounts.NewRouter(cfgMgr, pool, httpFac, logger)
	sched := scheduler.New(cfgMgr, pool, router, httpFac, logger)
	srv := gateway.NewServer(cfgMgr, pool, router, httpFac, sched, logger)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	sched.Start(ctx)

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 30 * time.Second,
	}

	stats := pool.Stats()
	port := cfg.ListenPort()
	banner.Print(os.Stdout, banner.Info{
		ListenAddr:     cfg.Listen,
		Port:           port,
		ReadyTotal:     stats.ReadyTotal,
		ReadyCodeArts:  stats.CodeArts.Ready,
		ReadyOfficeAce: stats.OfficeAce.Ready,
		CheckinEnabled: cfg.Checkin.Enabled,
		CheckinTime:    cfg.Checkin.Time,
		Version:        config.Version,
	})

	logger.Info("Startup", "版本: %s | 配置文件: %s | 凭据目录: %s", config.Version, cfgMgr.Path(), cfg.AuthDir)
	logger.Info("Startup", "账号池已加载 %d 个账号（CodeArts %d / OfficeAce %d，当前就绪 %d 个）",
		stats.Total, stats.CodeArts.Total, stats.OfficeAce.Total, stats.ReadyTotal)
	if cfg.Proxy != "" {
		logger.Info("Startup", "全局出站代理: %s", netx.RedactProxyURL(cfg.Proxy))
	}
	logger.Info("Startup", "Web 控制台: http://localhost:%s | OpenAI: /v1/chat/completions | Responses: /v1/responses | Anthropic: /v1/messages", port)

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("Startup", "收到退出信号，正在优雅关闭服务…")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = httpServer.Shutdown(shutdownCtx)
	case serveErr := <-errCh:
		logger.Error("Startup", "HTTP 服务监听失败: %v", serveErr)
		os.Exit(1)
	}
}
