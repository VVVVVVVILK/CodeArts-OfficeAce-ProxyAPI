package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
)

func setupTestScheduler(t *testing.T) (*Engine, *accounts.Pool, *logging.Logger, string) {
	t.Helper()
	tmp := t.TempDir()
	cfgMgr, err := config.Load(filepath.Join(tmp, "config.json"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_, err = cfgMgr.Update(func(c *config.Config) error {
		c.AuthDir = filepath.Join(tmp, "auths")
		c.DataDir = filepath.Join(tmp, "data")
		c.Checkin.Enabled = true
		c.Checkin.Time = "08:30"
		return nil
	})
	if err != nil {
		t.Fatalf("cfgMgr.Update: %v", err)
	}
	logger := logging.New("debug", 200)
	httpFac := netx.NewFactory("")
	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	router := accounts.NewRouter(cfgMgr, pool, httpFac, logger)
	eng := New(cfgMgr, pool, router, httpFac, logger)
	eng.staggerFn = func(context.Context, time.Duration) bool { return true }
	return eng, pool, logger, tmp
}

func TestDailyCheckinSkipsWhenNoEligibleAccounts(t *testing.T) {
	eng, _, logger, _ := setupTestScheduler(t)
	// 北京时间 13:22（已过 08:30），但账号池为空
	eng.nowFn = func() time.Time {
		return time.Date(2026, 12, 6, 13, 22, 0, 0, protocol.BeijingLocation)
	}

	eng.maybeRunDailyCheckin(context.Background())

	// 不应打 INFO "到达每日自动签到时间"，也不应消耗 lastAutoDay
	if infos := logger.Recent(50, "INFO"); len(infos) != 0 {
		t.Fatalf("expected 0 INFO logs with 0 accounts, got %+v", infos)
	}
	eng.mu.RLock()
	last := eng.lastAutoDay
	eng.mu.RUnlock()
	if last != "" {
		t.Fatalf("expected lastAutoDay untouched when 0 eligible accounts, got %q", last)
	}
}

func TestDailyCheckinDedupAcrossRestart(t *testing.T) {
	eng, pool, logger, tmp := setupTestScheduler(t)
	view, err := pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_CHK_1",
		SecretAccessKey: "SK_CHK_1",
		SecurityToken:   "ST_CHK_1",
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}

	// 模拟今天 08:30 已在 checkin_history.json 完成签到
	histPath := filepath.Join(tmp, "data", "checkin_history.json")
	_ = os.MkdirAll(filepath.Dir(histPath), 0o755)
	rec := []CheckinRecord{{
		Date:         "2026-12-06",
		Time:         "2026-12-06 08:30:12",
		AccountID:    view.ID,
		AccountLabel: view.Label,
		Channel:      string(protocol.ChannelCodeArts),
		Status:       "done",
		Message:      "今天已领取",
		Trigger:      "schedule",
	}}
	raw, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(histPath, raw, 0o600); err != nil {
		t.Fatalf("write checkin_history: %v", err)
	}

	// 模拟服务在 13:22 重启：重新构造 Engine 并注入相同时间
	restarted := New(eng.cfgMgr, pool, eng.router, eng.httpFac, logger)
	restarted.nowFn = func() time.Time {
		return time.Date(2026, 12, 6, 13, 22, 0, 0, protocol.BeijingLocation)
	}
	restarted.loadHistory()
	logger.Clear()

	restarted.maybeRunDailyCheckin(context.Background())

	if infos := logger.Recent(50, "INFO"); len(infos) != 0 {
		t.Fatalf("expected restart after completed check-in to skip silently, got INFO logs: %+v", infos)
	}
}

func TestRefreshAccountTokenIfStaleConcurrentSingleSpend(t *testing.T) {
	eng, pool, _, _ := setupTestScheduler(t)
	view, err := pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_OLD_111",
		SecretAccessKey: "SK_OLD",
		SecurityToken:   "ST_OLD",
		RefreshToken:    "RT_ONE_TIME",
		ExpiresAt:       time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}

	var calls int32
	eng.refreshFn = func(_ context.Context, _ *http.Client, cred protocol.OAuthCredential) (protocol.OAuthCredential, error) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(40 * time.Millisecond)
		cred.AccessKeyID = "AK_NEW_222"
		cred.RefreshToken = "RT_NEXT_222"
		cred.ExpiresAt = time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339)
		return cred, nil
	}

	var wg sync.WaitGroup
	results := make([]string, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			next, err := eng.RefreshAccountTokenIfStale(context.Background(), view.ID, "AK_OLD_111")
			if err != nil {
				t.Errorf("goroutine %d refresh error: %v", idx, err)
				return
			}
			results[idx] = next.AccessKeyID
		}(i)
	}
	wg.Wait()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("expected STS refresh called exactly ONCE under concurrent stale-AK requests, got %d", got)
	}
	for i, ak := range results {
		if ak != "AK_NEW_222" {
			t.Fatalf("goroutine %d expected AK_NEW_222, got %q", i, ak)
		}
	}
}

func TestRefreshExpiringTokensTransientBackoff(t *testing.T) {
	eng, pool, _, _ := setupTestScheduler(t)
	fixedNow := time.Date(2026, 12, 6, 10, 0, 0, 0, protocol.BeijingLocation)
	eng.nowFn = func() time.Time { return fixedNow }

	view, err := pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_EXP_1",
		SecretAccessKey: "SK_EXP_1",
		SecurityToken:   "ST_EXP_1",
		RefreshToken:    "RT_EXP_1",
		ExpiresAt:       fixedNow.Add(5 * time.Minute).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}

	var calls int32
	eng.refreshFn = func(_ context.Context, _ *http.Client, _ protocol.OAuthCredential) (protocol.OAuthCredential, error) {
		atomic.AddInt32(&calls, 1)
		return protocol.OAuthCredential{}, &protocol.UpstreamError{
			HTTPStatus: http.StatusBadGateway,
			Kind:       protocol.ErrorKindTransient,
			Message:    "STS network unreachable",
			SignInDead: false,
		}
	}

	eng.RefreshExpiringTokens(context.Background())
	// 2 分钟后再巡检应因 15m 退避而跳过，不会再次打 STS
	fixedNow = fixedNow.Add(2 * time.Minute)
	eng.RefreshExpiringTokens(context.Background())

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("expected transient backoff to skip 2nd refresh call, got calls=%d", got)
	}
	acc, _ := pool.GetByID(view.ID)
	if acc.Status == accounts.StatusExpired {
		t.Fatalf("transient STS outage must NOT mark account expired")
	}
}
