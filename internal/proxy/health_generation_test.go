package proxy

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func TestHealthCheckerDrainsBeforeReusingAnUpstream(t *testing.T) {
	old := config.Default().Sites[0]
	old.WAF.HealthCheck.Enabled = true
	old.WAF.HealthCheck.Interval = time.Hour
	old.WAF.HealthCheck.Path = "/old"
	next := old
	next.WAF.HealthCheck.Path = "/new"
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h := NewHealthChecker([]config.SiteConfig{old}, nil)
		draining := make(chan struct{})
		release := make(chan struct{})
		var started atomic.Bool
		h.probe = func(ctx context.Context, site config.SiteConfig) {
			if site.WAF.HealthCheck.Path == "/new" {
				started.Store(true)
				return
			}
			<-ctx.Done()
			close(draining)
			<-release
		}
		h.Start(ctx)
		synctest.Wait()
		go h.UpdateSites([]config.SiteConfig{next})
		<-draining
		synctest.Wait()
		if started.Load() {
			t.Error("new checker ran before the old probe returned")
		}
		close(release)
		synctest.Wait()
		if !started.Load() {
			t.Error("new checker did not run after the old probe returned")
		}
	})
}
