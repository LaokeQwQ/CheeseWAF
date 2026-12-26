package review

import (
	"context"
	"sync"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

const (
	reviewClaimRenewInterval = 30 * time.Second
	reviewClaimRenewTimeout  = 5 * time.Second
)

// StartReviewClaimRenewal keeps a manual or automatic decision reservation
// alive while its owner is applying and confirming a rule. The returned stop
// function is idempotent and waits for an in-flight renewal to finish.
func StartReviewClaimRenewal(parent context.Context, store storage.ReviewStore, id, token string) func() {
	renewer, ok := store.(storage.ReviewClaimRenewalStore)
	if !ok || parent == nil || id == "" || token == "" {
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(reviewClaimRenewInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(parent, reviewClaimRenewTimeout)
				_, _ = renewer.RenewReviewItemClaim(ctx, id, token)
				cancel()
			case <-stop:
				return
			case <-parent.Done():
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-done
	}
}
