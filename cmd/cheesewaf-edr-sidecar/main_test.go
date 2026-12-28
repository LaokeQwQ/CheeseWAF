package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/plugin/hostapi"
)

func TestPolicyEpochRejectsLossyOrStaleUpdates(t *testing.T) {
	h := new(edrHandler)
	set := func(epoch any) error {
		return h.OnConfig(context.Background(), hostapi.Config{Values: map[string]any{"policy_epoch": epoch}})
	}
	if err := set(float64(7)); err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []any{float64(6), float64(-1), 7.5, float64(1 << 53), "8", json.Number("7.1")} {
		if err := set(epoch); err == nil || h.policyEpoch.Load() != 7 {
			t.Fatalf("invalid update accepted: %v", epoch)
		}
	}
	if err := set(json.Number("18446744073709551615")); err != nil || h.policyEpoch.Load() != ^uint64(0) {
		t.Fatalf("exact policy_epoch rejected: %v", err)
	}
}
