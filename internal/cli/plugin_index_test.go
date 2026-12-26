package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	monitornotify "github.com/LaokeQwQ/CheeseWAF/internal/monitor/notifier"
	"github.com/LaokeQwQ/CheeseWAF/internal/plugin/index"
	"github.com/LaokeQwQ/CheeseWAF/internal/plugin/notifierpack"
)

const testNotifierPack = `{
  "api_version": "crp.cheesewaf.io/notifier/v1",
  "provider_id": "official-acme-alerts-1.0.0",
  "type": "acme_alerts",
  "version": "1.0.0",
  "namespace": "official/acme-alerts",
  "source": "local-index",
  "source_root": "test-root",
  "host_compatibility": { "min": "0.4.0", "max": "0.5.0" },
  "config_schema": {
    "dialect": "cheesewaf-notifier-config/v1",
    "fields": [{ "name": "tenant", "kind": "string", "required": false, "max_length": 64 }]
  },
  "secret_fields": ["webhook_ref"],
  "endpoint_templates": [{
    "name": "notify",
    "url_template": "https://alerts.example.test/hook",
    "method": "POST",
    "egress_owner": "cheesewaf-core",
    "variables": []
  }],
  "capabilities": ["alert_delivery"]
}`

// A pack in the index must become a resolvable notifier type without a
// restart, and removing the file must remove the type again.
func TestPluginIndexReloadChangesNotifierRegistry(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Plugins.IndexDir = dir
	cfg.Plugins.WatchInterval = 50 * time.Millisecond

	runtime := startPluginIndex(t.Context(), &cfg, t.TempDir(), "0.4.5-beta")
	t.Cleanup(runtime.Close)
	if runtime.Registry().Supports("acme_alerts") {
		t.Fatal("pack type must not exist before the file is written")
	}

	writePack := func() {
		if err := os.WriteFile(filepath.Join(dir, "acme-alerts.json"), []byte(testNotifierPack), 0o600); err != nil {
			t.Fatalf("write pack: %v", err)
		}
	}
	writePack()
	cutoff := 20 * time.Second
	waitFor(t, cutoff, func() bool { return runtime.Registry().Supports("acme_alerts") })

	if err := os.Remove(filepath.Join(dir, "acme-alerts.json")); err != nil {
		t.Fatalf("remove pack: %v", err)
	}
	waitFor(t, cutoff, func() bool { return !runtime.Registry().Supports("acme_alerts") })
}

// A pack outside the declared host range must not be registered; the reason is
// carried on the entry instead of disappearing.
func TestPluginIndexSkipsIncompatiblePack(t *testing.T) {
	dir := t.TempDir()
	incompatible := []byte(`{
  "api_version": "crp.cheesewaf.io/notifier/v1",
  "provider_id": "official-future-1.0.0",
  "type": "future_alerts",
  "version": "1.0.0",
  "namespace": "official/future",
  "source": "local-index",
  "source_root": "test-root",
  "host_compatibility": { "min": "9.0.0" },
  "config_schema": { "dialect": "cheesewaf-notifier-config/v1", "fields": [] },
  "secret_fields": [],
  "endpoint_templates": [{ "name": "notify", "url_template": "https://alerts.example.test/hook", "method": "POST", "egress_owner": "cheesewaf-core", "variables": [] }],
  "capabilities": ["alert_delivery"]
}`)
	if err := os.WriteFile(filepath.Join(dir, "future.json"), incompatible, 0o600); err != nil {
		t.Fatalf("write pack: %v", err)
	}
	snapshot := index.Scan(dir, "0.4.5-beta")
	factories, err := notifierPackFactories(snapshot, "0.4.5-beta")
	if err != nil {
		t.Fatalf("build factories: %v", err)
	}
	if _, ok := factories["future_alerts"]; ok {
		t.Fatal("incompatible pack was registered")
	}
	// The index no longer reports packs as manifest problems; the range check
	// is what rejects them, so pin that the reason is available to the caller.
	pack, err := notifierpack.Parse(incompatible)
	if err != nil {
		t.Fatalf("pack must parse: %v", err)
	}
	if err := pack.CheckHost("0.4.5-beta"); err == nil {
		t.Fatal("pack outside the host range must be reported as incompatible")
	}
}

func TestNotifierPackFactoriesRejectsDuplicateTypes(t *testing.T) {
	dir := t.TempDir()
	second := strings.Replace(testNotifierPack,
		`"provider_id": "official-acme-alerts-1.0.0"`,
		`"provider_id": "official-acme-alerts-2.0.0"`, 1)
	writeTestNotifierPack(t, dir, "a.json", testNotifierPack)
	writeTestNotifierPack(t, dir, "b.json", second)

	factories, err := notifierPackFactories(index.Scan(dir, "0.4.5-beta"), "0.4.5-beta")
	if err == nil || !strings.Contains(err.Error(), "duplicate notifier pack type") {
		t.Fatalf("duplicate notifier type was not rejected: factories=%v err=%v", factories, err)
	}
	if len(factories) != 0 {
		t.Fatalf("ambiguous snapshot returned partial factories: %v", factories)
	}
}

func TestNotifierPackFactoriesAcceptsDistinctTypes(t *testing.T) {
	dir := t.TempDir()
	second := strings.NewReplacer(
		`"provider_id": "official-acme-alerts-1.0.0"`, `"provider_id": "official-other-alerts-1.0.0"`,
		`"type": "acme_alerts"`, `"type": "other_alerts"`,
	).Replace(testNotifierPack)
	writeTestNotifierPack(t, dir, "a.json", testNotifierPack)
	writeTestNotifierPack(t, dir, "b.json", second)

	factories, err := notifierPackFactories(index.Scan(dir, "0.4.5-beta"), "0.4.5-beta")
	if err != nil {
		t.Fatalf("distinct notifier types rejected: %v", err)
	}
	if len(factories) != 2 {
		t.Fatalf("got %d factories, want 2", len(factories))
	}
	if _, ok := factories["acme_alerts"]; !ok {
		t.Fatal("first notifier type is missing")
	}
	if _, ok := factories["other_alerts"]; !ok {
		t.Fatal("second notifier type is missing")
	}
}

func TestPluginIndexDuplicateReloadKeepsLastKnownGoodRegistry(t *testing.T) {
	dir := t.TempDir()
	writeTestNotifierPack(t, dir, "a.json", testNotifierPack)
	registry := monitornotify.NewRegistry()
	initial := index.Scan(dir, "0.4.5-beta")
	if err := replaceNotifierPackSnapshot(registry, initial, "0.4.5-beta"); err != nil {
		t.Fatalf("load initial snapshot: %v", err)
	}
	if !registry.Supports("acme_alerts") {
		t.Fatal("initial valid pack was not registered")
	}
	initialGeneration := registry.Generation()

	second := strings.Replace(testNotifierPack,
		`"provider_id": "official-acme-alerts-1.0.0"`,
		`"provider_id": "official-acme-alerts-2.0.0"`, 1)
	writeTestNotifierPack(t, dir, "b.json", second)
	err := replaceNotifierPackSnapshot(registry, index.Scan(dir, "0.4.5-beta"), "0.4.5-beta")
	if err == nil || !strings.Contains(err.Error(), "duplicate notifier pack type") {
		t.Fatalf("duplicate reload was not rejected: %v", err)
	}
	if got := registry.Generation(); got != initialGeneration {
		t.Fatalf("failed reload changed registry generation: got %d, want %d", got, initialGeneration)
	}
	if !registry.Supports("acme_alerts") {
		t.Fatal("failed reload removed the last known-good provider")
	}
}

func writeTestNotifierPack(t *testing.T, dir, name, raw string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600); err != nil {
		t.Fatalf("write notifier pack %s: %v", name, err)
	}
}

// A built-in type can never be replaced from the index: the same configuration
// would otherwise mean different things depending on which files exist.
func TestPluginIndexCannotShadowBuiltinType(t *testing.T) {
	registry := monitornotify.NewRegistry()
	pack := []byte(testNotifierPack)
	_ = pack
	err := registry.ReplacePacks(map[string]monitornotify.PackFactory{
		"webhook": func(config.NotifierConfig) (monitornotify.Notifier, error) { return nil, nil },
	})
	if err == nil {
		t.Fatal("registering a built-in type must be rejected")
	}
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition was not met before the deadline")
}

var _ = context.Background

// Startup must fail loudly when a configured notifier has no provider, instead
// of accepting the configuration and only failing when an alert fires.
func TestValidateConfiguredNotifierTypes(t *testing.T) {
	registry := monitornotify.NewRegistry()
	if err := registry.ReplacePacks(map[string]monitornotify.PackFactory{
		"teams_webhook": func(config.NotifierConfig) (monitornotify.Notifier, error) { return nil, nil },
	}); err != nil {
		t.Fatalf("register pack: %v", err)
	}

	cfg := config.Default()
	cfg.Monitor.Notifiers = []config.NotifierConfig{
		{ID: "hook", Type: "webhook", Enabled: true},
		{ID: "teams", Type: "teams_webhook", Enabled: true},
	}
	if err := validateConfiguredNotifierTypes(&cfg, registry); err != nil {
		t.Fatalf("resolvable types rejected: %v", err)
	}

	cfg.Monitor.Notifiers = append(cfg.Monitor.Notifiers, config.NotifierConfig{ID: "ghost", Type: "ghost_hook", Enabled: true})
	err := validateConfiguredNotifierTypes(&cfg, registry)
	if err == nil || !strings.Contains(err.Error(), "ghost_hook") {
		t.Fatalf("unresolvable type was accepted: %v", err)
	}

	cfg.Monitor.Notifiers = []config.NotifierConfig{{ID: "off", Type: "ghost_hook", Enabled: false}}
	if err := validateConfiguredNotifierTypes(&cfg, registry); err != nil {
		t.Fatalf("disabled notifier must not block startup: %v", err)
	}
}
