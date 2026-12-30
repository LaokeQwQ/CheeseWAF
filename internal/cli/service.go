package cli

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/adapterapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/adapterinspect"
	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/api"
	"github.com/LaokeQwQ/CheeseWAF/internal/api/handler"
	"github.com/LaokeQwQ/CheeseWAF/internal/api/middleware"
	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
	climigration "github.com/LaokeQwQ/CheeseWAF/internal/cli/migration"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/controlplane"
	"github.com/LaokeQwQ/CheeseWAF/internal/controlplane/desiredstate"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/php2shell"
	enginerules "github.com/LaokeQwQ/CheeseWAF/internal/engine/rules"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
	"github.com/LaokeQwQ/CheeseWAF/internal/identity"
	"github.com/LaokeQwQ/CheeseWAF/internal/intel"
	"github.com/LaokeQwQ/CheeseWAF/internal/intelapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
	monitornotify "github.com/LaokeQwQ/CheeseWAF/internal/monitor/notifier"
	"github.com/LaokeQwQ/CheeseWAF/internal/ota"
	"github.com/LaokeQwQ/CheeseWAF/internal/passkey"
	"github.com/LaokeQwQ/CheeseWAF/internal/perf/gctune"
	"github.com/LaokeQwQ/CheeseWAF/internal/protection/attackguard"
	webshellprotect "github.com/LaokeQwQ/CheeseWAF/internal/protection/webshell"
	"github.com/LaokeQwQ/CheeseWAF/internal/proxy"
	"github.com/LaokeQwQ/CheeseWAF/internal/realtime"
	"github.com/LaokeQwQ/CheeseWAF/internal/review"
	"github.com/LaokeQwQ/CheeseWAF/internal/scheduler"
	"github.com/LaokeQwQ/CheeseWAF/internal/setup"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	logsink "github.com/LaokeQwQ/CheeseWAF/internal/storage/log_sink"
	"github.com/LaokeQwQ/CheeseWAF/internal/timekeeper"
	"github.com/LaokeQwQ/CheeseWAF/internal/version"
	"github.com/LaokeQwQ/CheeseWAF/internal/webui"
)

var readAdminEntryNonce = rand.Read
var executablePath = os.Executable

const (
	minimumMonitorCollectionInterval = time.Minute
	monitorDirectorySizeCacheTTL     = 5 * time.Minute
)

type directorySizeCacheEntry struct {
	size       int64
	measuredAt time.Time
}

type directorySizeCache struct {
	ttl     time.Duration
	entries map[string]directorySizeCacheEntry
}

func newDirectorySizeCache(ttl time.Duration) *directorySizeCache {
	if ttl <= 0 {
		ttl = monitorDirectorySizeCacheTTL
	}
	return &directorySizeCache{ttl: ttl, entries: make(map[string]directorySizeCacheEntry)}
}

func (c *directorySizeCache) size(root string, now time.Time) int64 {
	if strings.TrimSpace(root) == "" {
		return 0
	}
	key := filepath.Clean(root)
	if cached, ok := c.entries[key]; ok {
		age := now.Sub(cached.measuredAt)
		if age >= 0 && age < c.ttl {
			return cached.size
		}
	}
	size := serviceDirSize(key)
	c.entries[key] = directorySizeCacheEntry{size: size, measuredAt: now}
	return size
}

func runServe(ctx context.Context) error {
	cfg, loadedConfigPath, err := loadConfig()
	if err != nil {
		return err
	}
	production := strings.EqualFold(strings.TrimSpace(cfg.Storage.Profile), config.StorageProfileProduction)
	var handoff climigration.ProductionHandoff
	if production {
		// Migration signs the persisted candidate, before CLI path rebasing or
		// runtime-only secret repair. Validate that exact configuration first;
		// neither of those serving mutations may invalidate its digest.
		handoffRoot := strings.TrimSpace(dataDir)
		if handoffRoot == "" {
			handoffRoot = strings.TrimSpace(cfg.Setup.DataDir)
		}
		handoff, err = climigration.ValidateProductionHandoff(handoffRoot, cfg)
		if err != nil {
			return fmt.Errorf("production migration handoff is not verified: %w", err)
		}
	}
	// Registered with an empty handler: the signal is still captured (so SIGHUP
	// does not terminate the process, matching the previous signal.Ignore
	// behaviour) but no reload action is wired up yet.
	listenServiceHangup(ctx, func() {})
	if err := applyCLIDataDir(cfg, dataDir); err != nil {
		return err
	}
	if err := ensureNoPendingMigration(cfg.Setup.DataDir); err != nil {
		return err
	}
	// The index is scanned before any notifier is built so a pack-provided type
	// is already resolvable at startup, and the watcher keeps it current.
	pluginIndex := startPluginIndex(ctx, cfg, cfg.Setup.DataDir, version.Version)
	defer pluginIndex.Close()
	if err := validateConfiguredNotifierTypes(cfg, pluginIndex.Registry()); err != nil {
		return err
	}
	var store storage.Store
	var productionDeps *ProductionDependencies
	var productionWiring ProductionServeWiring
	var materializeProductionPolicy bool
	var assistantApprovals *ai.ApprovalStore
	var assistantGateApproval *ai.GateApprovalAdapter
	if production {
		// Open and fully validate every production dependency before creating the
		// runtime directory or PID lease. A failed control-plane, Redis, approval,
		// or wiring check must leave no serving-process side effect behind.
		productionDeps, err = openProductionServeDependencies(ctx, cfg)
		if err != nil {
			return err
		}
		productionWiring, err = productionDeps.ServeWiring()
		if err != nil {
			if closeErr := productionDeps.Close(); closeErr != nil {
				log.Printf("production dependency close after wiring failure: %v", closeErr)
			}
			return err
		}
		defer func() {
			if closeErr := productionDeps.Close(); closeErr != nil {
				log.Printf("production dependency close: %v", closeErr)
			}
		}()
		store = productionWiring.ManagementStore
		if roles, ok := store.(interface{ ConfigureRoles(map[string][]string) }); ok {
			roles.ConfigureRoles(cfg.APISec.Permissions)
		}
		verifier, ok := store.(storage.MigrationHandoffVerifier)
		if !ok {
			if closeErr := productionDeps.Close(); closeErr != nil {
				log.Printf("production dependency close after migration verifier failure: %v", closeErr)
			}
			return fmt.Errorf("production migration handoff verifier is unavailable")
		}
		if err := verifier.VerifyMigrationHandoff(ctx, handoff.Evidence()); err != nil {
			if closeErr := productionDeps.Close(); closeErr != nil {
				log.Printf("production dependency close after migration verification failure: %v", closeErr)
			}
			return fmt.Errorf("production migration handoff ledger verification failed: %w", err)
		}
		materializeProductionPolicy, err = productionStartupPolicyMaterialization(productionWiring.Startup.State, handoff)
		if err != nil {
			return err
		}
		// Production AI approvals use the same durable Gate and management-backed
		// credential verifier as the ApprovalHTTP service. Keep one compatibility
		// store for the handler and adapter so execution cannot switch ledgers.
		assistantApprovals, err = ai.NewPersistentApprovalStore(filepath.Join(cfg.Setup.RuntimeDir, "ai_approvals.json"))
		if err != nil {
			return fmt.Errorf("open production AI approval store: %w", err)
		}
		adapterFactory, ok := productionDeps.Approval.(interface {
			NewAIGateApprovalAdapter(*ai.ApprovalStore) (*ai.GateApprovalAdapter, error)
		})
		if !ok {
			return fmt.Errorf("%w: approval runtime has no AI gate adapter", ErrProductionApprovalUnavailable)
		}
		assistantGateApproval, err = adapterFactory.NewAIGateApprovalAdapter(assistantApprovals)
		if err != nil {
			return fmt.Errorf("configure production AI approval gate: %w", err)
		}
	}
	if err := repairRuntimeConfig(loadedConfigPath, cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Setup.DataDir, 0o750); err != nil {
		return err
	}
	lease, err := acquirePIDLease(cfg.Setup.RuntimeDir)
	if err != nil {
		return err
	}
	if err := lease.Write(os.Getpid()); err != nil {
		_ = lease.Close()
		return err
	}
	defer lease.Close()
	// Tune the collector before anything allocates in earnest. The controller
	// measures the memory this process is actually allowed to use (container
	// limit when present, physical RAM otherwise) and adjusts GOGC from live GC
	// CPU and heap pressure. Operator-set GOGC/GOMEMLIMIT are respected.
	gcTuner, err := gctune.Start(gcTuneConfigFromConfig(cfg.Performance.GC))
	if err != nil {
		// A rejected tuning config is a misconfiguration worth surfacing, not a
		// reason to refuse to serve traffic: the runtime defaults are still safe.
		fmt.Printf("gc tuning disabled: %v\n", err)
	}
	defer gcTuner.Stop()

	timeSync, err := timekeeper.NewService(timekeeperConfigFromConfig(cfg.TimeSync), timekeeper.Dependencies{})
	if err != nil {
		return fmt.Errorf("configure application clock: %w", err)
	}
	defer timeSync.Stop()
	clock := timeSync.Clock()
	if err := ensureAdminTLSCertificate(cfg); err != nil {
		return err
	}
	clusterIdentityService, clusterHeartbeats, err := initializeClusterRuntime(cfg, clock)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Storage.Profile), config.StorageProfileProduction) {
		store, err = openConfiguredManagementStore(ctx, cfg)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := store.Migrate(ctx); err != nil {
			return err
		}
	}
	if err := validateStartupUsers(ctx, cfg.Setup.DataDir, store); err != nil {
		return err
	}
	setupToken := strings.TrimSpace(os.Getenv("CHEESEWAF_SETUP_TOKEN"))
	var setupTokenSource *setup.TokenStore
	setupPending, err := firstInstallPending(ctx, cfg.Setup.DataDir, store)
	if err != nil {
		return err
	}
	// Every first-install mutation, including loopback requests, requires this token.
	if setupPending {
		setupTokenSource = setup.NewTokenStore(cfg.Setup.DataDir)
		setupToken, err = setupTokenSource.Ensure(setupToken)
		if err != nil {
			return fmt.Errorf("prepare setup token: %w", err)
		}
	}
	if err := seedSites(ctx, store, cfg); err != nil {
		return err
	}

	hub := realtime.NewHub()
	sink, err := logsink.NewFromConfigWithFile(cfg.Storage, cfg.Logging.Output.File)
	if err != nil {
		return err
	}
	sink = realtime.NewPublishingLogSink(sink, hub)
	defer sink.Close()

	pipeline, err := buildPipeline(cfg)
	if err != nil {
		return err
	}
	proxyServer, err := proxy.NewServerWithClock(cfg, pipeline, sink, clock)
	if err != nil {
		return err
	}
	defer proxyServer.Close()
	proxyServer.SetPromoteStore(store)
	healthChecker := proxy.NewHealthChecker(cfg.Sites, proxyServer.HealthRegistry())
	// Site commits, system settings and file reloads publish under the
	// handler's config mutation lock, including the checker restart.
	reloadSites := func(sites []config.SiteConfig) error {
		next := *cfg
		next.Sites = append([]config.SiteConfig(nil), sites...)
		nextPipeline, err := buildPipeline(&next)
		if err != nil {
			return err
		}
		if err := proxyServer.UpdateSitesAndPipeline(sites, nextPipeline); err != nil {
			return err
		}
		healthChecker.UpdateSites(sites)
		return nil
	}
	var reviewAI *ai.Client
	if cfg.AI.Enabled && cfg.AI.ReasoningRuntimeConfig().APIKey != "" {
		reviewAI = ai.NewClient(cfg.AI.ReasoningRuntimeConfig(), nil)
	}
	// Own the lifetime of every background component started by runServe. The
	// command context is not necessarily cancelled when one listener fails, so
	// using it directly would leave schedulers and monitoring goroutines running
	// while deferred cleanup closes their stores and sinks.
	runtimeCtx, stopRuntime := context.WithCancel(ctx)
	reviewQueue := &review.Queue{
		Store:  store,
		Client: reviewAI,
		AutoAgree: func(ctx context.Context, siteID string) (bool, error) {
			site, err := store.GetSite(ctx, siteID)
			if err != nil {
				return false, err
			}
			return site != nil && site.Advanced.SemanticPolicy.AutoAgree, nil
		},
		PromoteSeconds: func(siteID string) int {
			site, err := store.GetSite(runtimeCtx, siteID)
			if err != nil || site == nil {
				return 0
			}
			return site.Advanced.SemanticPolicy.PromoteSeconds
		},
		Notify: func(ctx context.Context, title, message, target string) {
			users, err := store.ListUsers(ctx)
			if err != nil {
				return
			}
			for _, user := range users {
				if user.Role != "admin" {
					continue
				}
				_ = store.CreateNotification(ctx, &storage.Notification{
					UserID:  user.ID,
					Type:    "warning",
					Title:   title,
					Message: message,
					Target:  target,
				})
			}
		},
	}
	defer reviewQueue.Stop()
	defer stopRuntime()
	healthChecker.Start(runtimeCtx)
	startRemoteWrite(runtimeCtx, cfg, store, sink, time.Now(), hub, pluginIndex.Registry())
	startReviewRetention(runtimeCtx, store)
	var schedulerAIClient *ai.Client
	if cfg.AI.Enabled && cfg.AI.ReasoningRuntimeConfig().APIKey != "" {
		schedulerAIClient = ai.NewClient(cfg.AI.ReasoningRuntimeConfig(), nil)
	}
	schedulerEngine := scheduler.NewEngine(scheduler.FromConfigWithRuntime(cfg.Scheduler, cfg.Setup.DataDir, loadedConfigPath, cfg.Logging.Output.File.Path, scheduler.Runtime{
		AIConfig: cfg.AI,
		Sink:     sink,
		Store:    store,
		Client:   schedulerAIClient,
	}))
	schedulerEngine.Start(runtimeCtx)
	authSecret, err := ensureAuthSecret(cfg.Setup.DataDir)
	if err != nil {
		return err
	}
	passkeyStore := storage.AsPasskeyStore(store)
	passkeyService, err := api.NewPasskeyService(cfg.Console.Login.Passkey, passkeyStore, authSecret)
	if err != nil {
		return err
	}
	var intelHandler http.Handler
	if cfg.Intel.Enabled {
		intelStore, intelErr := storage.AsIntelStore(store)
		if intelErr != nil {
			log.Printf("intel: persistence unavailable: %v", intelErr)
		} else {
			// Import permission is decided from the stored source rows, so a
			// failed reconciliation must keep the import route off: a removed
			// source would otherwise stay authorized.
			disableURLImport := !cfg.Intel.URLImport
			if err := syncIntelSources(runtimeCtx, cfg.Intel.Sources, intelStore); err != nil {
				log.Printf("intel: source reconciliation failed, URL import disabled: %v", err)
				disableURLImport = true
			}
			var intelExtractor intel.Extractor
			if schedulerAIClient != nil {
				intelExtractor = ai.NewIntelExtractor(schedulerAIClient)
			}
			startIntelScheduler(runtimeCtx, cfg.Intel, intelStore)
			intelHandler = intelapi.NewHandler(intelapi.HandlerOptions{
				Store:            intelStore,
				Extractor:        intelExtractor,
				MaxFetchBytes:    cfg.Intel.MaxFetchBytes,
				DisableURLImport: disableURLImport,
				Policy:           intelRolloutPolicy(cfg.Intel),
				TrustPolicy:      intelSourceTrustPolicy(cfg.Intel),
			})
		}
	}
	adapterInspectHandler := adapterinspect.New(adapterinspect.Options{
		ResolveSite: func(host string) (string, int64, bool) {
			site := proxyServer.SiteForHost(host)
			if site.ID == "" {
				return "", 0, false
			}
			maxBody := site.WAF.Performance.MaxBodyBytes
			if maxBody <= 0 {
				maxBody = 8 << 20
			}
			return site.ID, maxBody, true
		},
		Inspect: proxyServer.InspectAdminAdapter,
	})
	adminTLS, adminScheme, err := adminTLSConfig(cfg.Server.AdminTLS, cfg.Cluster.Interconnect)
	if err != nil {
		return err
	}
	if setupPending {
		page := setupBrowserURL(adminScheme, cfg.Server.AdminListen, setupToken)
		// The token is delivered through the protected runtime URL file and the
		// setup page's fragment. Never print the fragment to stdout, where it
		// can enter service logs, terminal history, or process collectors.
		fmt.Printf("Complete first-install setup at: %s\n", setupBrowserDisplayURL(page))
		receipt, err := setup.WriteURLWithReceipt(cfg.Setup.DataDir, page)
		if err != nil {
			return err
		}
		fmt.Printf("The one-time setup URL is stored in the protected runtime file: %s (receipt %s)\n", filepath.Join(cfg.Setup.DataDir, setup.URLFileName), receipt)
	}
	gateConfig := &atomic.Pointer[config.Config]{}
	initialGateConfig, err := config.Clone(cfg)
	if err != nil {
		return fmt.Errorf("prepare admin entrance configuration: %w", err)
	}
	gateConfig.Store(initialGateConfig)
	// Declared before the router so OnServerChanged can rotate the credential on
	// a running process; the handler itself is built once the proxy exists.
	var adapterHandler *adapterapi.Handler
	adminRouter, apiHandler := api.NewRouterWithAPI(api.Options{
		Config:           cfg,
		IsolateConfig:    true,
		ConfigPath:       loadedConfigPath,
		Store:            store,
		SessionValidator: productionWiring.SessionValidator,
		Sink:             sink,
		Hub:              hub,
		Secret:           authSecret,
		Passkey:          passkeyService,
		PasskeyStore:     passkeyStore,
		PasskeyFactory: func(next config.PasskeyConfig) (*passkey.Service, error) {
			// Rebuild against the same store and session key source; the
			// console expects the new RPID/origins to apply without a restart.
			return api.NewPasskeyService(next, passkeyStore, authSecret)
		},
		AuditRuntime:                       productionWiring.AuditRuntime,
		AuditPolicyEpoch:                   productionWiring.PolicyEpoch,
		RequireAuditRuntime:                productionDeps != nil && productionDeps.auditRequired,
		IntelHandler:                       intelHandler,
		AdapterInspect:                     adapterInspectHandler,
		NotifierRegistry:                   pluginIndex.Registry(),
		SetupToken:                         setupToken,
		SetupTokenSource:                   setupTokenSource,
		Clock:                              clock,
		ManagementTokenCleanupContext:      runtimeCtx,
		AssistantApprovals:                 assistantApprovals,
		AssistantGateApproval:              assistantGateApproval,
		ApprovalHTTP:                       productionWiring.ApprovalHTTP,
		OTAClient:                          configuredOTAClient(cfg),
		OTAState:                           configuredOTAState(cfg),
		TemporaryHTTPExecutor:              productionWiring.TemporaryHTTPExecutor,
		CWEDPDownload:                      productionWiring.CWEDPDownload,
		CRPActivation:                      productionWiring.CRPActivation,
		TimeSync:                           timeSync,
		ClusterIdentity:                    clusterIdentityService,
		ClusterHeartbeats:                  clusterHeartbeats,
		OnSitesChanged:                     reloadSites,
		OnEdgeChanged:                      proxyServer.UpdateEdge,
		OnProtectionChanged:                proxyServer.UpdateProtection,
		OnCAPTCHAProvidersChanged:          proxyServer.UpdateCAPTCHAProviders,
		RequireProtectionPolicyCoordinator: productionDeps != nil,
		OnAPISecChanged:                    proxyServer.UpdateAPISec,
		OnBlockPageChanged:                 proxyServer.UpdateBlockPage,
		OnTimeSyncChanged: func(next config.TimeSyncConfig) error {
			return timeSync.Reconfigure(timekeeperConfigFromConfig(next))
		},
		OnServerChanged: func(next config.ServerConfig) error {
			if adapterHandler != nil {
				adapterHandler.SetToken(next.AdapterToken)
			}
			return nil
		},
		OnConfigChanged: func(next *config.Config) error {
			if next == nil {
				return fmt.Errorf("completed setup configuration is nil")
			}
			updated, cloneErr := config.Clone(next)
			if cloneErr != nil {
				return cloneErr
			}
			gateConfig.Store(updated)
			return nil
		},
	})
	// Bind before publishing the queue to any request handler.
	reviewRules := apiHandler.ReviewPayloadRules()
	reviewQueue.ApplyBlock = reviewRules.Apply
	reviewQueue.RollbackBlock = reviewRules.Rollback
	reviewQueue.FinalizeBlock = reviewRules.Finalize
	reviewQueue.StartClaimRecovery(runtimeCtx)
	proxyServer.SetReviewQueue(reviewQueue)
	// The serving runtime owns renewal even if ACME is enabled later through
	// settings. Each scan reads the live configuration and skips disabled ACME.
	// Constructing an embedded router alone still starts no background worker.
	stopACMERenewal := apiHandler.StartACMERenewal(runtimeCtx)
	defer stopACMERenewal()
	if productionDeps != nil {
		machine := productionDeps.Consensus.Machine()
		applier, materializerErr := NewProtectionPolicyMaterializer(apiHandler, machine, cfg.Setup.RuntimeDir)
		if materializerErr != nil {
			return fmt.Errorf("configure production protection materializer: %w", materializerErr)
		}
		consumer, consumerErr := newProtectionPolicyCoordinatorConsumer(apiHandler, machine, productionWiring.Startup.Coordinator, applier)
		if consumerErr != nil {
			return fmt.Errorf("configure production protection policy coordinator: %w", consumerErr)
		}
		if bindErr := apiHandler.BindProtectionPolicyCoordinator(consumer); bindErr != nil {
			return fmt.Errorf("bind production protection policy coordinator: %w", bindErr)
		}
		if materializeProductionPolicy {
			commit := controlplane.Commit{State: productionWiring.Startup.State, Fence: productionWiring.Startup.Fence}
			if materializerErr := consumer.applyStartup(runtimeCtx, commit); materializerErr != nil {
				return fmt.Errorf("materialize current production protection policy before listeners: %w", materializerErr)
			}
		}
	}
	adminHandler, err := edgeOriginProtectedAdminHandlerWithConfigSource(cfg, adminRouter, authSecret, clock, gateConfig.Load)
	if err != nil {
		return err
	}
	adapterHandler, err = adapterapi.NewHandler(proxyServer, cfg.Server.AdapterToken, sink)
	if err != nil {
		return fmt.Errorf("configure adapter API: %w", err)
	}
	admin := &http.Server{
		Addr:              cfg.Server.AdminListen,
		Handler:           withAdapterHealth(adapterHandler, adminHandler),
		TLSConfig:         adminTLS,
		ReadHeaderTimeout: cfg.Server.ReadTimeout,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		MaxHeaderBytes:    1 << 20,
	}
	// The approval transport may mark requests local only when the admin
	// listener itself is bound to a literal loopback address. Public or
	// wildcard listeners must never inherit local-control privileges.
	admin.ConnContext = localAdminConnContext(cfg.Server.AdminListen)
	interconnect, err := newClusterInterconnectServer(cfg, adminRouter, clusterIdentityService)
	if err != nil {
		return err
	}

	http3Server, altSvc, err := proxyServer.HTTP3Server()
	if err != nil {
		return err
	}
	tlsServer, err := proxyServer.TLSServer(altSvc)
	if err != nil {
		return err
	}
	if http3Server != nil {
		http3Server.Handler = withAdapterAPI(adapterHandler, http3Server.Handler)
	}
	if tlsServer != nil {
		tlsServer.Handler = withAdapterAPI(adapterHandler, tlsServer.Handler)
	}
	if err := timeSync.Start(runtimeCtx); err != nil {
		return fmt.Errorf("start application clock: %w", err)
	}
	if productionDeps != nil && !isNilProductionDependency(productionDeps.CRP) {
		if err := productionDeps.CRP.Start(); err != nil {
			return fmt.Errorf("start production CRP listener: %w", err)
		}
	}

	fmt.Printf("CheeseWAF proxy listening on %s\n", cfg.Server.Listen)
	if tlsServer != nil {
		fmt.Printf("CheeseWAF TLS proxy listening on %s\n", cfg.Server.ListenTLS)
	}
	if http3Server != nil {
		fmt.Printf("CheeseWAF HTTP/3 proxy listening on %s\n", http3Server.Addr)
	}
	fmt.Printf("CheeseWAF admin API listening on %s://%s\n", adminScheme, cfg.Server.AdminListen)
	if interconnect != nil {
		fmt.Printf("CheeseWAF cluster interconnect listening on https://%s (mTLS)\n", interconnect.Addr)
	}

	proxyHTTP := proxyServer.HTTPServer()
	proxyHTTP.Handler = withAdapterAPI(adapterHandler, proxyHTTP.Handler)
	serveCtx, stopServing := context.WithCancel(runtimeCtx)
	defer stopServing()
	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := proxy.ListenAndServe(serveCtx, proxyHTTP); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		if err := proxy.ListenAndServe(serveCtx, admin); err != nil && !errors.Is(err, context.Canceled) {
			errCh <- err
		}
	}()
	if tlsServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ListenAndServe(serveCtx, tlsServer); err != nil && !errors.Is(err, context.Canceled) {
				errCh <- err
			}
		}()
	}
	if http3Server != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ListenAndServeHTTP3(serveCtx, http3Server); err != nil && !errors.Is(err, context.Canceled) {
				errCh <- err
			}
		}()
	}
	if interconnect != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ListenAndServe(serveCtx, interconnect); err != nil && !errors.Is(err, context.Canceled) {
				errCh <- err
			}
		}()
	}
	if productionDeps != nil && !isNilProductionDependency(productionDeps.CRP) {
		superviseProductionCRP(runtimeCtx, productionDeps.CRP, errCh, &wg)
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}
	stopRuntime()
	stopServing()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Long-lived admin SSE clients return when their transport closes.
	// Drain the hub before waiting for handlers, not after spending the
	// entire shared shutdown deadline waiting on those same clients.
	_ = hub.Shutdown(shutdownCtx)
	_ = admin.Shutdown(shutdownCtx)
	if productionDeps != nil && !isNilProductionDependency(productionDeps.CRP) {
		_ = productionDeps.CRP.Shutdown(shutdownCtx)
	}
	_ = proxyHTTP.Shutdown(shutdownCtx)
	if tlsServer != nil {
		_ = tlsServer.Shutdown(shutdownCtx)
	}
	if http3Server != nil {
		_ = http3Server.Shutdown(shutdownCtx)
	}
	if interconnect != nil {
		_ = interconnect.Shutdown(shutdownCtx)
	}
	wg.Wait()
	return serveErr
}

func adminListenerIsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func localAdminConnContext(address string) func(context.Context, net.Conn) context.Context {
	if !adminListenerIsLoopback(address) {
		return nil
	}
	return func(ctx context.Context, conn net.Conn) context.Context {
		if conn == nil || !adminListenerIsLoopback(conn.RemoteAddr().String()) {
			return ctx
		}
		return handler.WithLocalApprovalTransport(ctx)
	}
}

// The first migration commit anchors the exact production config and is not
// a protection-policy mutation. It must match the independently checked
// handoff and ledger before the router can be served. Subsequent typed policy
// commits are decoded and materialized; unknown or ambiguous state fails
// before any listener or background worker starts.
func productionStartupPolicyMaterialization(state controlplane.State, handoff climigration.ProductionHandoff) (bool, error) {
	if state.Revision == 0 || state.ClusterID != handoff.ClusterID || state.Desired.Digest != controlplane.Digest(state.Desired.Payload) {
		return false, fmt.Errorf("production desired state is not bound to migration handoff")
	}
	switch state.Desired.Version {
	case "cheesewaf-config-v1":
		if state.Revision != 1 || state.Desired.Digest != handoff.InitialStateHash {
			return false, fmt.Errorf("production initial state does not match migration handoff")
		}
		return false, nil
	case desiredstate.Version:
		if state.Revision < 2 {
			return false, fmt.Errorf("production policy state has no migration baseline")
		}
		if _, err := desiredstate.DecodeProtectionPolicy(state.Desired.Payload); err != nil {
			return false, fmt.Errorf("production protection policy is invalid: %w", err)
		}
		return true, nil
	default:
		return false, fmt.Errorf("unsupported production desired-state version %q", state.Desired.Version)
	}
}

// superviseProductionCRP turns every CRP listener exit into a process-level
// serve failure unless the owning runtime is already shutting down. Wait uses
// a background context deliberately: the listener must be stopped through its
// Shutdown contract so service workers and the authorization store retain
// their dependency order.
func superviseProductionCRP(runtimeCtx context.Context, dependency ProductionCRPDependency, errCh chan<- error, wg *sync.WaitGroup) {
	if runtimeCtx == nil || isNilProductionDependency(dependency) || errCh == nil || wg == nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := dependency.Wait(context.Background())
		if runtimeCtx.Err() != nil {
			return
		}
		if err == nil {
			err = fmt.Errorf("%w: CRP listener exited before process shutdown", ErrProductionCRPLifecycle)
		}
		select {
		case errCh <- err:
		case <-runtimeCtx.Done():
		}
	}()
}

// ensureNoPendingMigration is checked before any service listener, PID lease,
// or backend is opened. A leftover cutover fence represents an ambiguous
// management state; serving either profile would risk accepting stale
// credentials or silently reverting to temporary mode.
func ensureNoPendingMigration(dataDir string) error {
	if err := climigration.CheckPendingCutover(dataDir); err != nil {
		return fmt.Errorf("migration recovery is required before serving: %w", err)
	}
	return nil
}

const (
	edgeOriginHMACEnv         = "CHEESEWAF_EDGE_ORIGIN_HMAC"
	cloudflareAccessIDEnv     = "CHEESEWAF_CF_ACCESS_CLIENT_ID"
	cloudflareAccessSecretEnv = "CHEESEWAF_CF_ACCESS_CLIENT_SECRET"
)

func edgeOriginProtectedAdminHandler(cfg *config.Config, apiHandler http.Handler, authSecret string, clock timekeeper.Clock) (http.Handler, error) {
	return edgeOriginProtectedAdminHandlerWithConfigSource(cfg, apiHandler, authSecret, clock, nil)
}

func edgeOriginProtectedAdminHandlerWithConfigSource(cfg *config.Config, apiHandler http.Handler, authSecret string, clock timekeeper.Clock, configSource func() *config.Config) (http.Handler, error) {
	handler := adminHandlerWithConfigSource(cfg, apiHandler, authSecret, clock, configSource)
	hmacSecret := os.Getenv(edgeOriginHMACEnv)
	accessID := os.Getenv(cloudflareAccessIDEnv)
	accessSecret := os.Getenv(cloudflareAccessSecretEnv)
	if hmacSecret == "" {
		if accessID != "" || accessSecret != "" {
			return nil, fmt.Errorf("%s and %s require %s", cloudflareAccessIDEnv, cloudflareAccessSecretEnv, edgeOriginHMACEnv)
		}
		return handler, nil
	}
	if (accessID == "") != (accessSecret == "") {
		return nil, fmt.Errorf("%s and %s must be configured together", cloudflareAccessIDEnv, cloudflareAccessSecretEnv)
	}
	return middleware.VerifyEdgeOriginWithAccess(handler, []byte(hmacSecret), accessID, accessSecret, clock), nil
}

func configuredOTAClient(cfg *config.Config) handler.OTAClient {
	if cfg == nil || !cfg.Update.OTA.Enabled || cfg.Update.OTA.Server == "" {
		return nil
	}
	client, err := ota.NewClient(ota.ClientOptions{BaseURL: cfg.Update.OTA.Server})
	if err != nil {
		log.Printf("OTA read-only client disabled: %v", err)
		return nil
	}
	return client
}

func configuredOTAState(cfg *config.Config) handler.OTAStateReader {
	if cfg == nil || !cfg.Update.OTA.Enabled || cfg.Setup.DataDir == "" {
		return nil
	}
	state, err := ota.NewFileStateStore(filepath.Join(cfg.Setup.DataDir, "ota", "last-known-good.json"))
	if err != nil {
		log.Printf("OTA last-known-good state disabled: %v", err)
		return nil
	}
	return state
}

// openProductionManagementStore is retained for embedded callers and legacy
// unit tests that exercise only the management-store boundary. The main
// runServe production path uses openProductionServeDependencies so control
// PostgreSQL, native-raft, Redis and approval lifetimes cannot be split.
var openProductionManagementStore = func(context.Context, config.ManagementPostgreSQLConfig) (storage.Store, error) {
	return nil, config.ErrProductionStorageUnavailable
}

func openConfiguredManagementStore(ctx context.Context, cfg *config.Config) (storage.Store, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is nil")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Storage.Profile)) {
	case "", config.StorageProfileTemporary:
		return storage.OpenSQLite(cfg.Storage.SQLite.Path)
	case config.StorageProfileProduction:
		store, err := openProductionManagementStore(ctx, cfg.Storage.ManagementPostgreSQL)
		if err != nil {
			return nil, err
		}
		if store == nil {
			return nil, config.ErrProductionStorageUnavailable
		}
		return store, nil
	default:
		return nil, fmt.Errorf("storage.profile must be temporary or production (got %q)", cfg.Storage.Profile)
	}
}

type reviewRetentionStore interface {
	PruneReviewItems(context.Context, time.Time, int) (int64, error)
}

func startReviewRetention(ctx context.Context, store storage.Store) {
	pruner, ok := store.(reviewRetentionStore)
	if !ok || pruner == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		prune := func() {
			pruneCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if _, err := pruner.PruneReviewItems(pruneCtx, time.Now().UTC().Add(-30*24*time.Hour), 500); err != nil {
				log.Printf("review retention prune failed: %v", err)
			}
		}
		prune()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prune()
			}
		}
	}()
}

func setupBrowserURL(scheme, adminListen, token string) string {
	return setup.BrowserURL(scheme, adminListen, token)
}

func setupBrowserDisplayURL(page string) string {
	if index := strings.IndexByte(page, '#'); index >= 0 {
		return page[:index]
	}
	return page
}

func validateStartupUsers(ctx context.Context, dataDir string, store storage.UserStore) error {
	users, err := store.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf(`startup user integrity check: %w`, err)
	}
	if setup.NeedsSetup(dataDir) && len(users) == 0 {
		return nil
	}
	var dirtyAdministrators []storage.User
	usableAdministrator := false
	for _, user := range users {
		if err := identity.ValidateUsername(user.Username); err != nil {
			log.Printf("startup user integrity warning: user ID %q has a non-canonical username (%v); run waf-cli user repair-username %q NEW_USERNAME --reason 'repair historical username'", user.ID, err, user.ID)
			if user.Role == "admin" {
				dirtyAdministrators = append(dirtyAdministrators, user)
			}
			continue
		}
		if user.Role == "admin" {
			usableAdministrator = true
		}
	}
	if usableAdministrator {
		return nil
	}
	if len(dirtyAdministrators) > 0 {
		user := dirtyAdministrators[0]
		return fmt.Errorf("startup user integrity check failed: no usable administrator exists; user ID %q has a non-canonical username; run waf-cli user repair-username %q NEW_USERNAME --reason 'repair historical username'", user.ID, user.ID)
	}
	return fmt.Errorf(`startup user integrity check failed: setup is complete but no administrator exists; run waf-cli user ensure-admin USERNAME --password-stdin before starting the service`)
}

// A missing marker alone does not make first-install possible: both the
// status endpoint and setup mutations reject it when management users exist.
// Keep the launcher from issuing a new setup URL for that inconsistent state.
func firstInstallPending(ctx context.Context, dataDir string, store storage.UserStore) (bool, error) {
	if !setup.NeedsSetup(dataDir) {
		return false, nil
	}
	if store == nil {
		return false, fmt.Errorf("first-install user store is unavailable")
	}
	users, err := store.ListUsers(ctx)
	if err != nil {
		return false, fmt.Errorf("first-install user lookup: %w", err)
	}
	return len(users) == 0, nil
}

// withAdapterHealth serves only the adapter health endpoint on the admin
// listener. The admin API exposes /api/v1/adapter/inspect behind its own
// JWT scope at the same path, and mounting the token-authenticated adapter
// handler there would shadow it and drop that gate.
func withAdapterHealth(adapter, fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			adapter.ServeHTTP(w, r)
			return
		}
		fallback.ServeHTTP(w, r)
	})
}

// withAdapterAPI serves the adapter inspection/telemetry/health routes before
// the gateway handler. The adapter API has its own token/loopback
// authentication and must not inherit site routing.
func withAdapterAPI(adapter, fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/adapter/inspect", "/api/v1/adapter/telemetry", "/healthz":
			adapter.ServeHTTP(w, r)
		default:
			// Do not use http.ServeMux here: it cleans repeated slashes and
			// dot segments before dispatch, which would redirect proxy paths
			// that the WAF must inspect and forward unchanged.
			fallback.ServeHTTP(w, r)
		}
	})
}

func adminHandler(cfg *config.Config, apiHandler http.Handler, authSecret string) http.Handler {
	return adminHandlerWithClock(cfg, apiHandler, authSecret, timekeeper.SystemClock{})
}

func adminHandlerWithClock(cfg *config.Config, apiHandler http.Handler, authSecret string, clock timekeeper.Clock) http.Handler {
	return adminHandlerWithConfigSource(cfg, apiHandler, authSecret, clock, func() *config.Config { return cfg })
}

func adminHandlerWithConfigSource(cfg *config.Config, apiHandler http.Handler, authSecret string, clock timekeeper.Clock, configSource func() *config.Config) http.Handler {
	if clock == nil {
		clock = timekeeper.SystemClock{}
	}
	if configSource == nil {
		configSource = func() *config.Config { return cfg }
	}
	var panicAuditor *middleware.Auditor
	if cfg != nil && cfg.APISec.Audit.Enabled {
		panicAuditor = middleware.NewAuditorWithClock(cfg.APISec.Audit.Path, clock)
	}
	withRecovery := func(next http.Handler) http.Handler {
		return middleware.Recovery(panicAuditor)(next)
	}
	securityConfigSource := func() *config.Config {
		if current := configSource(); current != nil {
			return current
		}
		return cfg
	}
	uiFS, _ := resolveAdminUIFS()
	if uiFS == nil {
		fmt.Printf("admin UI assets not found; /setup and static files return 404 (install web/dist or rebuild after scripts/ci/build-web.sh)\n")
		return adminSecurityHeaders(withRecovery(adminEntranceGateWithConfigSource(cfg, authSecret, apiHandler, clock, configSource)), securityConfigSource)
	}
	metricsPath := "/metrics"
	metricsPublic := false
	if cfg != nil && cfg.Monitor.Prometheus.Path != "" {
		metricsPath = cfg.Monitor.Prometheus.Path
		metricsPublic = cfg.Monitor.Prometheus.Public
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateCfg := configSource()
		if gateCfg == nil {
			gateCfg = cfg
		}
		if !allowAdminEntranceAt(gateCfg, authSecret, metricsPath, metricsPublic, w, r, clock.Now) {
			return
		}
		if r.URL.Path == metricsPath && !metricsPublic {
			apiHandler.ServeHTTP(w, r)
			return
		}
		if isAdminAPIPath(r.URL.Path, metricsPath) {
			apiHandler.ServeHTTP(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/")), "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		if serveAdminStaticFile(w, r, uiFS, name) {
			return
		}
		if isAdminStaticAssetPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		if serveAdminStaticFile(w, r, uiFS, "index.html") {
			return
		}
		apiHandler.ServeHTTP(w, r)
	})
	return adminSecurityHeaders(withRecovery(adminGzip(handler, metricsPath)), securityConfigSource)
}

func serveAdminStaticFile(w http.ResponseWriter, r *http.Request, ui fs.FS, name string) bool {
	if ui == nil || name == "" || strings.Contains(name, "..") {
		return false
	}
	file, err := ui.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return false
	}
	// Do not depend solely on the host's MIME database for release assets.
	// Minimal Linux images can return an empty type for hashed JavaScript files,
	// which browsers reject under the admin nosniff policy.
	if contentType := adminStaticContentType(name); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	setAdminStaticCacheHeaders(w, name)
	if seeker, ok := file.(io.ReadSeeker); ok {
		http.ServeContent(w, r, info.Name(), info.ModTime(), seeker)
		return true
	}
	_, _ = io.Copy(w, file)
	return true
}

func adminStaticContentType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if contentType := mime.TypeByExtension(ext); contentType != "" {
		return contentType
	}
	switch ext {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".wasm":
		return "application/wasm"
	case ".webmanifest":
		return "application/manifest+json"
	default:
		return ""
	}
}

func isAdminStaticAssetPath(path string) bool {
	path = strings.TrimSpace(path)
	return strings.HasPrefix(path, "/assets/") ||
		path == "/favicon.ico" ||
		path == "/cheesewaf-logo.png" ||
		path == "/manifest.webmanifest"
}

func adminEntranceGate(cfg *config.Config, authSecret string, next http.Handler) http.Handler {
	return adminEntranceGateWithClock(cfg, authSecret, next, timekeeper.SystemClock{})
}

func adminEntranceGateWithClock(cfg *config.Config, authSecret string, next http.Handler, clock timekeeper.Clock) http.Handler {
	return adminEntranceGateWithConfigSource(cfg, authSecret, next, clock, func() *config.Config { return cfg })
}

func adminEntranceGateWithConfigSource(cfg *config.Config, authSecret string, next http.Handler, clock timekeeper.Clock, configSource func() *config.Config) http.Handler {
	if clock == nil {
		clock = timekeeper.SystemClock{}
	}
	if configSource == nil {
		configSource = func() *config.Config { return cfg }
	}
	metricsPath := "/metrics"
	metricsPublic := false
	if cfg != nil && cfg.Monitor.Prometheus.Path != "" {
		metricsPath = cfg.Monitor.Prometheus.Path
		metricsPublic = cfg.Monitor.Prometheus.Public
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateCfg := configSource()
		if gateCfg == nil {
			gateCfg = cfg
		}
		if !allowAdminEntranceAt(gateCfg, authSecret, metricsPath, metricsPublic, w, r, clock.Now) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func adminSecurityHeaders(next http.Handler, sources ...func() *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cfg *config.Config
		if len(sources) > 0 && sources[0] != nil {
			cfg = sources[0]()
		}
		w.Header().Set("Content-Security-Policy", adminContentSecurityPolicy(cfg))
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func allowAdminEntrance(cfg *config.Config, authSecret, metricsPath string, metricsPublic bool, w http.ResponseWriter, r *http.Request) bool {
	return allowAdminEntranceAt(cfg, authSecret, metricsPath, metricsPublic, w, r, time.Now)
}

func allowAdminEntranceAt(cfg *config.Config, authSecret, metricsPath string, metricsPublic bool, w http.ResponseWriter, r *http.Request, now func() time.Time) bool {
	if now == nil {
		now = time.Now
	}
	// First-install endpoints perform their own setup-token, completion, and
	// origin checks. Keep those routes reachable so a persisted security entry
	// cannot lock the wizard behind the very gate it is meant to configure.
	// No other API or UI route is included in this allowlist.
	if isFirstInstallPath(r.URL.Path) {
		return true
	}
	if cfg != nil && setup.NeedsSetup(cfg.Setup.DataDir) &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) && isAdminStaticAssetPath(r.URL.Path) {
		return true
	}
	login := config.Default().Console.Login
	if cfg != nil {
		login = cfg.Console.Login
	}
	entry := login.SecurityEntry
	if !entry.Enabled {
		return true
	}
	if entry.Path == "" {
		entry.Path = config.Default().Console.Login.SecurityEntry.Path
	}
	if entry.CookieName == "" {
		entry.CookieName = config.Default().Console.Login.SecurityEntry.CookieName
	}
	// Health / public metrics stay available for probes without the entry cookie.
	if r.URL.Path == "/health" || strings.HasPrefix(r.URL.Path, "/health/") || (metricsPublic && r.URL.Path == metricsPath) {
		return true
	}
	entryPath := cleanAdminEntryPath(entry.Path)
	requestPath := cleanAdminEntryPath(r.URL.Path)
	apiPath := isAdminAPIPath(r.URL.Path, metricsPath)
	secret := adminEntrySecret(authSecret, cfg)
	if secret == "" {
		// Fail closed: never leak the console or API without a binding secret.
		if apiPath {
			writeAdminAPIForbidden(w)
		} else {
			writeAdminTeapot(w)
		}
		return false
	}
	// Entry path is the only way to mint the console gate cookie.
	// Never treat /api/* as an "entry" and never serve SPA/HTML for API denials.
	if requestPath == entryPath {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeAdminTeapot(w)
			return false
		}
		if !issueAdminEntryCookieAtWithTTL(w, r, entry.CookieName, secret, config.AdminSessionTTLFor(cfg), now) {
			writeAdminTeapot(w)
			return false
		}
		loginPath := "/login"
		if r.URL.Query().Get("returnTo") == "/sites" {
			loginPath += "?returnTo=%2Fsites"
		}
		http.Redirect(w, r, loginPath, http.StatusFound)
		return false
	}
	if validAdminEntryCookie(r, entry.CookieName, secret, now) {
		return true
	}
	if apiPath {
		// API is API: JSON 403, never HTML entry / SPA.
		writeAdminAPIForbidden(w)
		return false
	}
	// Console UI without a valid entry cookie.
	writeAdminTeapot(w)
	return false
}

func isFirstInstallPath(path string) bool {
	path = strings.TrimRight(path, "/")
	switch path {
	case "/setup", "/api/setup", "/api/setup/status", "/api/setup/probe", "/api/setup/draft", "/api/setup/integrations/postgres/test", "/api/setup/integrations/victoria/test":
		return true
	}
	return false
}

func writeAdminAPIForbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":{"code":"FORBIDDEN","message":"admin entry required"}}`))
}

func cleanAdminEntryPath(path string) string {
	cleaned := filepath.ToSlash(filepath.Clean("/" + strings.TrimSpace(strings.TrimPrefix(path, "/"))))
	if cleaned == "." || cleaned == "" {
		return "/"
	}
	return cleaned
}

func issueAdminEntryCookie(w http.ResponseWriter, r *http.Request, name, secret string) bool {
	return issueAdminEntryCookieAt(w, r, name, secret, time.Now)
}

func issueAdminEntryCookieAt(w http.ResponseWriter, r *http.Request, name, secret string, now func() time.Time) bool {
	return issueAdminEntryCookieAtWithTTL(w, r, name, secret, config.AdminSessionTTL, now)
}

func issueAdminEntryCookieAtWithTTL(w http.ResponseWriter, r *http.Request, name, secret string, ttl time.Duration, now func() time.Time) bool {
	if now == nil {
		now = time.Now
	}
	if ttl <= 0 {
		ttl = config.AdminSessionTTL
	}
	expires := now().UTC().Add(ttl)
	nonceBytes := make([]byte, 16)
	if _, err := readAdminEntryNonce(nonceBytes); err != nil {
		return false
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	value := signedAdminEntryValue(secret, r.UserAgent(), expires.Unix(), nonce)
	middleware.WriteCookie(w, r, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(ttl / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return true
}

func validAdminEntryCookie(r *http.Request, name, secret string, now func() time.Time) bool {
	if now == nil {
		now = time.Now
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 {
		return false
	}
	expiresUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || expiresUnix <= now().UTC().Unix() {
		return false
	}
	want := signedAdminEntryValue(secret, r.UserAgent(), expiresUnix, parts[1])
	return hmac.Equal([]byte(want), []byte(cookie.Value))
}

func signedAdminEntryValue(secret, userAgent string, expires int64, nonce string) string {
	base := fmt.Sprintf("%d.%s", expires, nonce)
	mac := hmac.New(sha256.New, []byte(secret))
	for _, item := range []string{"cheesewaf-admin-entry-v1", userAgent, base} {
		_, _ = mac.Write([]byte(item))
		_, _ = mac.Write([]byte{'\n'})
	}
	return base + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func adminEntrySecret(authSecret string, cfg *config.Config) string {
	if authSecret != "" {
		return authSecret
	}
	if cfg != nil && !config.IsWeakBotSecret(cfg.Protection.Bot.Secret) {
		return cfg.Protection.Bot.Secret
	}
	return ""
}

func writeAdminTeapot(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTeapot)
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>418 I'm a teapot</title></head>
<body>
<center><h1>418 I'm a teapot</h1></center>
<hr><center>nginx</center>
</body>
</html>`))
}

func setAdminStaticCacheHeaders(w http.ResponseWriter, path string) {
	normalized := filepath.ToSlash(path)
	if strings.HasPrefix(normalized, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
}

func adminGzip(next http.Handler, metricsPath string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !adminShouldGzip(r, metricsPath) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Del("Content-Length")
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		defer gz.Close()
		next.ServeHTTP(gzipResponseWriter{ResponseWriter: w, writer: gz}, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	writer *gzip.Writer
}

func (w gzipResponseWriter) WriteHeader(status int) {
	w.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(status)
}

func (w gzipResponseWriter) Write(data []byte) (int, error) {
	w.Header().Del("Content-Length")
	return w.writer.Write(data)
}

func (w gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func adminShouldGzip(r *http.Request, metricsPath string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		return false
	}
	if r.URL.Path == "/health" || strings.HasPrefix(r.URL.Path, "/health/") || r.URL.Path == metricsPath || strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(r.URL.Path))
	switch ext {
	case "", ".html", ".js", ".css", ".json", ".svg", ".txt", ".wasm":
		return true
	default:
		return false
	}
}

func adminContentSecurityPolicy(configs ...*config.Config) string {
	scriptSources := "script-src 'self'"
	connectSources := []string{"'self'", "ws:", "wss:"}
	if len(configs) > 0 && configs[0] != nil {
		cfg := configs[0]
		if cfg.Console.Login.CAPTCHA.Enabled && strings.EqualFold(strings.TrimSpace(cfg.Console.Login.CAPTCHA.Provider), "cap") {
			scriptSources += " 'wasm-unsafe-eval'"
			capConfig := cfg.CAPTCHAProviders.Cap
			for _, resource := range []string{capConfig.APIEndpoint, capConfig.WASMURL, capConfig.HashWXURL} {
				if origin := captcha.CapResourceOrigin(resource); origin != "" {
					duplicate := false
					for _, source := range connectSources {
						duplicate = duplicate || source == origin
					}
					if !duplicate {
						connectSources = append(connectSources, origin)
					}
				}
			}
		}
	}
	return strings.Join([]string{
		"default-src 'self'",
		"base-uri 'none'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"form-action 'self'",
		scriptSources,
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: blob: https: http:",
		"font-src 'self' data:",
		"connect-src " + strings.Join(connectSources, " "),
		"worker-src 'self' blob:",
		"manifest-src 'self'",
		"media-src 'self' data: blob: https: http:",
	}, "; ")
}

// isAdminAPIPath reports machine-readable admin endpoints that must never receive
// SPA/login HTML. Public metrics stay open at the entrance gate; private metrics
// require a valid entry cookie and deny with JSON 403 via writeAdminAPIForbidden.
func isAdminAPIPath(path, metricsPath string) bool {
	if path == "/api" || strings.HasPrefix(path, "/api/") {
		return true
	}
	if path == "/health" || strings.HasPrefix(path, "/health/") {
		return true
	}
	if metricsPath != "" && path == metricsPath {
		return true
	}
	return false
}

func resolveAdminUIFS() (fs.FS, string) {
	if dir := resolveWebDir(); dir != "" {
		return os.DirFS(dir), dir
	}
	if embedded, ok := webui.FS(); ok {
		return embedded, "embedded"
	}
	return nil, ""
}

func resolveWebDir() string {
	candidates := []string{
		os.Getenv("CHEESEWAF_WEB_DIR"),
	}
	if executable, err := executablePath(); err == nil && strings.TrimSpace(executable) != "" {
		executableDir := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(executableDir, "web", "dist"),
			filepath.Join(executableDir, "web"),
		)
	}
	if strings.TrimSpace(configPath) != "" {
		configDir := filepath.Dir(configPath)
		candidates = append(candidates,
			filepath.Join(configDir, "web", "dist"),
			filepath.Join(configDir, "..", "web", "dist"),
		)
	}
	candidates = append(candidates,
		"/usr/share/cheesewaf/web",
		"/opt/cheesewaf/web/dist",
		filepath.Join("web", "dist"),
		filepath.Join(".", "web", "dist"),
	)
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		index := filepath.Join(candidate, "index.html")
		if info, err := os.Stat(index); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func startRemoteWrite(ctx context.Context, cfg *config.Config, store storage.Store, sink storage.LogSink, startedAt time.Time, hub *realtime.Hub, registry *monitornotify.Registry) {
	if cfg == nil || (!cfg.Monitor.RemoteWrite.Enabled && !cfg.Monitor.Alerts.Enabled) {
		return
	}
	writer := monitor.NewRemoteWriter(cfg.Monitor.RemoteWrite, nil)
	alerter := monitor.NewAlerter(cfg.Monitor.Alerts)
	notifiers := monitornotify.NewManagerWithRegistry(cfg.Monitor.Notifiers, registry)
	interval := cfg.Monitor.RemoteWrite.Interval
	if interval < minimumMonitorCollectionInterval {
		interval = minimumMonitorCollectionInterval
	}
	dirSizes := newDirectorySizeCache(monitorDirectorySizeCacheTTL)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				diskUsage := map[string]int64{
					"data": dirSizes.size(cfg.Setup.DataDir, now),
					"logs": dirSizes.size(filepath.Dir(cfg.Logging.Output.File.Path), now),
				}
				snapshot := collectScheduledSnapshot(ctx, sink, alerter, startedAt, len(cfg.Sites), diskUsage)
				if err := writer.Push(ctx, snapshot); err != nil {
					log.Printf("monitor collection: remote write failed: %v", err)
				}
				alerts := alerter.Evaluate(snapshot)
				publishMonitorEvents(ctx, hub, snapshot, alerts)
				if err := monitornotify.PersistAlerts(ctx, store, alerts); err != nil {
					log.Printf("monitor collection: alert persistence failed: %v", err)
				}
				if err := notifiers.Notify(ctx, alerts); err != nil {
					log.Printf("monitor collection: notifier delivery failed: %v", err)
				}
			}
		}
	}()
}

func collectScheduledSnapshot(ctx context.Context, sink storage.LogSink, alerter *monitor.Alerter, startedAt time.Time, sites int, diskUsage map[string]int64) monitor.Snapshot {
	requests, blocked, challenges, exact := exactMonitorLogTotals(ctx, sink)
	// Only sample on the exact-totals path if a rule needs it. Otherwise
	// the fallback sample already supplies both counters and rule inputs.
	var logs []storage.LogEntry
	if !exact || alerter.NeedsLogSample() {
		if sink == nil {
			log.Printf("monitor collection: log sink is unavailable")
		} else if queried, _, err := sink.Query(ctx, storage.LogFilter{Limit: monitor.LogSampleLimit}); err != nil {
			log.Printf("monitor collection: log sink query failed: %v", err)
		} else {
			logs = queried
		}
	}
	snapshot := monitor.Collect(startedAt, sites, logs, diskUsage)
	if exact {
		snapshot.Requests = intFromMonitorTotal(requests)
		snapshot.Blocked = intFromMonitorTotal(blocked)
		snapshot.Challenges = intFromMonitorTotal(challenges)
	}
	return snapshot
}

func exactMonitorLogTotals(ctx context.Context, sink storage.LogSink) (requests, blocked, challenges int64, ok bool) {
	totals, supported, err := storage.ReadLogTotals(ctx, sink)
	if err != nil || !supported {
		return 0, 0, 0, false
	}
	return totals.Requests, totals.Blocked, totals.Challenges, true
}

func intFromMonitorTotal(value int64) int {
	if value <= 0 {
		return 0
	}
	maxInt := int64(^uint(0) >> 1)
	if value > maxInt {
		return int(maxInt)
	}
	return int(value)
}

func publishMonitorEvents(ctx context.Context, hub *realtime.Hub, snapshot monitor.Snapshot, alerts []monitor.Alert) {
	if hub == nil {
		return
	}
	hub.Broadcast(ctx, &realtime.Message{Type: realtime.MsgStats, Payload: snapshot})
	for index := range alerts {
		hub.Broadcast(ctx, &realtime.Message{Type: realtime.MsgAlert, Payload: alerts[index]})
	}
}

func serviceDirSize(root string) int64 {
	if root == "" {
		return 0
	}
	var total int64
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err == nil {
			total += info.Size()
		}
		_ = path
		return nil
	})
	return total
}

func buildPipeline(cfg *config.Config) (*engine.Pipeline, error) {
	// Atomic registration is safe while site hot reloads rebuild the pipeline.
	engine.SetDetectionBudgetExhaustedHook(func() {
		semantic.ProcessMetrics().RecordBudgetExhausted()
	})
	var detectors []engine.Detector
	if len(cfg.Sites) == 0 {
		return engine.NewPipeline(), nil
	}
	for _, site := range cfg.Sites {
		if !site.Enabled || !site.WAF.Enabled || site.WAF.Mode == "off" {
			continue
		}
		switches := site.WAF.SemanticEngines
		// The guard checks specific endpoints and request shapes, not whole
		// semantic categories. It can only inherit or soften the site's mode.
		if site.WAF.AttackGuard != "off" {
			mode := site.WAF.Mode
			if site.WAF.AttackGuard == "monitor" || config.EffectiveParanoiaLevel(site.WAF.ParanoiaLevel) == 0 {
				mode = "monitor"
			}
			detectors = append(detectors, siteScopedDetector{siteID: site.ID, detector: attackguard.New(mode)})
		}
		if compiled, err := enginerules.FromConfig(site.WAF.CustomRules); err != nil {
			return nil, err
		} else if len(compiled) > 0 {
			detectors = append(detectors, siteScopedDetector{siteID: site.ID, detector: enginerules.New(compiled)})
		}
		if site.WAF.PHP2Shell.IsEnabled() {
			detectors = append(detectors, siteScopedDetector{
				siteID: site.ID,
				detector: php2shell.New(php2shell.Config{
					Enabled:               true,
					MaxParts:              site.WAF.PHP2Shell.MaxParts,
					MaxArrayDepth:         site.WAF.PHP2Shell.MaxArrayDepth,
					MaxEmptyFilenameParts: site.WAF.PHP2Shell.MaxEmptyFilenameParts,
					BlockUploadProgress:   site.WAF.PHP2Shell.BlockUploadProgress,
					BlockAllMultipart:     site.WAF.PHP2Shell.BlockAllMultipart,
					AllowPaths:            site.WAF.PHP2Shell.AllowPaths,
				}),
			})
		}
		// Single decision path: staged Analyzer covers all enabled categories.
		// Standalone SQL/XSS/RCE/LFI/XXE/SSRF detectors are intentionally not
		// mounted here to avoid double-scan cost and divergent FP behavior.
		var semanticCategories []string
		if switches.SQL {
			semanticCategories = append(semanticCategories, "sqli")
		}
		if switches.XSS {
			semanticCategories = append(semanticCategories, "xss")
		}
		if switches.RCE {
			semanticCategories = append(semanticCategories, "rce")
			// RCE is the production switch for the higher-confidence command
			// execution families that share the same response action. Keep their
			// categories distinct so telemetry and policy routing remain useful.
			semanticCategories = append(semanticCategories, "log4shell")
			detectors = append(detectors, siteScopedDetector{
				siteID: site.ID,
				detector: webshellprotect.NewDetector(webshellprotect.DetectorConfig{
					Mode: site.WAF.Mode,
				}),
			})
		}
		if switches.LFI {
			semanticCategories = append(semanticCategories, "lfi")
		}
		if switches.XXE {
			semanticCategories = append(semanticCategories, "xxe")
		}
		if switches.SSRF {
			semanticCategories = append(semanticCategories, "ssrf")
		}
		if switches.NoSQL {
			semanticCategories = append(semanticCategories, "nosqli")
		}
		if switches.SSTI {
			semanticCategories = append(semanticCategories, "ssti")
		}
		// Webshell is its own switch: the analyzer's webshell category was
		// never mounted, so the only production webshell coverage was the
		// upload scanner mounted under RCE.
		if switches.Webshell {
			semanticCategories = append(semanticCategories, "webshell")
		}
		if len(semanticCategories) > 0 {
			paranoiaLevel := config.EffectiveParanoiaLevel(site.WAF.ParanoiaLevel)
			analyzer := semantic.NewAnalyzer(site.WAF.Mode, paranoiaLevel, semanticCategories...)
			analyzer.SetAllowlists(site.WAF.SemanticPolicy.PathAllowlist, site.WAF.SemanticPolicy.ParamAllowlist)
			analyzer.SetDecodeDepth(config.ResolveDecodeDepth(site.WAF.SemanticPolicy.DecodeDepth))
			fmt.Printf("semantic analyzer initialized: site_id=%s paranoia_level=%d\n", site.ID, paranoiaLevel)
			detectors = append(detectors, siteScopedDetector{
				siteID:   site.ID,
				detector: analyzer,
			})
		}
	}
	return engine.NewPipeline(detectors...), nil
}

type siteScopedDetector struct {
	siteID   string
	detector engine.Detector
}

func (d siteScopedDetector) DetectionSiteID() string {
	return d.siteID
}

func (d siteScopedDetector) ID() string {
	return d.detector.ID()
}

func (d siteScopedDetector) Name() string {
	return d.detector.Name()
}

func (d siteScopedDetector) Priority() int {
	return d.detector.Priority()
}

func (d siteScopedDetector) Detect(ctx context.Context, reqCtx *engine.RequestContext) (*engine.DetectionResult, error) {
	if reqCtx == nil || reqCtx.SiteID != d.siteID {
		return nil, nil
	}
	return d.detector.Detect(ctx, reqCtx)
}

func loadConfig() (*config.Config, string, error) {
	if _, err := os.Stat(configPath); err == nil {
		cfg, err := config.Load(configPath)
		if err != nil {
			return nil, configPath, err
		}
		return cfg, configPath, nil
	}
	if _, err := os.Stat(configPath); err != nil && !os.IsNotExist(err) {
		return nil, configPath, fmt.Errorf("read config: %w", err)
	}
	if configPath != "" && configExplicit {
		return nil, configPath, fmt.Errorf("explicit config %q does not exist", configPath)
	}
	bundle, err := setup.EnsureDefaults(setup.DefaultOptions{
		DataDir:    dataDir,
		ConfigPath: setup.DefaultConfigPath(dataDir),
	})
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.Load(bundle.Paths.ConfigFile)
	if err != nil {
		return nil, bundle.Paths.ConfigFile, err
	}
	return cfg, bundle.Paths.ConfigFile, nil
}

func adminTLSConfig(cfg config.AdminTLSConfig, interconnect ...config.InterconnectConfig) (*tls.Config, string, error) {
	if !cfg.Enabled {
		return nil, "http", nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, "", fmt.Errorf("load admin TLS certificate: %w", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	// Heartbeats can be posted to the admin listener. Request and verify a
	// cluster client cert when present so handler VerifiedChains is populated;
	// browsers without a client cert still connect.
	if len(interconnect) > 0 && interconnect[0].MTLSRequired {
		caPath := strings.TrimSpace(interconnect[0].CAFile)
		if caPath != "" {
			caPEM, err := os.ReadFile(caPath)
			if err != nil {
				return nil, "", fmt.Errorf("read cluster mTLS CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, "", fmt.Errorf("parse cluster mTLS CA %s", caPath)
			}
			tlsConfig.ClientCAs = pool
			tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}
	return tlsConfig, "https", nil
}

func ensureAdminTLSCertificate(cfg *config.Config) error {
	if cfg == nil || !cfg.Server.AdminTLS.Enabled || !cfg.Server.AdminTLS.SelfSigned {
		return nil
	}
	certExists, err := regularFileExists(cfg.Server.AdminTLS.CertFile)
	if err != nil {
		return fmt.Errorf("inspect admin TLS certificate: %w", err)
	}
	keyExists, err := regularFileExists(cfg.Server.AdminTLS.KeyFile)
	if err != nil {
		return fmt.Errorf("inspect admin TLS private key: %w", err)
	}
	if certExists && keyExists {
		return nil
	}

	hosts := append([]string(nil), setup.DefaultCertificateHosts...)
	if host, _, splitErr := net.SplitHostPort(cfg.Server.AdminListen); splitErr == nil {
		host = strings.TrimSpace(strings.Trim(host, "[]"))
		if ip := net.ParseIP(host); ip == nil || !ip.IsUnspecified() {
			if host != "" {
				hosts = append(hosts, host)
			}
		}
	}
	if hostname, hostnameErr := os.Hostname(); hostnameErr == nil && strings.TrimSpace(hostname) != "" {
		hosts = append(hosts, hostname)
	}
	if advertised := strings.TrimSpace(os.Getenv("CHEESEWAF_ADMIN_PUBLIC_HOST")); advertised != "" {
		hosts = append(hosts, strings.Trim(advertised, "[]"))
	}
	if err := setup.GenerateSelfSignedCertificate(
		cfg.Server.AdminTLS.CertFile,
		cfg.Server.AdminTLS.KeyFile,
		hosts,
		825*24*time.Hour,
	); err != nil {
		return fmt.Errorf("generate self-signed admin TLS certificate: %w", err)
	}
	return nil
}

func regularFileExists(path string) (bool, error) {
	info, err := os.Lstat(strings.TrimSpace(path))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	return true, nil
}

func repairRuntimeConfig(path string, cfg *config.Config) error {
	if cfg == nil || !config.IsWeakBotSecret(cfg.Protection.Bot.Secret) {
		return nil
	}
	runtimeSecretPath := filepath.Join(cfg.Setup.RuntimeDir, "bot_secret")
	if secret, err := readRuntimeBotSecret(runtimeSecretPath); err == nil {
		cfg.Protection.Bot.Secret = secret
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("load runtime Bot challenge secret: %w", err)
	}

	changed, err := config.EnsureRuntimeSecrets(cfg)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if err := writeRuntimeBotSecret(runtimeSecretPath, cfg.Protection.Bot.Secret); err != nil {
		return fmt.Errorf("persist runtime Bot challenge secret: %w", err)
	}
	fmt.Printf("CheeseWAF rotated weak Bot challenge secret and stored it in the runtime directory\n")
	return nil
}

func readRuntimeBotSecret(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("runtime Bot challenge secret is not a regular file")
	}
	if info.Size() < 32 || info.Size() > 256 {
		return "", fmt.Errorf("runtime Bot challenge secret has invalid size")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(raw))
	if len(secret) < 32 || len(secret) > 256 || config.IsWeakBotSecret(secret) {
		return "", fmt.Errorf("runtime Bot challenge secret is invalid")
	}
	return secret, nil
}

func writeRuntimeBotSecret(path, secret string) error {
	if len(strings.TrimSpace(secret)) < 32 || len(secret) > 256 || config.IsWeakBotSecret(secret) {
		return fmt.Errorf("runtime Bot challenge secret is invalid")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".bot_secret-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.WriteString(secret + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func seedSites(ctx context.Context, store storage.Store, cfg *config.Config) error {
	existing, err := store.ListSites(ctx)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return nil
	}
	for _, siteCfg := range cfg.Sites {
		upstreams := make([]string, 0, len(siteCfg.Upstreams))
		for _, upstream := range siteCfg.Upstreams {
			upstreams = append(upstreams, upstream.Address)
		}
		site := storage.SiteFromConfig(siteCfg)
		site.Upstreams = upstreams
		if err := store.CreateSite(ctx, &site); err != nil {
			return err
		}
	}
	return nil
}

func pidPath(runtimeDir string) string {
	if runtimeDir == "" {
		runtimeDir = filepath.Join(dataDir, "run")
	}
	return filepath.Join(runtimeDir, "cheesewaf.pid")
}

func removePID(runtimeDir string) {
	_ = os.Remove(pidPath(runtimeDir))
}

// ServiceStatusSnapshot is the CLI/GUI-visible process state for CheeseWAF.
// GUI and TUI must use this rather than inventing a second status model.
type ServiceStatusSnapshot struct {
	RuntimeDir string
	PIDPath    string
	PID        int
	HasPIDFile bool
	Running    bool
	Stale      bool
}

// serviceStatusSnapshot is the historical unexported alias used inside this package.
type serviceStatusSnapshot = ServiceStatusSnapshot

// ConfigurePaths sets the package-level config/data paths used by status/stop
// helpers. Desktop controllers must call this before InspectServiceStatus.
func ConfigurePaths(configFile, dataDirectory string) {
	if configFile != "" {
		configPath = configFile
	}
	if dataDirectory != "" {
		dataDir = dataDirectory
	}
}

// InspectServiceStatus returns whether CheeseWAF appears to be running based on
// the configured runtime PID file. Safe for concurrent GUI polling.
func InspectServiceStatus() (ServiceStatusSnapshot, error) {
	return inspectServiceStatus()
}

// StopRunningService stops a live CheeseWAF process (or cleans a stale PID file).
// It reuses the same semantics as `cheesewaf stop`.
func StopRunningService() (ServiceStatusSnapshot, error) {
	snapshot, err := inspectServiceStatus()
	if err != nil {
		return snapshot, err
	}
	if !snapshot.HasPIDFile {
		return snapshot, nil
	}
	if snapshot.Stale {
		_ = removePIDIfMatches(snapshot.RuntimeDir, snapshot.PID)
		snapshot.HasPIDFile = false
		snapshot.Stale = false
		snapshot.Running = false
		snapshot.PID = 0
		return snapshot, nil
	}
	record, err := readPIDRecord(snapshot.RuntimeDir)
	if err != nil {
		return snapshot, err
	}
	if err := stopProcess(snapshot.PID, record.Executable); err != nil {
		return snapshot, err
	}
	_ = removePIDIfMatches(snapshot.RuntimeDir, snapshot.PID)
	snapshot.HasPIDFile = false
	snapshot.Running = false
	snapshot.PID = 0
	return snapshot, nil
}

func authSecretPath(baseDir string) string {
	if baseDir == "" {
		baseDir = dataDir
	}
	return filepath.Join(baseDir, "auth.key")
}

func ensureAuthSecret(baseDir string) (string, error) {
	path := authSecretPath(baseDir)
	if secret, err := readAuthSecretEventually(path); err == nil {
		return secret, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return readAuthSecretEventually(path)
		}
		return "", err
	}
	if err := protectAuthSecretFile(path); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := file.WriteString(secret); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	return secret, nil
}

var errAuthSecretPending = errors.New("auth secret has invalid size 0")

func readAuthSecretEventually(path string) (string, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		secret, err := readAuthSecret(path)
		if !errors.Is(err, errAuthSecretPending) {
			return secret, err
		}
		time.Sleep(2 * time.Millisecond)
	}
	return "", errAuthSecretPending
}

func readAuthSecret(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("auth secret is not a regular file")
	}
	// Creation reserves the name before applying the ACL and writing bytes.
	// Decide whether to retry from this same snapshot: a second stat could
	// already see the completed file after observing a provisional Windows ACL.
	if info.Size() == 0 {
		return "", errAuthSecretPending
	}
	if err := validateAuthSecretFilePermissions(path, info); err != nil {
		return "", err
	}
	if info.Size() < 32 || info.Size() > 256 {
		return "", fmt.Errorf("auth secret has invalid size %d", info.Size())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(raw))
	if len(secret) < 32 || len(secret) > 256 || secret == "" {
		return "", fmt.Errorf("auth secret has invalid contents")
	}
	return secret, nil
}

func readPID() (int, error) {
	runtimeDir, err := resolveRuntimeDirForCLI()
	if err != nil {
		return 0, err
	}
	return readPIDFromRuntimeDir(runtimeDir)
}

func readPIDFromRuntimeDir(runtimeDir string) (int, error) {
	record, err := readPIDRecord(runtimeDir)
	if err != nil {
		return 0, err
	}
	return record.PID, nil
}

func resolveRuntimeDirForCLI() (string, error) {
	if configPath != "" {
		if _, err := os.Stat(configPath); err == nil {
			cfg, err := config.Load(configPath)
			if err != nil {
				return "", err
			}
			if err := applyCLIDataDir(cfg, dataDir); err != nil {
				return "", err
			}
			if cfg.Setup.RuntimeDir != "" {
				return filepath.Clean(cfg.Setup.RuntimeDir), nil
			}
			if cfg.Setup.DataDir != "" {
				return filepath.Join(filepath.Clean(cfg.Setup.DataDir), "run"), nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(abs, "run"), nil
}

func inspectServiceStatus() (serviceStatusSnapshot, error) {
	runtimeDir, err := resolveRuntimeDirForCLI()
	if err != nil {
		return serviceStatusSnapshot{}, err
	}
	snapshot := serviceStatusSnapshot{
		RuntimeDir: runtimeDir,
		PIDPath:    pidPath(runtimeDir),
	}
	record, err := readPIDRecord(runtimeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snapshot, nil
		}
		return snapshot, err
	}
	snapshot.HasPIDFile = true
	snapshot.PID = record.PID
	running, err := processRunning(record.PID)
	if err != nil {
		return snapshot, err
	}
	if running && record.Executable != "" {
		matches, identityErr := processIdentityMatches(record.PID, record.Executable)
		if identityErr != nil {
			return snapshot, identityErr
		}
		if !matches {
			running = false
		}
	}
	snapshot.Running = running
	snapshot.Stale = !running
	return snapshot, nil
}
