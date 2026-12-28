package handler

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/acme"
	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/api/dto"
	"github.com/LaokeQwQ/CheeseWAF/internal/api/middleware"
	"github.com/LaokeQwQ/CheeseWAF/internal/audit"
	"github.com/LaokeQwQ/CheeseWAF/internal/blockpage"
	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
	captchaassets "github.com/LaokeQwQ/CheeseWAF/internal/captcha/assets"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/consensus"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/deploy"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/identity"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/orchestrate"
	"github.com/LaokeQwQ/CheeseWAF/internal/cluster/traffic"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/controlplane/desiredstate"
	"github.com/LaokeQwQ/CheeseWAF/internal/cwedp/consumer"
	"github.com/LaokeQwQ/CheeseWAF/internal/fsguard"
	accountidentity "github.com/LaokeQwQ/CheeseWAF/internal/identity"
	monitornotify "github.com/LaokeQwQ/CheeseWAF/internal/monitor/notifier"
	"github.com/LaokeQwQ/CheeseWAF/internal/netlease"
	"github.com/LaokeQwQ/CheeseWAF/internal/ota"
	"github.com/LaokeQwQ/CheeseWAF/internal/passkey"
	protectionip "github.com/LaokeQwQ/CheeseWAF/internal/protection/ip"
	"github.com/LaokeQwQ/CheeseWAF/internal/realtime"
	"github.com/LaokeQwQ/CheeseWAF/internal/review"
	"github.com/LaokeQwQ/CheeseWAF/internal/setup"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/LaokeQwQ/CheeseWAF/internal/timekeeper"
	"github.com/LaokeQwQ/CheeseWAF/internal/version"
	"golang.org/x/crypto/bcrypt"
)

type Handler struct {
	Config                *config.Config
	configCurrent         atomic.Pointer[config.Config]
	ConfigPath            string
	Store                 storage.Store
	Sink                  storage.LogSink
	Tokens                *middleware.TokenManager
	Secret                string
	Auditor               *middleware.Auditor
	AssistantApprovals    *ai.ApprovalStore
	AssistantGateApproval *ai.GateApprovalAdapter
	clusterApproval       *ApprovalHTTPHandler
	Realtime              *realtime.Hub
	approvalStoreError    error
	TwoFAState            *twoFAState
	ClusterIdentity       *identity.MemoryIdentityService
	ClusterDeployTasks    *deploy.TaskManager
	ClusterDeployAuth     *deploy.AuthorizationStore
	ClusterDeployRunner   deploy.TaskRunner
	ClusterHeartbeats     *cluster.HeartbeatRegistry
	clusterRolling        *orchestrate.RollingManager
	clusterTraffic        *traffic.Scheduler
	clusterTrafficMu      sync.Mutex
	clusterJoinLimiter    *simpleRateLimiter
	clusterJoinLimiterMu  sync.Mutex
	clusterConsensus      *consensus.Coordinator
	clusterConsensusMu    sync.Mutex
	ACMEIssuer            acme.Issuer
	TimeSync              TimeSyncService
	OTAClient             OTAClient
	OTAState              OTAStateReader
	TemporaryHTTPExecutor netlease.TemporaryHTTPExecutor
	CWEDPDownload         consumer.Executor
	CRPActivation         CRPActivationExecutor
	LoginCAPTCHAState     *loginCAPTCHAState
	Passkey               *passkey.Service
	PasskeyStore          passkey.Store
	// passkeyMu guards Passkey: the system API can rebuild it after the console
	// changes RPID or origins, so readers must not race the swap.
	passkeyMu      sync.RWMutex
	passkeyFactory func(config.PasskeyConfig) (*passkey.Service, error)

	// Durable audit wiring: the appender is the canonical metadata-only
	// journal, and RequireAuditRuntime makes production refuse to start
	// without it.
	AuditRuntime           audit.EventAppender
	AuditPolicyEpoch       uint64
	RequireAuditRuntime    bool
	CAPTCHAAssets          captchaassets.Store
	CAPTCHAAssetReferences *captchaassets.ReferenceManager
	CAPTCHAAssetInitError  error
	captchaAssetRuntime    atomic.Pointer[captchaAssetRuntime]
	behaviorCAPTCHAOnce    sync.Once
	behaviorCAPTCHAState   *botChallengeStore
	loginCAPTCHASecretMu   sync.Mutex
	loginCAPTCHASecret     string
	clusterIdentityMu      sync.Mutex
	clusterDeployTasksMu   sync.Mutex
	clusterDeployAuthMu    sync.Mutex
	clusterDeployPending   map[string]deploy.AuthorizationTarget
	clusterHeartbeatsMu    sync.Mutex
	configCompatMu         sync.RWMutex
	configMutationMu       sync.RWMutex
	configPersistMu        sync.Mutex
	// protectionMaterializationMu serializes the multi-step desired-state
	// transaction with every ordinary local config mutation. A policy commit
	// must not persist/apply/publish a stale full snapshot over an unrelated
	// configuration change that happens halfway through materialization.
	protectionMaterializationMu    sync.RWMutex
	siteMutationMu                 review.SiteMutationLock
	managementTokenFlushInterval   time.Duration
	managementTokenScheduleMu      sync.Mutex
	managementTokenCleanupAt       time.Time
	managementTokenFirstCreation   time.Time
	managementTokenLastCreation    time.Time
	managementTokenCleanupRunning  bool
	managementTokenCleanupStarted  bool
	managementTokenConfirmationsMu sync.Mutex
	managementTokenConfirmations   map[string]time.Time
	// managementTokenConfirmationVerifier is intentionally nil in the current
	// runtime. A production wiring layer must provide password/TOTP, warning
	// delay and local-session checks before non-expiring tokens are enabled.
	managementTokenConfirmationVerifier ManagementTokenConfirmationVerifier
	acmeRenewMu                         sync.Mutex
	acmeRenewCancel                     context.CancelFunc
	// otaCache keeps the last read-only OTA check for ota.check_interval so a
	// console poll cannot hammer the release origin.
	otaCacheMu      sync.Mutex
	otaCache        map[string]any
	otaCacheChannel string
	otaCacheAt      time.Time
	// otaInFlight shares one origin check per channel: console tabs that open
	// together must not each hit the release server.
	otaInFlight               map[string]chan struct{}
	configWriteFrozen         bool
	configFreezeReason        string
	userMutationMu            sync.Mutex
	now                       func() time.Time
	StartedAt                 time.Time
	SetupToken                string
	SetupTokenSource          setup.TokenSource
	SetupDrafts               *setup.DraftStore
	runSetupProbe             func(context.Context, string) setup.ProbeResult
	geoipMu                   sync.Mutex
	geoipCacheKey             string
	geoipPolicy               *protectionip.GeoIPPolicy
	geoipErrorKey             string
	geoipRetryAfter           time.Time
	diskUsageMu               sync.Mutex
	diskUsageCache            map[string]cachedDirSize
	memoryStatsMu             sync.Mutex
	memoryAlloc               uint64
	memoryStatsAt             time.Time
	sessionPruneMu            sync.Mutex
	nextSessionPrune          time.Time
	OnSitesChanged            func([]config.SiteConfig) error
	OnEdgeChanged             func(config.EdgeConfig) error
	OnProtectionChanged       func(config.ProtectionConfig) error
	OnCAPTCHAProvidersChanged func(config.CAPTCHAProvidersConfig) error
	// Both policy seams are intentionally supplied only by the process that
	// owns control-plane coordination and node-local materialization. A nil
	// consumer is fail-closed; HTTP and AI policy writes never fall back to a
	// local YAML-only mutation.
	protectionPolicyMutator            desiredstate.ProtectionPolicyMutator
	protectionPolicyCoordinator        ProtectionPolicyCoordinatorConsumer
	requireProtectionPolicyCoordinator bool
	OnAPISecChanged                    func(config.APISecConfig) error
	OnBlockPageChanged                 func(config.BlockPageConfig) error
	OnTimeSyncChanged                  func(config.TimeSyncConfig) error
	// OnServerChanged applies server-scoped settings that can take effect
	// without rebinding listeners. The adapter credential is the current case:
	// rotating server.adapter_token must reach the running handler.
	OnServerChanged func(config.ServerConfig) error
	// NotifierRegistry carries the plugin-index pack table into notification
	// paths that are not built from the monitoring manager (ACME alerts).
	NotifierRegistry *monitornotify.Registry
	// OnConfigChanged publishes a completed setup/config snapshot to the
	// serving composition root. Setup changes the entrance gate itself.
	OnConfigChanged func(*config.Config) error
}

type captchaAssetRuntime struct {
	store      captchaassets.Store
	references *captchaassets.ReferenceManager
	limits     config.CAPTCHAAssetLimits
	config     config.CAPTCHAAssetsConfig
	mu         sync.Mutex
	users      int
	retired    bool
	closed     bool
}

func (r *captchaAssetRuntime) acquire() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retired {
		return false
	}
	r.users++
	return true
}

func (r *captchaAssetRuntime) release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.users == 0 {
		r.mu.Unlock()
		return
	}
	r.users--
	closeStore := r.retired && r.users == 0 && !r.closed
	if closeStore {
		r.closed = true
	}
	r.mu.Unlock()
	if closeStore {
		closeCAPTCHAAssetStore(r.store)
	}
}

func (r *captchaAssetRuntime) retire() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.retired = true
	closeStore := r.users == 0 && !r.closed
	if closeStore {
		r.closed = true
	}
	r.mu.Unlock()
	if closeStore {
		closeCAPTCHAAssetStore(r.store)
	}
}

func closeCAPTCHAAssetStore(store captchaassets.Store) {
	if closer, ok := store.(io.Closer); ok {
		_ = closer.Close()
	}
}

// passkey returns the current WebAuthn service. Callers must not hold the
// pointer across a settings save.
func (h *Handler) passkey() *passkey.Service {
	if h == nil {
		return nil
	}
	h.passkeyMu.RLock()
	defer h.passkeyMu.RUnlock()
	return h.Passkey
}

// applyPasskeyChange rebuilds the WebAuthn service after the console updates
// RPID, origins, or the enabled flag; a restart-only deployment is rejected
// instead of advertising settings the running service does not use.
func (h *Handler) applyPasskeyChange(next config.PasskeyConfig) error {
	if h == nil {
		return nil
	}
	h.passkeyMu.RLock()
	current := h.Passkey
	factory := h.passkeyFactory
	h.passkeyMu.RUnlock()
	if !next.Enabled {
		if current == nil {
			return nil
		}
	} else if current != nil && passkeySettingsMatch(current.Config(), next) {
		return nil
	}
	if factory == nil {
		return fmt.Errorf("console.login.passkey changes require a restart")
	}
	service, err := factory(next)
	if err != nil {
		return fmt.Errorf("rebuild passkey service: %w", err)
	}
	h.passkeyMu.Lock()
	h.Passkey = service
	h.passkeyMu.Unlock()
	return nil
}

// passkeySettingsMatch reports whether a running service already uses the
// configured relying-party settings, so an unrelated console save is a no-op.
func passkeySettingsMatch(running passkey.Config, next config.PasskeyConfig) bool {
	return running.RPDisplayName == next.RPDisplayName &&
		running.RPID == next.RPID &&
		strings.Join(running.RPOrigins, "\x00") == strings.Join(next.RPOrigins, "\x00") &&
		running.AllowInsecureLocalhost == next.AllowInsecureLocalhost
}

func (h *Handler) nowUTC() time.Time {
	if h != nil && h.now != nil {
		return h.now().UTC()
	}
	return time.Now().UTC()
}

type simpleRateLimiter struct {
	mu       sync.Mutex
	window   time.Duration
	capacity int
	maxKeys  int
	buckets  map[string]*list.Element
	order    *list.List
}

type rateLimitBucket struct {
	key       string
	tokens    int
	updatedAt time.Time
}

func newSimpleRateLimiter(window time.Duration, capacity int) *simpleRateLimiter {
	return &simpleRateLimiter{
		window:   window,
		capacity: capacity,
		maxKeys:  4096,
		buckets:  make(map[string]*list.Element),
		order:    list.New(),
	}
}

func (rl *simpleRateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if strings.TrimSpace(key) == "" {
		return false
	}
	if rl.maxKeys <= 0 {
		rl.maxKeys = 4096
	}
	rl.pruneOldBuckets(now)
	element, exists := rl.buckets[key]
	if !exists {
		for len(rl.buckets) >= rl.maxKeys {
			oldest := rl.order.Back()
			if oldest == nil {
				break
			}
			old := oldest.Value.(rateLimitBucket)
			delete(rl.buckets, old.key)
			rl.order.Remove(oldest)
		}
		bucket := rateLimitBucket{key: key, tokens: rl.capacity - 1, updatedAt: now}
		rl.buckets[key] = rl.order.PushFront(bucket)
		return true
	}
	bucket := element.Value.(rateLimitBucket)
	elapsed := now.Sub(bucket.updatedAt)
	if elapsed >= rl.window {
		bucket.tokens = rl.capacity - 1
		bucket.updatedAt = now
		element.Value = bucket
		rl.order.MoveToFront(element)
		return true
	}
	if bucket.tokens > 0 {
		bucket.tokens--
		bucket.updatedAt = now
		element.Value = bucket
		rl.order.MoveToFront(element)
		return true
	}
	return false
}

func (rl *simpleRateLimiter) pruneOldBuckets(now time.Time) {
	cutoff := now.Add(-rl.window * 2)
	for oldest := rl.order.Back(); oldest != nil; oldest = rl.order.Back() {
		bucket := oldest.Value.(rateLimitBucket)
		if !bucket.updatedAt.Before(cutoff) {
			break
		}
		delete(rl.buckets, bucket.key)
		rl.order.Remove(oldest)
	}
}

func (h *Handler) clusterJoinRateLimiter() *simpleRateLimiter {
	h.clusterJoinLimiterMu.Lock()
	defer h.clusterJoinLimiterMu.Unlock()
	if h.clusterJoinLimiter == nil {
		h.clusterJoinLimiter = newSimpleRateLimiter(time.Minute, 10)
	}
	return h.clusterJoinLimiter
}

// extractInitiator returns the user identifier from the request context.
// For session-authenticated requests, returns the user subject (username).
// For management API token requests, returns "api-token:{token_id}".
// Returns empty string if no authentication context is found.
func (h *Handler) extractInitiator(r *http.Request) string {
	if r == nil {
		return ""
	}
	claims, ok := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	if ok && claims != nil && strings.TrimSpace(claims.Subject) != "" {
		return strings.TrimSpace(claims.Subject)
	}
	return ""
}

type cachedDirSize struct {
	value     int64
	expiresAt time.Time
	loading   bool
	ready     chan struct{}
}

const (
	defaultJSONBodyLimit       = 1 << 20
	loginCAPTCHAJSONBodyLimit  = 16 << 10
	loginJSONBodyLimit         = 32 << 10
	loginCAPTCHAMaxTokenLength = 8192
	loginCAPTCHAMaxTrackLength = 16384
	loginCAPTCHAMaxFieldLength = 512
	loginCAPTCHAClientCookie   = "cw_captcha_client"
	loginCAPTCHAClientIDBytes  = 24
	loginCAPTCHAClientMaxAge   = 30 * 24 * time.Hour
)

type Options struct {
	Config                      *config.Config
	ConfigSnapshot              *config.Config
	ConfigPath                  string
	Store                       storage.Store
	Sink                        storage.LogSink
	Tokens                      *middleware.TokenManager
	Secret                      string
	Auditor                     *middleware.Auditor
	AuditRuntime                audit.EventAppender
	AuditPolicyEpoch            uint64
	RequireAuditRuntime         bool
	AssistantApprovals          *ai.ApprovalStore
	AssistantGateApproval       *ai.GateApprovalAdapter
	Realtime                    *realtime.Hub
	ClusterIdentity             *identity.MemoryIdentityService
	ClusterDeployTasks          *deploy.TaskManager
	ClusterDeployAuth           *deploy.AuthorizationStore
	ClusterDeployRunner         deploy.TaskRunner
	ClusterHeartbeats           *cluster.HeartbeatRegistry
	ACMEIssuer                  acme.Issuer
	TimeSync                    TimeSyncService
	OTAClient                   OTAClient
	OTAState                    OTAStateReader
	TemporaryHTTPExecutor       netlease.TemporaryHTTPExecutor
	CWEDPDownload               consumer.Executor
	CRPActivation               CRPActivationExecutor
	SetupToken                  string
	SetupTokenSource            setup.TokenSource
	SetupDrafts                 *setup.DraftStore
	RunSetupProbe               func(context.Context, string) setup.ProbeResult
	OnSitesChanged              func([]config.SiteConfig) error
	OnEdgeChanged               func(config.EdgeConfig) error
	OnProtectionChanged         func(config.ProtectionConfig) error
	OnCAPTCHAProvidersChanged   func(config.CAPTCHAProvidersConfig) error
	ProtectionPolicyMutator     desiredstate.ProtectionPolicyMutator
	ProtectionPolicyCoordinator ProtectionPolicyCoordinatorConsumer
	// RequireProtectionPolicyCoordinator is set only by the production
	// composition root. It makes an omitted consumer fail closed; embedded and
	// unit-test routers retain the historical local-only behavior explicitly.
	RequireProtectionPolicyCoordinator bool
	OnAPISecChanged                    func(config.APISecConfig) error
	OnBlockPageChanged                 func(config.BlockPageConfig) error
	OnTimeSyncChanged                  func(config.TimeSyncConfig) error
	OnServerChanged                    func(config.ServerConfig) error
	NotifierRegistry                   *monitornotify.Registry
	OnConfigChanged                    func(*config.Config) error
	CAPTCHAAssets                      captchaassets.Store
	// Passkey is nil when WebAuthn login is not configured. Public routes then
	// fail closed and the console does not advertise passkey sign-in.
	Passkey *passkey.Service
	// PasskeyStore backs authenticated credential listing and deletion. It is
	// separate from Passkey because the service does not expose its store.
	PasskeyStore passkey.Store
	// PasskeyFactory rebuilds the service when the console changes passkey
	// settings; nil means such a change requires a restart.
	PasskeyFactory                      func(config.PasskeyConfig) (*passkey.Service, error)
	Clock                               timekeeper.Clock
	ManagementTokenConfirmationVerifier ManagementTokenConfirmationVerifier
	// ApprovalHTTP is the durable approval boundary shared by cluster operations.
	// It is injected by the composition root; nil keeps cluster approval fail-closed.
	ApprovalHTTP *ApprovalHTTPHandler
}

// OTAClient is the read-only index boundary. It can propose a candidate but
// cannot install or activate a CRP package.
type OTAClient interface {
	Check(context.Context, ota.Request) (ota.Candidate, error)
}

// OTAStateReader exposes only the persisted last-known-good sequence.
type OTAStateReader interface {
	Load(context.Context) (ota.LastKnownGood, error)
}

// ManagementTokenConfirmation carries the transient proof for an exceptional
// non-expiring management token. Password/TOTP values are never persisted or
// logged; the verifier must consume them synchronously and discard them.
type ManagementTokenConfirmation struct {
	ConfirmationID     string
	WarningReadAt      time.Time
	Password           string
	TOTPCode           string
	SecondConfirmation bool
	ConfirmationPhrase string
}

// ManagementTokenConfirmationVerifier is the security boundary for exceptional
// non-expiring management tokens. A production implementation must bind the
// confirmation to the current local Session, verify password/TOTP and the
// language confirmation phrase after the server-side warning delay, and reject
// replayed IDs. A nil verifier keeps the operation fail-closed.
type ManagementTokenConfirmationVerifier func(*http.Request, ManagementTokenConfirmation, time.Time) error

var newPersistentApprovalStore = ai.NewPersistentApprovalStore

func New(opts Options) *Handler {
	approvals := opts.AssistantApprovals
	var approvalStoreError error
	if approvals == nil {
		approvals, approvalStoreError = newPersistentApprovalStore(defaultApprovalStorePath(opts.Config))
		if approvals == nil {
			approvals = ai.NewApprovalStore()
		}
	} else if ok, err := approvals.PersistenceHealth(); !ok {
		approvalStoreError = err
	}
	loginSecret := resolveLoginCAPTCHASecret(opts.Secret, opts.Config)
	assetStore, assetRefs, assetErr := initializeCAPTCHAAssets(opts.Config, opts.Secret, opts.CAPTCHAAssets)
	clock := opts.Clock
	if clock == nil {
		clock = timekeeper.SystemClock{}
	}
	now := clock.Now
	runSetupProbe := opts.RunSetupProbe
	if runSetupProbe == nil {
		runSetupProbe = setup.RunProbe
	}
	h := &Handler{
		Config:                              opts.Config,
		ConfigPath:                          opts.ConfigPath,
		Store:                               opts.Store,
		Sink:                                opts.Sink,
		Tokens:                              opts.Tokens,
		Secret:                              opts.Secret,
		Auditor:                             opts.Auditor,
		AuditRuntime:                        opts.AuditRuntime,
		AuditPolicyEpoch:                    opts.AuditPolicyEpoch,
		RequireAuditRuntime:                 opts.RequireAuditRuntime,
		AssistantApprovals:                  approvals,
		AssistantGateApproval:               opts.AssistantGateApproval,
		clusterApproval:                     opts.ApprovalHTTP,
		Realtime:                            opts.Realtime,
		approvalStoreError:                  approvalStoreError,
		TwoFAState:                          newTwoFAStateWithStore(opts.Store),
		ClusterIdentity:                     opts.ClusterIdentity,
		ClusterDeployTasks:                  opts.ClusterDeployTasks,
		ClusterDeployAuth:                   opts.ClusterDeployAuth,
		ClusterDeployRunner:                 opts.ClusterDeployRunner,
		clusterDeployPending:                map[string]deploy.AuthorizationTarget{},
		ClusterHeartbeats:                   opts.ClusterHeartbeats,
		ACMEIssuer:                          opts.ACMEIssuer,
		TimeSync:                            opts.TimeSync,
		OTAClient:                           opts.OTAClient,
		OTAState:                            opts.OTAState,
		TemporaryHTTPExecutor:               opts.TemporaryHTTPExecutor,
		CWEDPDownload:                       opts.CWEDPDownload,
		CRPActivation:                       opts.CRPActivation,
		LoginCAPTCHAState:                   newLoginCAPTCHAState(),
		Passkey:                             opts.Passkey,
		PasskeyStore:                        opts.PasskeyStore,
		passkeyFactory:                      opts.PasskeyFactory,
		CAPTCHAAssets:                       assetStore,
		CAPTCHAAssetReferences:              assetRefs,
		CAPTCHAAssetInitError:               assetErr,
		loginCAPTCHASecret:                  loginSecret,
		now:                                 now,
		StartedAt:                           now().UTC(),
		SetupToken:                          opts.SetupToken,
		SetupTokenSource:                    opts.SetupTokenSource,
		SetupDrafts:                         opts.SetupDrafts,
		runSetupProbe:                       runSetupProbe,
		managementTokenFlushInterval:        time.Minute,
		managementTokenConfirmations:        make(map[string]time.Time),
		managementTokenConfirmationVerifier: opts.ManagementTokenConfirmationVerifier,
		diskUsageCache:                      map[string]cachedDirSize{},
		OnSitesChanged:                      opts.OnSitesChanged,
		OnEdgeChanged:                       opts.OnEdgeChanged,
		OnProtectionChanged:                 opts.OnProtectionChanged,
		OnCAPTCHAProvidersChanged:           opts.OnCAPTCHAProvidersChanged,
		protectionPolicyMutator:             opts.ProtectionPolicyMutator,
		protectionPolicyCoordinator:         opts.ProtectionPolicyCoordinator,
		requireProtectionPolicyCoordinator:  opts.RequireProtectionPolicyCoordinator,
		OnAPISecChanged:                     opts.OnAPISecChanged,
		OnBlockPageChanged:                  opts.OnBlockPageChanged,
		OnTimeSyncChanged:                   opts.OnTimeSyncChanged,
		OnServerChanged:                     opts.OnServerChanged,
		NotifierRegistry:                    opts.NotifierRegistry,
		OnConfigChanged:                     opts.OnConfigChanged,
	}
	if opts.ConfigSnapshot != nil {
		h.configCurrent.Store(opts.ConfigSnapshot)
	}
	if assetStore != nil && assetRefs != nil && opts.Config != nil {
		h.captchaAssetRuntime.Store(&captchaAssetRuntime{store: assetStore, references: assetRefs, limits: opts.Config.CAPTCHAAssets.Limits, config: opts.Config.CAPTCHAAssets})
	}
	return h
}

// currentConfig returns the immutable configuration snapshot published for
// request handlers. Callers must never mutate the returned value.
func (h *Handler) currentConfig() *config.Config {
	if h == nil {
		return nil
	}
	if current := h.configCurrent.Load(); current != nil {
		return current
	}
	h.configCompatMu.RLock()
	defer h.configCompatMu.RUnlock()
	if h.Config == nil {
		return nil
	}
	snapshot, err := config.Clone(h.Config)
	if err != nil {
		return nil
	}
	return snapshot
}

// publishConfig atomically replaces the request-facing snapshot. A separate
// compatibility copy updates Config for package callers that inspect the
// historical public field; neither copy aliases the mutation candidate.
func (h *Handler) publishConfig(candidate *config.Config) error {
	if h == nil || candidate == nil {
		return fmt.Errorf("configuration is unavailable")
	}
	published, err := config.Clone(candidate)
	if err != nil {
		return err
	}
	compatibility, err := config.Clone(candidate)
	if err != nil {
		return err
	}
	// Publish the immutable request snapshot before replacing the compatibility
	// view. New readers cannot retain the object that is replaced below.
	if roles, ok := h.Store.(interface{ ConfigureRoles(map[string][]string) }); ok {
		roles.ConfigureRoles(published.APISec.Permissions)
	}
	h.configCurrent.Store(published)
	h.configCompatMu.Lock()
	defer h.configCompatMu.Unlock()
	if h.Config == nil {
		h.Config = compatibility
	} else {
		*h.Config = *compatibility
	}
	return nil
}

// WithProtectionPolicyMaterialization reserves the local configuration
// mutation lane for one desired-state materialization transaction. It is
// intentionally narrow: callers still own control-plane fencing and journal
// semantics, while ordinary config mutations take the shared read side.
func (h *Handler) WithProtectionPolicyMaterialization(fn func() error) error {
	if h == nil || fn == nil {
		return fmt.Errorf("protection policy materialization is unavailable")
	}
	h.protectionMaterializationMu.Lock()
	defer h.protectionMaterializationMu.Unlock()
	return fn()
}

// PublishMaterializedConfig publishes a candidate only after its caller has
// persisted YAML and applied the runtime. It deliberately has no persistence
// or runtime side effect of its own; the materializer journal is the ordering
// authority. Callers must hold WithProtectionPolicyMaterialization.
func (h *Handler) PublishMaterializedConfig(ctx context.Context, candidate *config.Config) error {
	if h == nil || candidate == nil {
		return fmt.Errorf("configuration is unavailable")
	}
	if ctx == nil {
		return fmt.Errorf("context is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.Validate(candidate); err != nil {
		return err
	}
	return h.publishConfig(candidate)
}

// BindProtectionPolicyCoordinator is the production composition seam. It is
// called exactly once before any listener starts; nil and replacement binds
// are rejected so a healthy server cannot downgrade to a local write path.
func (h *Handler) BindProtectionPolicyCoordinator(consumer ProtectionPolicyCoordinatorConsumer) error {
	if h == nil || consumer == nil {
		return ErrProtectionPolicyCoordinatorUnavailable
	}
	h.configMutationMu.Lock()
	defer h.configMutationMu.Unlock()
	if h.protectionPolicyCoordinator != nil {
		return fmt.Errorf("protection policy coordinator is already bound")
	}
	h.protectionPolicyCoordinator = consumer
	return nil
}

func (h *Handler) CurrentPermissions() middleware.PermissionMap {
	cfg := h.currentConfig()
	if cfg == nil || len(cfg.APISec.Permissions) == 0 {
		defaults := config.Default()
		return middleware.PermissionMap(defaults.APISec.Permissions)
	}
	return middleware.PermissionMap(cfg.APISec.Permissions)
}

func initializeCAPTCHAAssets(cfg *config.Config, secret string, injected captchaassets.Store) (captchaassets.Store, *captchaassets.ReferenceManager, error) {
	key := sha256.Sum256([]byte("captcha-assets:" + secret))
	refs, err := captchaassets.NewReferenceManager(key[:])
	if err != nil {
		return nil, nil, err
	}
	if injected != nil {
		return injected, refs, nil
	}
	if cfg == nil {
		return nil, refs, fmt.Errorf("captcha asset configuration is unavailable")
	}
	limits := captchaassets.Limits{MaxImageBytes: cfg.CAPTCHAAssets.Limits.MaxImageBytes, MaxFontBytes: cfg.CAPTCHAAssets.Limits.MaxFontBytes, MaxPixels: cfg.CAPTCHAAssets.Limits.MaxPixels, MaxAssets: cfg.CAPTCHAAssets.Limits.MaxAssets, MaxTotalBytes: cfg.CAPTCHAAssets.Limits.MaxTotalBytes}
	dataRoot := strings.TrimSpace(cfg.Setup.DataDir)
	if strings.EqualFold(cfg.CAPTCHAAssets.Backend, "local") {
		store, err := captchaassets.NewLocalStore(cfg.CAPTCHAAssets.Local.Path, limits, dataRoot)
		return store, refs, err
	}
	if strings.EqualFold(cfg.CAPTCHAAssets.Backend, "s3") {
		if dataRoot == "" {
			return nil, refs, fmt.Errorf("setup.data_dir is required for S3 captcha asset secrets")
		}
		metadataKey, err := fsguard.ReadFileUnderRoot(dataRoot, cfg.CAPTCHAAssets.S3.MetadataKeyFile, 4096)
		if err != nil {
			return nil, refs, fmt.Errorf("read S3 metadata integrity key: %w", err)
		}
		metadataKey = bytes.TrimSpace(metadataKey)
		if len(metadataKey) < 32 || len(metadataKey) > 4096 {
			return nil, refs, fmt.Errorf("S3 metadata integrity key must contain between 32 and 4096 bytes")
		}
		s3cfg := captchaassets.S3Config{Endpoint: cfg.CAPTCHAAssets.S3.Endpoint, Region: cfg.CAPTCHAAssets.S3.Region, Bucket: cfg.CAPTCHAAssets.S3.Bucket, Prefix: cfg.CAPTCHAAssets.S3.Prefix, PathStyle: cfg.CAPTCHAAssets.S3.PathStyle, UseTLS: cfg.CAPTCHAAssets.S3.UseTLS, AllowPrivateEndpoint: cfg.CAPTCHAAssets.S3.AllowPrivateEndpoint, RequestTimeout: cfg.CAPTCHAAssets.S3.RequestTimeout, MetadataKey: metadataKey}
		client, err := captchaassets.NewHTTPObjectClientUnderRoot(s3cfg, dataRoot, cfg.CAPTCHAAssets.S3.CredentialFile)
		if err != nil {
			return nil, refs, err
		}
		store, err := captchaassets.NewS3Store(s3cfg, client, limits)
		return store, refs, err
	}
	return nil, refs, fmt.Errorf("unsupported captcha asset backend %q", cfg.CAPTCHAAssets.Backend)
}

var initializeCAPTCHAAssetStore = initializeCAPTCHAAssets

func defaultApprovalStorePath(cfg *config.Config) string {
	runtimeDir := ""
	if cfg != nil {
		runtimeDir = strings.TrimSpace(cfg.Setup.RuntimeDir)
	}
	if runtimeDir == "" {
		def := config.Default()
		runtimeDir = def.Setup.RuntimeDir
	}
	return filepath.Join(runtimeDir, "ai_approvals.json")
}

func (h *Handler) notifyProtectionChanged() error {
	if h == nil || h.OnProtectionChanged == nil || h.currentConfig() == nil {
		return nil
	}
	return h.OnProtectionChanged(h.currentConfig().Protection)
}

func (h *Handler) notifyProtectionConfigChanged(next config.ProtectionConfig) error {
	if h == nil || h.OnProtectionChanged == nil {
		return nil
	}
	return h.OnProtectionChanged(next)
}

func (h *Handler) notifyAPISecChanged() error {
	if h == nil || h.OnAPISecChanged == nil || h.currentConfig() == nil {
		return nil
	}
	return h.OnAPISecChanged(h.currentConfig().APISec)
}

func (h *Handler) notifyAPISecConfigChanged(next config.APISecConfig) error {
	if h == nil || h.OnAPISecChanged == nil {
		return nil
	}
	return h.OnAPISecChanged(next)
}

func (h *Handler) notifyBlockPageChanged() error {
	if h == nil || h.OnBlockPageChanged == nil || h.currentConfig() == nil {
		return nil
	}
	return h.OnBlockPageChanged(h.currentConfig().BlockPage)
}

func (h *Handler) notifyBlockPageConfigChanged(next config.BlockPageConfig) error {
	if h == nil || h.OnBlockPageChanged == nil {
		return nil
	}
	return h.OnBlockPageChanged(next)
}

func (h *Handler) Health(w http.ResponseWriter, _ *http.Request) {
	data := map[string]any{"status": "ok", "uptime_seconds": int(time.Since(h.StartedAt).Seconds())}
	approvalHealthy, _ := h.AssistantApprovals.PersistenceHealth()
	if h.approvalStoreError != nil || !approvalHealthy {
		data["status"] = "degraded"
		data["warnings"] = []string{"AI approval persistence is unavailable; modification tools are disabled"}
		data["ai_approval_persistence"] = map[string]any{"healthy": false}
	} else {
		data["ai_approval_persistence"] = map[string]any{"healthy": true}
	}
	writeData(w, data)
}

func (h *Handler) LoginOptions(w http.ResponseWriter, _ *http.Request) {
	login := h.loginConfig()
	showVersion := true
	if login.ShowProductVersion != nil {
		showVersion = *login.ShowProductVersion
	}
	writeData(w, map[string]any{
		"captcha": map[string]any{
			"enabled":    login.CAPTCHA.Enabled,
			"provider":   loginCaptchaProvider(login.CAPTCHA),
			"mode":       loginCaptchaPayloadMode(login.CAPTCHA, login.CAPTCHA.Mode),
			"algorithm":  captcha.AlgorithmSHA256,
			"max_number": loginCAPTCHAPowMax(login.CAPTCHA),
			"slider": map[string]any{
				"width":          login.CAPTCHA.Slider.Width,
				"height":         login.CAPTCHA.Slider.Height,
				"piece_size":     login.CAPTCHA.Slider.PieceSize,
				"tolerance":      login.CAPTCHA.Slider.Tolerance,
				"min_drag_ms":    int(login.CAPTCHA.Slider.MinDrag / time.Millisecond),
				"pow_enabled":    login.CAPTCHA.Slider.PowEnabled,
				"pow_max_number": login.CAPTCHA.Slider.PowMaxNumber,
			},
		},
		"background": login.Background,
		"branding": map[string]any{
			"copyright":    login.Copyright,
			"show_version": showVersion,
			// Keep the version metadata available even when the line is hidden.
			// Clients may re-enable the line without another request.
			"product_version": version.Current().Version,
		},
	})
}

func (h *Handler) LoginCAPTCHA(w http.ResponseWriter, r *http.Request) {
	login := h.loginConfig()
	if !login.CAPTCHA.Enabled {
		writeData(w, map[string]any{"enabled": false})
		return
	}
	var req dto.CAPTCHAChallengeRequest
	if !decodeOptional(w, r, &req, loginCAPTCHAJSONBodyLimit, "invalid captcha request") {
		return
	}
	if loginCaptchaProvider(login.CAPTCHA) == "cap" {
		h.issueCapLoginCAPTCHA(w, r, login)
		return
	}
	mode := loginCaptchaRequestedMode(login.CAPTCHA, req.Mode)
	secret := h.loginCaptchaSecret()
	if secret == "" {
		writeError(w, http.StatusInternalServerError, "CAPTCHA_SECRET_UNAVAILABLE", "captcha signing secret is unavailable")
		return
	}
	owner, peer, ok := h.loginCaptchaQuotaIdentity(w, r)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "CAPTCHA_CAPACITY_REACHED", "captcha service is temporarily busy")
		return
	}
	clientKey := loginCaptchaClientKey(r) + "\n" + owner
	response := map[string]any{"enabled": true, "mode": mode}
	requiresPoW := loginCAPTCHARequiresPowForMode(login.CAPTCHA, mode)
	proofSlots := 0
	if requiresPoW {
		proofSlots++
	}
	if mode == "slider" {
		proofSlots++
	}
	now := h.nowUTC()
	tracker := h.loginCAPTCHATracker()
	reservation, reserved := tracker.reserveIssuance(owner, peer, proofSlots, now)
	if !reserved {
		writeError(w, http.StatusServiceUnavailable, "CAPTCHA_CAPACITY_REACHED", "captcha service is temporarily busy")
		return
	}
	committed := false
	defer func() {
		if !committed {
			tracker.rollbackIssuance(reservation)
		}
	}()

	proofKeys := make([]string, 0, proofSlots)
	if requiresPoW {
		challenge, err := captcha.NewChallenge(captcha.Options{
			Secret:    secret,
			Purpose:   "admin-login",
			ClientKey: clientKey,
			Path:      "admin-login",
			MaxNumber: loginCAPTCHAPowMaxForMode(login.CAPTCHA, mode),
			TTL:       login.CAPTCHA.TTL,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "CAPTCHA_ERROR", err.Error())
			return
		}
		response["challenge"] = challenge
		proofKeys = append(proofKeys, loginCAPTCHAFingerprint("pow", clientKey, challenge.Signature, challenge.Salt, challenge.Challenge))
	}
	if mode == "slider" {
		slider, err := captcha.NewSliderChallenge(captcha.SliderOptions{
			Secret:    secret,
			Purpose:   "admin-login-slider",
			ClientKey: clientKey,
			Path:      "admin-login",
			TTL:       login.CAPTCHA.TTL,
			Width:     login.CAPTCHA.Slider.Width,
			Height:    login.CAPTCHA.Slider.Height,
			PieceSize: login.CAPTCHA.Slider.PieceSize,
			Tolerance: login.CAPTCHA.Slider.Tolerance,
			MinDrag:   login.CAPTCHA.Slider.MinDrag,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "CAPTCHA_ERROR", err.Error())
			return
		}
		response["slider"] = slider
		proofKeys = append(proofKeys, loginCAPTCHAFingerprint("slider", clientKey, slider.Token))
	}
	if err := r.Context().Err(); err != nil {
		return
	}
	now = h.nowUTC()
	if !tracker.stageIssuance(reservation, proofKeys, now.Add(login.CAPTCHA.TTL), now) {
		writeError(w, http.StatusServiceUnavailable, "CAPTCHA_CAPACITY_REACHED", "captcha service is temporarily busy")
		return
	}
	if err := writeDataResult(w, response); err != nil {
		return
	}
	if !tracker.finalizeIssuance(reservation) {
		return
	}
	committed = true
}

func (h *Handler) VerifyLoginCAPTCHA(w http.ResponseWriter, r *http.Request) {
	var payload dto.CAPTCHAPayload
	if !decodeOptional(w, r, &payload, loginCAPTCHAJSONBodyLimit, "invalid captcha payload") {
		return
	}
	if accountidentity.ValidateUsername(payload.Username) != nil {
		writeError(w, http.StatusBadRequest, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	login := h.loginConfig()
	provider := loginCaptchaProvider(login.CAPTCHA)
	if (provider == "cap" && strings.ToLower(strings.TrimSpace(payload.Provider)) != "cap") ||
		(provider != "cap" && strings.EqualFold(strings.TrimSpace(payload.Provider), "cap")) {
		writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	mode := loginCaptchaPayloadMode(login.CAPTCHA, payload.Mode)
	owner, peer, ok := h.loginCaptchaExistingQuotaIdentity(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	if mode == "cap" {
		valid, err := h.verifyLoginCapProof(r, login.CAPTCHA, &payload)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "CAPTCHA_UNAVAILABLE", "captcha verification is temporarily unavailable")
			return
		}
		if !valid {
			writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
			return
		}
	} else if !h.verifyLoginCAPTCHAProof(r, login, mode, &payload) {
		writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	clientKey, ok := h.loginCaptchaBoundClientKey(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	receipt, expires, err := captcha.NewReceipt(h.loginCAPTCHAReceiptOptions(clientKey, login.CAPTCHA.TTL, payload.Username), mode)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CAPTCHA_RECEIPT_ERROR", err.Error())
		return
	}
	if !h.loginCAPTCHATracker().storeReceiptForClient(owner, peer, receipt, expires, h.nowUTC()) {
		writeError(w, http.StatusServiceUnavailable, "CAPTCHA_CAPACITY_REACHED", "captcha service is temporarily busy")
		return
	}
	writeData(w, map[string]any{"valid": true, "receipt": receipt})
}

var loginDummyHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("unmatchable-dummy-login-password-87fd662"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
}()

// loginOriginAllowed rejects a browser login from a foreign origin. It is
// shared by password and passkey login so both ceremonies enforce the same
// same-origin policy.
func (h *Handler) loginOriginAllowed(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https") {
			writeError(w, http.StatusForbidden, "LOGIN_ORIGIN_INVALID", "login origin must match the management console")
			return false
		}
	}
	return true
}

// issueLoginSession persists the management session, writes the session
// cookies, records the successful authentication audit, and writes the login
// response. It preserves the password-login error contract: TOKEN_ERROR for a
// signing fault, INVALID_CREDENTIALS when the account was invalidated between
// verification and session creation, and SESSION_ERROR otherwise.
func (h *Handler) issueLoginSession(w http.ResponseWriter, r *http.Request, user *storage.User, method string) (committed bool, invalidated bool) {
	if h == nil || h.Tokens == nil || h.Store == nil || user == nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", "failed to create session")
		return false, false
	}
	token, claims, err := h.Tokens.SignWithClaims(user.ID, user.Username, user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "failed to issue session token")
		return false, false
	}
	if err := h.Store.CreateSession(r.Context(), sessionFromClaims(claims, user.CredentialEpoch)); err != nil {
		if errors.Is(err, storage.ErrCredentialEpochChanged) || errors.Is(err, storage.ErrUserNotFound) {
			writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
			return false, true
		}
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", "failed to create session")
		return false, false
	}
	csrf, err := middleware.NewCSRFToken()
	if err != nil {
		// The durable session already exists, so callers must not release a
		// consumed TOTP counter even though the browser received an error.
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", "failed to create session")
		return true, false
	}
	middleware.WriteSessionCookies(w, r, token, csrf, config.AdminSessionTTLFor(h.currentConfig()))
	h.auditAuthentication(r, user, "auth.login", method, claims.ID)
	writeData(w, map[string]any{"csrf": csrf, "user": user, "session_cookie": true})
	return true, false
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if !h.loginOriginAllowed(w, r) {
		return
	}
	tracker := h.loginCAPTCHATracker()
	source := h.loginAuditIP(r)
	if !tracker.acquireLoginBody(source) {
		writeError(w, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED", "too many concurrent login requests from this source")
		return
	}
	// Reading a slow body must not reserve a password verification slot.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, loginJSONBodyLimit)
	var req dto.LoginRequest
	decoded := decode(w, r, &req)
	tracker.releaseLoginBody(source)
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	if !decoded {
		return
	}
	if !tracker.acquireLoginSlot() {
		writeError(w, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED", "too many login attempts")
		return
	}
	defer tracker.releaseLoginSlot()
	now := h.nowUTC()
	rateLimitKeys := loginRateLimitKeys(r, req.Username, h.adminPublic())
	if !tracker.loginAttemptAllowed(rateLimitKeys, now) {
		writeError(w, http.StatusTooManyRequests, "LOGIN_RATE_LIMITED", "too many failed login attempts")
		return
	}
	if accountidentity.ValidateUsername(req.Username) != nil {
		tracker.recordLoginFailure(rateLimitKeys, now)
		writeError(w, http.StatusBadRequest, "USERNAME_INVALID", "invalid username or password")
		return
	}
	if req.CAPTCHA != nil {
		req.CAPTCHA.Username = req.Username
	}
	if !h.verifyLoginCAPTCHA(r, req.CAPTCHA) {
		tracker.recordLoginFailure(rateLimitKeys, now)
		writeError(w, http.StatusUnauthorized, "INVALID_CAPTCHA", "captcha verification failed")
		return
	}
	h.pruneExpiredSessions(r)
	user, err := h.Store.GetUserByUsername(r.Context(), req.Username)
	hash := loginDummyHash
	if err == nil && user != nil {
		hash = []byte(user.PasswordHash)
	}
	passwordErr := bcrypt.CompareHashAndPassword(hash, []byte(req.Password))
	if err != nil || user == nil || passwordErr != nil {
		tracker.recordLoginFailure(rateLimitKeys, now)
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}
	if user.TwoFAEnabled {
		if req.TOTPCode == "" {
			tracker.recordLoginFailure(rateLimitKeys, now)
			writeError(w, http.StatusUnauthorized, "TWO_FA_REQUIRED", "two-factor code required")
			return
		}
		counter, ok := h.twoFATracker().consumeTOTPCounter(user.ID, user.TwoFASecret, req.TOTPCode, h.nowUTC())
		if !ok {
			tracker.recordLoginFailure(rateLimitKeys, now)
			writeError(w, http.StatusUnauthorized, "INVALID_TWO_FA_CODE", "invalid two-factor code")
			return
		}
		sessionCommitted := false
		defer func() {
			if !sessionCommitted {
				h.twoFATracker().releaseConsumedTOTP(user.ID, counter)
			}
		}()
		committed, invalidated := h.issueLoginSession(w, r, user, "totp")
		if !committed {
			if invalidated {
				tracker.recordLoginFailure(rateLimitKeys, now)
			}
			return
		}
		sessionCommitted = true
		tracker.clearLoginFailures(rateLimitKeys, now)
		return
	}
	committed, invalidated := h.issueLoginSession(w, r, user, "password")
	if !committed {
		if invalidated {
			tracker.recordLoginFailure(rateLimitKeys, now)
		}
		return
	}
	tracker.clearLoginFailures(rateLimitKeys, now)
}

func (h *Handler) verifyLoginCAPTCHA(r *http.Request, payload *dto.CAPTCHAPayload) bool {
	login := h.loginConfig()
	if !login.CAPTCHA.Enabled {
		return true
	}
	if loginCAPTCHASkippedForPeer(r, h.adminPublic()) {
		return true
	}
	if payload == nil {
		return false
	}
	provider := loginCaptchaProvider(login.CAPTCHA)
	if (provider == "cap" && strings.ToLower(strings.TrimSpace(payload.Provider)) != "cap") ||
		(provider != "cap" && strings.EqualFold(strings.TrimSpace(payload.Provider), "cap")) {
		return false
	}
	mode := loginCaptchaPayloadMode(login.CAPTCHA, payload.Mode)
	if payload.Receipt != "" {
		return h.consumeLoginCAPTCHAReceipt(r, login, mode, payload.Receipt, payload.Username)
	}
	if mode == "slider" || mode == "cap" {
		return false
	}
	return h.verifyLoginCAPTCHAProof(r, login, mode, payload)
}

func (h *Handler) verifyLoginCAPTCHAProof(r *http.Request, login config.ConsoleLoginConfig, mode string, payload *dto.CAPTCHAPayload) bool {
	if payload == nil {
		return false
	}
	secret := h.loginCaptchaSecret()
	if secret == "" {
		return false
	}
	if !loginCAPTCHAPayloadSizeAllowed(payload) {
		return false
	}
	clientKey, ok := h.loginCaptchaBoundClientKey(r)
	if !ok {
		return false
	}
	if mode == "slider" {
		if payload.Slider == nil {
			return false
		}
		if strings.TrimSpace(payload.Slider.Track) == "" {
			return false
		}
		now := h.nowUTC()
		proofKey := loginCAPTCHAFingerprint("slider", clientKey, payload.Slider.Token)
		tracker := h.loginCAPTCHATracker()
		proofKeys := []string{proofKey}
		if loginCAPTCHARequiresPowForMode(login.CAPTCHA, mode) {
			proofKeys = append(proofKeys, loginCAPTCHAFingerprint("pow", clientKey, payload.Signature, payload.Salt, payload.Challenge))
		}
		if !tracker.reserveProofs(proofKeys, now) {
			return false
		}
		success := false
		defer func() { tracker.finishProofs(proofKeys, success, h.nowUTC()) }()
		if !captcha.VerifySlider(captcha.SliderOptions{
			Secret:    secret,
			Purpose:   "admin-login-slider",
			ClientKey: clientKey,
			Path:      "admin-login",
			TTL:       login.CAPTCHA.TTL,
			Width:     login.CAPTCHA.Slider.Width,
			Height:    login.CAPTCHA.Slider.Height,
			PieceSize: login.CAPTCHA.Slider.PieceSize,
			Tolerance: login.CAPTCHA.Slider.Tolerance,
			MinDrag:   login.CAPTCHA.Slider.MinDrag,
		}, captcha.SliderPayload{
			Token:  payload.Slider.Token,
			X:      payload.Slider.X,
			DragMS: payload.Slider.DragMS,
			Track:  payload.Slider.Track,
		}) {
			return false
		}
		if !loginCAPTCHARequiresPowForMode(login.CAPTCHA, mode) {
			success = true
			return true
		}
		if !verifyLoginCAPTCHAPow(clientKey, secret, login.CAPTCHA, mode, payload) {
			return false
		}
		success = true
		return true
	}
	now := h.nowUTC()
	proofKey := loginCAPTCHAFingerprint("pow", clientKey, payload.Signature, payload.Salt, payload.Challenge)
	tracker := h.loginCAPTCHATracker()
	proofKeys := []string{proofKey}
	if !tracker.reserveProofs(proofKeys, now) {
		return false
	}
	success := false
	defer func() { tracker.finishProofs(proofKeys, success, h.nowUTC()) }()
	if !verifyLoginCAPTCHAPow(clientKey, secret, login.CAPTCHA, mode, payload) {
		return false
	}
	success = true
	return true
}

func loginCAPTCHAPayloadSizeAllowed(payload *dto.CAPTCHAPayload) bool {
	if payload == nil || len(payload.Algorithm) > loginCAPTCHAMaxFieldLength || len(payload.Challenge) > loginCAPTCHAMaxFieldLength ||
		len(payload.Salt) > loginCAPTCHAMaxFieldLength || len(payload.Signature) > loginCAPTCHAMaxFieldLength || len(payload.Receipt) > loginCAPTCHAMaxTokenLength ||
		len(payload.ChallengeID) > loginCAPTCHAMaxFieldLength || len(payload.Token) > loginCAPTCHAMaxTokenLength {
		return false
	}
	if payload.Slider == nil {
		return true
	}
	return len(payload.Slider.Token) <= loginCAPTCHAMaxTokenLength && len(payload.Slider.Track) <= loginCAPTCHAMaxTrackLength
}

func verifyLoginCAPTCHAPow(clientKey, secret string, cfg config.LoginCAPTCHAConfig, mode string, payload *dto.CAPTCHAPayload) bool {
	return captcha.Verify(captcha.Options{
		Secret:    secret,
		Purpose:   "admin-login",
		ClientKey: clientKey,
		Path:      "admin-login",
		MaxNumber: loginCAPTCHAPowMaxForMode(cfg, mode),
		TTL:       cfg.TTL,
	}, captcha.Payload{
		Algorithm: payload.Algorithm,
		Challenge: payload.Challenge,
		Number:    payload.Number,
		Salt:      payload.Salt,
		Signature: payload.Signature,
	})
}

func (h *Handler) consumeLoginCAPTCHAReceipt(r *http.Request, login config.ConsoleLoginConfig, mode string, receipt, username string) bool {
	owner, peer, ok := h.loginCaptchaExistingQuotaIdentity(r)
	if !ok {
		return false
	}
	clientKey := loginCaptchaClientKey(r) + "\n" + owner
	if !captcha.VerifyReceipt(h.loginCAPTCHAReceiptOptions(clientKey, login.CAPTCHA.TTL, username), receipt, mode) {
		return false
	}
	return h.loginCAPTCHATracker().consumeReceiptForClient(owner, peer, receipt, h.nowUTC())
}

func (h *Handler) loginCAPTCHAReceiptOptions(clientKey string, ttl time.Duration, username string) captcha.ReceiptOptions {
	return captcha.ReceiptOptions{
		Secret:    h.loginCaptchaSecret(),
		Purpose:   "admin-login-receipt",
		ClientKey: clientKey,
		Path:      "admin-login",
		Subject:   username,
		TTL:       ttl,
	}
}

func (h *Handler) loginConfig() config.ConsoleLoginConfig {
	if h == nil || h.currentConfig() == nil {
		return config.Default().Console.Login
	}
	login := h.currentConfig().Console.Login
	def := config.Default().Console.Login
	if login.CAPTCHA.MaxNumber <= 0 {
		login.CAPTCHA.MaxNumber = def.CAPTCHA.MaxNumber
	}
	if login.CAPTCHA.Mode == "" {
		login.CAPTCHA.Mode = def.CAPTCHA.Mode
	}
	if login.CAPTCHA.TTL <= 0 {
		login.CAPTCHA.TTL = def.CAPTCHA.TTL
	}
	if login.CAPTCHA.Slider.Width <= 0 {
		login.CAPTCHA.Slider.Width = def.CAPTCHA.Slider.Width
	}
	if login.CAPTCHA.Slider.Height <= 0 {
		login.CAPTCHA.Slider.Height = def.CAPTCHA.Slider.Height
	}
	if login.CAPTCHA.Slider.PieceSize <= 0 {
		login.CAPTCHA.Slider.PieceSize = def.CAPTCHA.Slider.PieceSize
	}
	if login.CAPTCHA.Slider.Tolerance <= 0 {
		login.CAPTCHA.Slider.Tolerance = def.CAPTCHA.Slider.Tolerance
	}
	if login.CAPTCHA.Slider.MinDrag <= 0 {
		login.CAPTCHA.Slider.MinDrag = def.CAPTCHA.Slider.MinDrag
	}
	if login.CAPTCHA.Slider.PowMaxNumber <= 0 {
		login.CAPTCHA.Slider.PowMaxNumber = def.CAPTCHA.Slider.PowMaxNumber
	}
	if login.SecurityEntry.Path == "" {
		login.SecurityEntry.Path = def.SecurityEntry.Path
	}
	if login.SecurityEntry.CookieName == "" {
		login.SecurityEntry.CookieName = def.SecurityEntry.CookieName
	}
	if login.Background.Type == "" {
		login.Background.Type = "auto"
	}
	if login.Copyright == "" {
		login.Copyright = def.Copyright
	}
	if login.ShowProductVersion == nil {
		login.ShowProductVersion = def.ShowProductVersion
	}
	return login
}

func loginCaptchaMode(cfg config.LoginCAPTCHAConfig) string {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		return "slider"
	}
	return mode
}

func loginCAPTCHAPowMax(cfg config.LoginCAPTCHAConfig) int {
	return loginCAPTCHAPowMaxForMode(cfg, loginCaptchaMode(cfg))
}

func loginCAPTCHAPowMaxForMode(cfg config.LoginCAPTCHAConfig, mode string) int {
	maxNumber := cfg.MaxNumber
	if strings.ToLower(strings.TrimSpace(mode)) == "slider" && cfg.Slider.PowEnabled && cfg.Slider.PowMaxNumber > 0 && cfg.Slider.PowMaxNumber < maxNumber {
		maxNumber = cfg.Slider.PowMaxNumber
	}
	if maxNumber <= 0 {
		return 75000
	}
	return maxNumber
}

func loginCAPTCHARequiresPow(cfg config.LoginCAPTCHAConfig) bool {
	return loginCAPTCHARequiresPowForMode(cfg, loginCaptchaMode(cfg))
}

func loginCAPTCHARequiresPowForMode(cfg config.LoginCAPTCHAConfig, mode string) bool {
	if strings.ToLower(strings.TrimSpace(mode)) == "slider" {
		return cfg.Slider.PowEnabled
	}
	return true
}

func loginCaptchaRequestedMode(cfg config.LoginCAPTCHAConfig, requested string) string {
	return loginCaptchaEffectiveMode(cfg, requested)
}

func loginCaptchaPayloadMode(cfg config.LoginCAPTCHAConfig, requested string) string {
	return loginCaptchaEffectiveMode(cfg, requested)
}

func loginCaptchaEffectiveMode(cfg config.LoginCAPTCHAConfig, requested string) string {
	if loginCaptchaProvider(cfg) == "cap" {
		return "cap"
	}
	configured := loginCaptchaMode(cfg)
	requested = strings.ToLower(strings.TrimSpace(requested))
	// Mobile clients may select the server-supported PoW fallback when the
	// configured desktop flow is a slider. A client can never downgrade a
	// configured PoW flow to a slider or select an unknown mode.
	if configured == "slider" && requested == "pow" {
		return "pow"
	}
	return configured
}

func loginCaptchaProvider(cfg config.LoginCAPTCHAConfig) string {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		return "builtin"
	}
	return provider
}

func (h *Handler) loginCaptchaSecret() string {
	if h == nil {
		return resolveLoginCAPTCHASecret("", nil)
	}
	h.loginCAPTCHASecretMu.Lock()
	defer h.loginCAPTCHASecretMu.Unlock()
	if h.loginCAPTCHASecret == "" {
		h.loginCAPTCHASecret = resolveLoginCAPTCHASecret(h.Secret, h.currentConfig())
	}
	return h.loginCAPTCHASecret
}

func resolveLoginCAPTCHASecret(authSecret string, cfg *config.Config) string {
	if authSecret != "" {
		return authSecret
	}
	if cfg != nil && !config.IsWeakBotSecret(cfg.Protection.Bot.Secret) {
		return cfg.Protection.Bot.Secret
	}
	if secret, err := config.GenerateSecret(); err == nil {
		return secret
	}
	return ""
}

func loginCaptchaClientKey(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := r.RemoteAddr
	if parsedHost, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = parsedHost
	}
	return strings.TrimSpace(host) + "\n" + r.UserAgent()
}

func (h *Handler) loginCaptchaBoundClientKey(r *http.Request) (string, bool) {
	owner, _, ok := h.loginCaptchaExistingQuotaIdentity(r)
	if !ok {
		return "", false
	}
	return loginCaptchaClientKey(r) + "\n" + owner, true
}

func (h *Handler) loginCaptchaQuotaIdentity(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	peer := socketPeerIP(r)
	if owner, _, ok := h.loginCaptchaExistingQuotaIdentity(r); ok {
		return owner, peer, true
	}
	id := make([]byte, loginCAPTCHAClientIDBytes)
	if _, err := rand.Read(id); err != nil {
		return "", peer, false
	}
	rawID := base64.RawURLEncoding.EncodeToString(id)
	value := h.signLoginCaptchaClientID(rawID)
	if value == "" {
		return "", peer, false
	}
	middleware.WriteCookie(w, r, &http.Cookie{
		Name:     loginCAPTCHAClientCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   int(loginCAPTCHAClientMaxAge / time.Second),
		Expires:  h.nowUTC().Add(loginCAPTCHAClientMaxAge),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return "client:" + loginCAPTCHAFingerprint(rawID), peer, true
}

func (h *Handler) loginCaptchaExistingQuotaIdentity(r *http.Request) (string, string, bool) {
	peer := socketPeerIP(r)
	if h == nil || r == nil {
		return "", peer, false
	}
	cookie, err := r.Cookie(loginCAPTCHAClientCookie)
	if err != nil {
		return "", peer, false
	}
	rawID, ok := h.verifyLoginCaptchaClientID(cookie.Value)
	if !ok {
		return "", peer, false
	}
	return "client:" + loginCAPTCHAFingerprint(rawID), peer, true
}

func (h *Handler) signLoginCaptchaClientID(rawID string) string {
	secret := h.loginCaptchaSecret()
	if secret == "" || rawID == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("login-captcha-client\x00" + rawID))
	return rawID + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Handler) verifyLoginCaptchaClientID(value string) (string, bool) {
	rawID, signature, ok := strings.Cut(strings.TrimSpace(value), ".")
	if !ok || rawID == "" || signature == "" {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(rawID)
	if err != nil || len(decoded) != loginCAPTCHAClientIDBytes {
		return "", false
	}
	expected := h.signLoginCaptchaClientID(rawID)
	return rawID, hmac.Equal([]byte(expected), []byte(value))
}

func loginRateLimitKeys(r *http.Request, username string, adminPublic bool) []string {
	peer := socketPeerIP(r)
	client := trustedLoginClientIP(r, peer, adminPublic)
	if client == "" {
		client = peer
	}
	keys := []string{"client:" + client}
	if username != "" {
		keys = append(keys, "account-source:"+loginIdentityFingerprint(username, client))
	}
	return keys
}

func loginIdentityFingerprint(username, client string) string {
	hash := sha256.New()
	for _, part := range []string{username, client} {
		_, _ = hash.Write([]byte(part))
		_, _ = hash.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func (h *Handler) adminPublic() bool {
	return h != nil && h.currentConfig() != nil && h.currentConfig().Server.AdminPublic
}

func loginCAPTCHASkippedForPeer(r *http.Request, adminPublic bool) bool {
	if adminPublic {
		return false
	}
	peer := socketPeerIP(r)
	ip := net.ParseIP(peer)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	// A local reverse proxy that forwards an external client still needs CAPTCHA.
	if r.Header.Values("X-Forwarded-For") != nil {
		return false
	}
	return true
}

func socketPeerIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	if net.ParseIP(host) == nil {
		return "unknown"
	}
	return host
}

func trustedLoginClientIP(r *http.Request, peer string, adminPublic bool) string {
	// Only honor X-Forwarded-For when the admin console is not public AND the
	// socket peer is loopback (local reverse proxy on the same host). Private
	// non-loopback peers and public deployments can spoof XFF on LAN/VPC or
	// from the internet, so ignore XFF and rate-limit by peer alone.
	if adminPublic {
		return ""
	}
	peerIP := net.ParseIP(peer)
	if r == nil || peerIP == nil || !peerIP.IsLoopback() {
		return ""
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	// Local proxies append the socket client at the right-hand edge; never trust
	// an attacker supplied left-most address.
	if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
		return ip.String()
	}

	return ""
}

func (h *Handler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	user, err := h.Store.GetUserByUsername(r.Context(), claims.Username)
	if err != nil || user == nil || user.ID != claims.Subject {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	token, nextClaims, err := h.Tokens.SignWithClaims(user.ID, user.Username, user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", err.Error())
		return
	}
	if err := h.Store.RotateSession(r.Context(), claims.ID, user.ID, sessionFromClaims(nextClaims, user.CredentialEpoch)); err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return
	}
	csrf, err := middleware.NewCSRFToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return
	}
	middleware.WriteSessionCookies(w, r, token, csrf, config.AdminSessionTTLFor(h.currentConfig()))
	h.auditAuthentication(r, user, "auth.refresh", "session", nextClaims.ID)
	writeData(w, map[string]any{"csrf": csrf, "user": user, "session_cookie": true})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	if err := h.Store.RevokeSession(r.Context(), claims.ID, claims.Subject); err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return
	}
	middleware.ClearSessionCookies(w, r)
	h.auditAuthentication(r, nil, "auth.logout", "session")
	writeData(w, map[string]any{"revoked": true})
}

// SessionInfo returns the current browser session (cookie or bearer) for SPA auth gates.
func (h *Handler) SessionInfo(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	user, err := h.Store.GetUserByUsername(r.Context(), claims.Username)
	if err != nil || user == nil || user.ID != claims.Subject {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	csrf := middleware.CSRFTokenFromCookie(r)
	writeData(w, map[string]any{
		"user":           user,
		"csrf":           csrf,
		"session_cookie": middleware.SessionFromCookie(r),
	})
}

// BootstrapSession migrates a valid Authorization Bearer JWT into HttpOnly cookies and rotates jti.
func (h *Handler) BootstrapSession(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	user, err := h.Store.GetUserByUsername(r.Context(), claims.Username)
	if err != nil || user == nil || user.ID != claims.Subject {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
		return
	}
	token, nextClaims, err := h.Tokens.SignWithClaims(user.ID, user.Username, user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", err.Error())
		return
	}
	if err := h.Store.RotateSession(r.Context(), claims.ID, user.ID, sessionFromClaims(nextClaims, user.CredentialEpoch)); err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return
	}
	csrf, err := middleware.NewCSRFToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return
	}
	middleware.WriteSessionCookies(w, r, token, csrf, config.AdminSessionTTLFor(h.currentConfig()))
	writeData(w, map[string]any{"csrf": csrf, "user": user, "session_cookie": true, "bootstrapped": true})
}

func (h *Handler) revokeUserSessions(w http.ResponseWriter, r *http.Request, userID string, exceptID string) bool {
	if err := h.Store.RevokeUserSessions(r.Context(), userID, exceptID); err != nil {
		writeError(w, http.StatusInternalServerError, "SESSION_ERROR", err.Error())
		return false
	}
	return true
}

func (h *Handler) pruneExpiredSessions(r *http.Request) {
	if h == nil || h.Store == nil {
		return
	}
	now := h.nowUTC()
	h.sessionPruneMu.Lock()
	if h.nextSessionPrune.After(now) {
		h.sessionPruneMu.Unlock()
		return
	}
	h.nextSessionPrune = now.Add(time.Minute)
	h.sessionPruneMu.Unlock()
	store := h.Store
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = store.PruneSessions(ctx, now.Add(-24*time.Hour))
	}()
}

func sessionFromClaims(claims *middleware.Claims, credentialEpoch uint64) *storage.Session {
	if claims == nil {
		return nil
	}
	return &storage.Session{
		ID:              claims.ID,
		UserID:          claims.Subject,
		Username:        claims.Username,
		Role:            claims.Role,
		IssuedAt:        time.Unix(claims.IssuedAt, 0).UTC(),
		ExpiresAt:       time.Unix(claims.Expires, 0).UTC(),
		CredentialEpoch: credentialEpoch,
	}
}

func (h *Handler) Setup(w http.ResponseWriter, r *http.Request) {
	if !h.allowSetupMutation(w, r) {
		return
	}
	var req dto.SetupRequest
	if !decode(w, r, &req) {
		return
	}
	defaultAdminListen := setup.DefaultAdminListen
	if h.currentConfig() != nil && h.currentConfig().Server.AdminListen != "" {
		defaultAdminListen = h.currentConfig().Server.AdminListen
	}
	setupCandidate, err := config.Clone(h.currentConfig())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CONFIG_CLONE_ERROR", "unable to prepare setup configuration")
		return
	}
	result, err := setup.CompleteSetup(r.Context(), setup.CompleteOptions{
		Config:             setupCandidate,
		ConfigPath:         h.ConfigPath,
		Store:              h.Store,
		DefaultAdminListen: defaultAdminListen,
		ApplyRuntime: func(next, previous *config.Config) (func() error, error) {
			rollback := func() error {
				var rollbackErr error
				if h.OnProtectionChanged != nil {
					rollbackErr = errors.Join(rollbackErr, h.OnProtectionChanged(previous.Protection))
				}
				if h.OnConfigChanged != nil {
					rollbackErr = errors.Join(rollbackErr, h.OnConfigChanged(previous))
				}
				return rollbackErr
			}
			if h.OnProtectionChanged != nil {
				if err := h.OnProtectionChanged(next.Protection); err != nil {
					return rollback, err
				}
			}
			if h.OnConfigChanged != nil {
				if err := h.OnConfigChanged(next); err != nil {
					return rollback, err
				}
			}
			return rollback, nil
		},
	}, setup.SetupPayload{
		Username:          req.Username,
		Password:          req.Password,
		AdminListen:       req.AdminListen,
		AdminStrategy:     req.AdminStrategy,
		AdminPublic:       req.AdminPublic,
		SecurityEntryPath: req.SecurityEntryPath,
		Profile:           setup.HardwareProfile(req.Profile),
	})
	if err != nil {
		status := setup.SetupErrorStatus(err)
		code := "SETUP_ERROR"
		if status == http.StatusBadRequest {
			code = "SETUP_VALIDATION"
		}
		if status == http.StatusConflict {
			code = "SETUP_COMPLETE"
		}
		writeError(w, status, code, err.Error())
		return
	}
	if result.Config != nil {
		if err := h.publishConfig(result.Config); err != nil {
			writeError(w, http.StatusInternalServerError, "CONFIG_PUBLISH_ERROR", err.Error())
			return
		}
	}
	if draftID := setupSessionID(r); draftID != "" {
		h.setupDraftStore().Delete(draftID)
		middleware.WriteCookie(w, r, &http.Cookie{
			Name:     setup.SetupSessionCookie,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
	}
	_ = setup.RemoveURL(h.setupDataDir())
	_ = setup.NewTokenStore(h.setupDataDir()).Remove()
	securityEntryPath := result.SecurityEntryPath
	if securityEntryPath == "" && result.Config != nil {
		securityEntryPath = result.Config.Console.Login.SecurityEntry.Path
	}
	writeData(w, map[string]any{
		"user":                result.User,
		"setup_complete":      true,
		"security_entry_path": securityEntryPath,
	})
}

func decode(w http.ResponseWriter, r *http.Request, dest any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, defaultJSONBodyLimit)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dest); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("request body must contain exactly one JSON document")
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return false
	}
	return true
}

func decodeOptional(w http.ResponseWriter, r *http.Request, dest any, limit int64, invalidMessage string) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dest); err != nil {
		if err == io.EOF {
			return true
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", invalidMessage)
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		message := invalidMessage
		if err == nil {
			message = "request body must contain exactly one JSON document"
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", message)
		return false
	}
	return true
}

func writeData(w http.ResponseWriter, data any) {
	_ = writeDataResult(w, data)
}

func writeDataResult(w http.ResponseWriter, data any) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(dto.Response{Data: data})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeErrorWithTraceID(w, status, code, message, blockpage.NewTraceID())
}

func writeErrorWithTraceID(w http.ResponseWriter, status int, code, message, traceID string) {
	if traceID == "" {
		traceID = blockpage.NewTraceID()
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-CheeseWAF-Trace-ID", traceID)
	w.Header().Set("X-CheeseWAF-Event-ID", traceID)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(dto.Response{Error: &dto.APIError{Code: code, Message: message, TraceID: traceID, EventID: traceID}})
}

func (h *Handler) loginAuditIP(r *http.Request) string {
	if ip := trustedLoginClientIP(r, socketPeerIP(r), h.adminPublic()); ip != "" {
		return ip
	}
	return socketPeerIP(r)
}

func (h *Handler) auditAuthentication(r *http.Request, user *storage.User, target, message string, sessionIDs ...string) {
	if h == nil || h.Auditor == nil || r == nil {
		return
	}
	entry := middleware.AuditEntry{Timestamp: h.nowUTC(), Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, RemoteIP: h.loginAuditIP(r), Target: target, Message: message}
	entry.PeerIP = socketPeerIP(r)
	entry.IPSource = "socket"
	if trustedLoginClientIP(r, entry.PeerIP, h.adminPublic()) != "" {
		entry.IPSource = "local_proxy"
	}
	entry.UserAgent = r.UserAgent()
	entry.Message += " peer=" + entry.PeerIP + " ua=" + entry.UserAgent
	if len(sessionIDs) > 0 {
		entry.SessionID = sessionIDs[0]
	}
	if user != nil {
		entry.Subject, entry.User, entry.Role = user.ID, user.Username, user.Role
	} else if claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims); claims != nil {
		entry.Subject, entry.User, entry.Role = claims.Subject, claims.Username, claims.Role
		entry.SessionID = claims.ID
	}
	_ = h.Auditor.Write(context.WithoutCancel(r.Context()), entry)
}

// AuditMiddleware records management activity using the same source policy as login.
func (h *Handler) AuditMiddleware(next http.Handler) http.Handler {
	if h == nil || h.Auditor == nil {
		return next
	}
	return h.Auditor.MiddlewareWithSource(next, func(r *http.Request) (client, peer, source string) {
		peer = socketPeerIP(r)
		client, source = peer, "socket"
		if forwarded := trustedLoginClientIP(r, peer, h.adminPublic()); forwarded != "" {
			client, source = forwarded, "local_proxy"
		}
		return
	})
}
