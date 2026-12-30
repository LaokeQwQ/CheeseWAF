// Package storage defines interfaces for data persistence.
package storage

import (
	"context"
	"errors"
	"time"
)

// ReviewDecisionClaimLease bounds how long an abandoned decision reservation
// blocks a retry. Active manual and automatic decisions renew their lease.
const ReviewDecisionClaimLease = 2 * time.Minute

// LogEntry represents a single WAF log entry (attack or access).
// WAF 日志条目（攻击日志或访问日志）。
type LogEntry struct {
	ID         string         `json:"id"`
	Timestamp  time.Time      `json:"timestamp"`
	TraceID    string         `json:"trace_id"` // 溯源 ID / Trace ID
	SiteID     string         `json:"site_id"`
	ClientIP   string         `json:"client_ip"`
	Method     string         `json:"method"`
	URI        string         `json:"uri"`
	StatusCode int            `json:"status_code"`
	Action     string         `json:"action"` // pass/block/challenge/log
	DetectorID string         `json:"detector_id"`
	Category   string         `json:"category"` // sqli/xss/rce/lfi...
	Severity   string         `json:"severity"`
	Message    string         `json:"message"`
	Payload    string         `json:"payload"`
	UserAgent  string         `json:"user_agent"`
	Country    string         `json:"country"` // GeoIP 国家
	Latency    time.Duration  `json:"latency"`
	Tags       []string       `json:"tags"` // IP 行为标注标签 / Behavior tags
	Metadata   map[string]any `json:"metadata"`
}

// IsOriginCapacityRejection reports an operational rejection by the proxy.
// Match both fields so a rule using the same category remains a security event.
func (entry LogEntry) IsOriginCapacityRejection() bool {
	return entry.Action == "error" && entry.Category == "origin_capacity"
}

// LogSink is the interface for log output backends.
// Implementations include: local file, ClickHouse, VictoriaLogs, Loki, Elasticsearch, PostgreSQL.
// 日志输出后端接口。实现包括：本地文件、ClickHouse、VictoriaLogs、Loki、Elasticsearch、PostgreSQL。
type LogSink interface {
	// Write writes a log entry to the sink.
	// 写入一条日志。
	Write(ctx context.Context, entry *LogEntry) error

	// Query queries log entries with filters.
	// 按条件查询日志。
	Query(ctx context.Context, filter LogFilter) ([]LogEntry, int64, error)

	// Flush forces pending writes to be committed.
	// 强制提交挂起的写入。
	Flush(ctx context.Context) error

	// Close gracefully shuts down the sink.
	// 优雅关闭。
	Close() error
}

// LogFilter defines query filters for log entries.
// 日志查询过滤条件。
type LogFilter struct {
	ID            string    `json:"id,omitempty"`
	SiteID        string    `json:"site_id,omitempty"`
	ClientIP      string    `json:"client_ip,omitempty"`
	Category      string    `json:"category,omitempty"`
	Action        string    `json:"action,omitempty"`
	TraceID       string    `json:"trace_id,omitempty"`
	Search        string    `json:"search,omitempty"`
	Kind          string    `json:"kind,omitempty"`
	Tags          []string  `json:"tags,omitempty"`
	StartTime     time.Time `json:"start_time,omitempty"`
	EndTime       time.Time `json:"end_time,omitempty"`
	WatermarkTime time.Time `json:"watermark_time,omitempty"`
	WatermarkID   string    `json:"watermark_id,omitempty"`
	BeforeTime    time.Time `json:"before_time,omitempty"`
	BeforeID      string    `json:"before_id,omitempty"`
	AfterTime     time.Time `json:"after_time,omitempty"`
	AfterID       string    `json:"after_id,omitempty"`
	Ascending     bool      `json:"ascending,omitempty"`
	Offset        int       `json:"offset,omitempty"`
	Limit         int       `json:"limit,omitempty"`
}

// Store is the interface for configuration data persistence (SQLite).
// 配置数据持久化接口（SQLite）。
type Store interface {
	// Migrate runs database migrations.
	// 执行数据库迁移。
	Migrate(ctx context.Context) error

	// Close gracefully shuts down the store.
	// 优雅关闭。
	Close() error

	// Sites
	SiteStore

	// Rules
	RuleStore

	// Users
	UserStore

	// Sessions
	SessionStore

	// Notifications
	NotificationStore

	// Review items (detected-but-not-blocked, plus level-5 blocks for a model verdict)
	ReviewStore

	// TOTP consumed counters (persistent anti-replay).
	TOTPStore
}

// MigrationHandoffEvidence is the metadata-only proof that a temporary
// management store was committed to production. It intentionally contains
// digests and identities only; callers must never put credentials, DSNs, or
// snapshot payloads in this structure.
type MigrationHandoffEvidence struct {
	SnapshotID             string
	TemporaryConfigDigest  string
	ProductionConfigDigest string
	CandidateDigest        string
	InitialStateHash       string
	TokenMetadataDigest    string
	ClusterID              string
	Actor                  string
	CommittedAt            time.Time
	SessionsInvalidated    bool
	SetupInvalidated       bool
	JoinInvalidated        bool
	CAPTCHAInvalidated     bool
	LocksInvalidated       bool
}

// MigrationHandoffVerifier is implemented by durable management stores. The
// production serve composition root uses it to prove that the handoff file
// refers to the same committed migration ledger as the live PostgreSQL store.
type MigrationHandoffVerifier interface {
	VerifyMigrationHandoff(context.Context, MigrationHandoffEvidence) error
}

// TOTPStore persists one-time consumed TOTP counters so a burned code cannot be
// replayed after a process restart. Authentication paths must use ConsumeTOTP;
// the Mark/Is pair remains only for compatibility with older callers and does
// not provide an atomic claim when used as two separate operations. Expired
// rows are allowed to remain and can be replaced by ConsumeTOTP.
type TOTPStore interface {
	// ConsumeTOTP atomically claims a TOTP counter when no unexpired claim
	// exists. It returns true only for the first claim or a claim replacing an
	// expired record; concurrent callers for the same user and counter have at
	// most one successful result.
	ConsumeTOTP(ctx context.Context, userID string, counter int64, expiresAt, now time.Time) (bool, error)
	MarkTOTPConsumed(ctx context.Context, userID string, counter int64, expiresAt time.Time) error
	IsTOTPConsumed(ctx context.Context, userID string, counter int64, now time.Time) (bool, error)
	DeleteTOTPConsumed(ctx context.Context, userID string, counter int64) error
	PruneTOTPConsumed(ctx context.Context, before time.Time) error
}

// ReviewStore persists suspicious requests for admin decision and model review.
type ReviewStore interface {
	CreateReviewItem(ctx context.Context, item *ReviewItem) error
	GetReviewItem(ctx context.Context, id string) (*ReviewItem, error)
	ListReviewItems(ctx context.Context, filter ReviewFilter) ([]ReviewItem, int64, error)
	HasPendingReview(ctx context.Context, siteID, category, payload, uri string) (bool, error)
	HasSimilarReview(ctx context.Context, siteID, category, payload, uri string) (bool, error)
	SetReviewAIVerdict(ctx context.Context, id, verdict string) error
	ClaimReviewItem(ctx context.Context, id, decision string) (*ReviewDecisionClaim, error)
	ReleaseReviewItem(ctx context.Context, id, token string) error
	CompleteReviewItem(ctx context.Context, id, token string, decision ReviewDecision) (*ReviewItem, error)
	// DecidePendingReviewItem only finalizes an automatic decision while the
	// item is still pending and unclaimed by a manual reviewer.
	DecidePendingReviewItem(ctx context.Context, id string, decision ReviewDecision) (*ReviewItem, error)
	DecideReviewItem(ctx context.Context, id string, decision ReviewDecision) (*ReviewItem, error)
	UpsertSitePromote(ctx context.Context, siteID string, until time.Time) error
	ListSitePromotes(ctx context.Context) (map[string]time.Time, error)
	DeleteSitePromote(ctx context.Context, siteID string) error
}

// ReviewClaimRecoveryStore lets a worker recover an abandoned automatic
// decision without treating an in-memory queue as a durable handoff.
// Listing returns only ID and SiteID, ordered by ID after the exclusive cursor.
// Reclaim returns the full current row under a new lease, or nil if it is no
// longer pending with an expired automatic reservation.
type ReviewClaimRecoveryStore interface {
	ListExpiredReviewClaims(ctx context.Context, before time.Time, afterID string, batchSize int) ([]ReviewItem, error)
	ReclaimExpiredReviewItem(ctx context.Context, id string) (*ReviewDecisionClaim, error)
}

// ReviewAutomaticClaimStore marks claims created by the automatic review
// worker. Startup recovery must never reinterpret an expired manual decision
// claim as permission to run AutoAgree.
type ReviewAutomaticClaimStore interface {
	ClaimReviewItemForAutomation(ctx context.Context, id, decision string) (*ReviewDecisionClaim, error)
}

// ReviewClaimOwnershipStore lets cleanup distinguish a live reservation from
// an expired/replaced token before undoing an external side effect.
type ReviewClaimOwnershipStore interface {
	OwnsReviewItemClaim(ctx context.Context, id, token string, now time.Time) (bool, error)
}

type ReviewClaimRenewalStore interface {
	RenewReviewItemClaim(ctx context.Context, id, token string) (bool, error)
}

type ReviewItem struct {
	ID               string    `json:"id"`
	TraceID          string    `json:"trace_id"`
	SiteID           string    `json:"site_id"`
	ClientIP         string    `json:"client_ip"`
	Method           string    `json:"method"`
	URI              string    `json:"uri"`
	Category         string    `json:"category"`
	Severity         string    `json:"severity"`
	Payload          string    `json:"payload"`
	ProtectionLevel  int       `json:"protection_level"`
	Shape            string    `json:"shape"`
	Source           string    `json:"source,omitempty"`
	ParamName        string    `json:"param_name,omitempty"`
	Fingerprint      string    `json:"fingerprint,omitempty"`
	Status           string    `json:"status"`
	AIVerdict        string    `json:"ai_verdict,omitempty"`
	DecidedBySubject string    `json:"decided_by_subject,omitempty"`
	DecidedByName    string    `json:"decided_by_name,omitempty"`
	DecidedByRole    string    `json:"decided_by_role,omitempty"`
	DecidedAt        time.Time `json:"decided_at,omitempty"`
	Decision         string    `json:"decision,omitempty"`
	AppliedRuleID    string    `json:"applied_rule_id,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type ReviewFilter struct {
	SiteID        string
	Category      string
	Status        string
	Search        string
	Start         time.Time
	End           time.Time
	WatermarkTime time.Time
	WatermarkID   string
	BeforeTime    time.Time
	BeforeID      string
	AfterTime     time.Time
	AfterID       string
	Offset        int
	Limit         int
}

type ReviewDecision struct {
	Decision         string
	AppliedRuleID    string
	DecidedBySubject string
	DecidedByName    string
	DecidedByRole    string
}

// ReviewDecisionClaim is a short-lived, exclusive reservation for applying a
// review decision outside the database transaction.
type ReviewDecisionClaim struct {
	Item  *ReviewItem
	Token string
	// ExpiresAt is the persisted lease deadline. Long-running callers should
	// renew before expiry; completing/releasing with an old token is fenced.
	ExpiresAt time.Time
}

// NotificationStore manages persistent, user-scoped management notifications.
type NotificationStore interface {
	ListNotifications(ctx context.Context, userID string, filter NotificationFilter) ([]Notification, int64, int64, int64, error)
	UpdateNotification(ctx context.Context, userID, id string, patch NotificationPatch) (*Notification, error)
	MarkAllNotificationsRead(ctx context.Context, userID string) (int64, error)
	ClearNotifications(ctx context.Context, userID string) (int64, error)
	CreateNotification(ctx context.Context, notification *Notification) error
}

type Notification struct {
	ID        string    `json:"id"`
	UserID    string    `json:"-"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Target    string    `json:"target,omitempty"`
	Read      bool      `json:"read"`
	Pinned    bool      `json:"pinned"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NotificationFilter struct {
	State  string
	Offset int
	Limit  int
}

type NotificationPatch struct {
	Read   *bool
	Pinned *bool
}

// SiteStore manages site configurations.
// 站点配置管理。
type SiteStore interface {
	ListSites(ctx context.Context) ([]Site, error)
	GetSite(ctx context.Context, id string) (*Site, error)
	CreateSite(ctx context.Context, site *Site) error
	UpdateSite(ctx context.Context, site *Site) error
	DeleteSite(ctx context.Context, id string) error
}

// RuleStore manages WAF rules.
// WAF 规则管理。
type RuleStore interface {
	ListRules(ctx context.Context, siteID string) ([]Rule, error)
	GetRule(ctx context.Context, id string) (*Rule, error)
	CreateRule(ctx context.Context, rule *Rule) error
	UpdateRule(ctx context.Context, rule *Rule) error
	DeleteRule(ctx context.Context, id string) error
}

// UserStore manages admin users.
// 管理员用户管理。
type UserStore interface {
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	CreateUser(ctx context.Context, user *User) error
	// UpdateUser atomically persists security-field changes and revokes all
	// existing sessions for that user when the username, password, role, or
	// two-factor state changes. Callers must not perform a second revocation
	// after a successful update.
	UpdateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context) ([]User, error)
}

var (
	ErrCredentialEpochChanged = errors.New("credential epoch changed")
	ErrSiteConflict           = errors.New("site was changed by another writer")
	ErrUserNotFound           = errors.New("user not found")
	ErrSessionNotFound        = errors.New("session not found")
)

// SessionStore manages admin bearer-token sessions.
// 管理端 Bearer token 会话管理。
type SessionStore interface {
	CreateSession(ctx context.Context, session *Session) error
	RotateSession(ctx context.Context, oldID, userID string, next *Session) error
	RevokeSession(ctx context.Context, id, userID string) error
	RevokeUserSessions(ctx context.Context, userID string, exceptID string) error
	IsSessionActive(ctx context.Context, id, userID string, now time.Time) (bool, error)
	PruneSessions(ctx context.Context, before time.Time) (int64, error)
}

// SessionLookupStore exposes the exact durable session record needed to bound
// short-lived capabilities to the management-session expiry. It is kept out
// of Store so narrow test doubles do not accidentally gain a broader read API.
type SessionLookupStore interface {
	GetSession(ctx context.Context, id, userID string) (*Session, error)
}

// Site represents a protected site configuration.
// 受保护站点配置。
type Site struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Domains       []string     `json:"domains"`   // 监听域名
	Upstreams     []string     `json:"upstreams"` // 上游服务器
	ListenPort    int          `json:"listen_port"`
	LoadBalance   string       `json:"loadbalance"`
	EnableSSL     bool         `json:"enable_ssl"`
	CertFile      string       `json:"cert_file,omitempty"`
	KeyFile       string       `json:"key_file,omitempty"`
	WAFEnabled    bool         `json:"waf_enabled"`
	WAFMode       string       `json:"waf_mode"`
	ParanoiaLevel int          `json:"paranoia_level"`
	Advanced      SiteAdvanced `json:"advanced"`
	Enabled       bool         `json:"enabled"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

type SiteAdvanced struct {
	SchemaVersion    int                   `json:"schema_version,omitempty"`
	WebSocketEnabled bool                  `json:"websocket_enabled"`
	GRPCEnabled      bool                  `json:"grpc_enabled"`
	Certificate      CertificateConfig     `json:"certificate"`
	Origin           OriginConfig          `json:"origin"`
	HealthCheck      SiteHealthCheckConfig `json:"health_check"`
	Protection       SiteProtectionConfig  `json:"protection"`
	SemanticPolicy   SiteSemanticPolicy    `json:"semantic_policy"`
	Policy           SiteProtectionPolicy  `json:"policy"`
	Response         SiteResponseConfig    `json:"response"`
	Rewrite          []SiteRewriteRule     `json:"rewrite"`
	CustomRules      []SiteCustomRule      `json:"custom_rules,omitempty"`
	AccessControl    SiteAccessControl     `json:"access_control"`
	PHP2Shell        SitePHP2ShellConfig   `json:"php2shell"`
	// AccessLogEnabled records normal pass/cache/redirect traffic. Security events always log.
	// Omitted/nil defaults to true for backward compatibility.
	AccessLogEnabled *bool `json:"access_log_enabled,omitempty"`
}

// SitePHP2ShellConfig persists per-site PHP2Shell detector settings so editing
// an unrelated site field cannot silently reset the detector to defaults.
type SitePHP2ShellConfig struct {
	Enabled               *bool    `json:"enabled,omitempty"`
	BlockUploadProgress   bool     `json:"block_upload_progress"`
	BlockAllMultipart     bool     `json:"block_all_multipart"`
	MaxParts              int      `json:"max_parts"`
	MaxArrayDepth         int      `json:"max_array_depth"`
	MaxEmptyFilenameParts int      `json:"max_empty_filename_parts"`
	AllowPaths            []string `json:"allow_paths,omitempty"`
}

// SiteSemanticPolicy is commercial ops config for the staged analyzer.
type SiteSemanticPolicy struct {
	DetectionBudget       string   `json:"detection_budget,omitempty"`
	BudgetExhaustedPolicy string   `json:"budget_exhausted_policy"`
	DecodeDepth           int      `json:"decode_depth"`
	PathAllowlist         []string `json:"path_allowlist"`
	ParamAllowlist        []string `json:"param_allowlist"`
	PromoteSeconds        int      `json:"promote_seconds"`
	AutoAgree             bool     `json:"auto_agree"`
	FingerprintDeny       []string `json:"fingerprint_deny,omitempty"`
	// ActionThresholds and RouteOverrides carry waf.semantic_policy's
	// block/challenge/log ladder. They are persisted so a console site edit
	// cannot silently reset a route policy that was written in the config file.
	// The ladder is a pointer because omitempty has no effect on a struct value:
	// an unset ladder must not appear as a zero object in every stored site.
	ActionThresholds *SiteSemanticActionThresholds `json:"action_thresholds,omitempty"`
	RouteOverrides   []SiteSemanticRouteOverride   `json:"route_overrides,omitempty"`
}

// SiteSemanticActionThresholds mirrors config.SemanticActionThresholds.
type SiteSemanticActionThresholds struct {
	Block     float64 `json:"block"`
	Challenge float64 `json:"challenge"`
	Log       float64 `json:"log"`
}

// SiteSemanticRouteOverride mirrors config.SemanticRouteOverride.
type SiteSemanticRouteOverride struct {
	Path      string   `json:"path"`
	Params    []string `json:"params,omitempty"`
	Block     float64  `json:"block"`
	Challenge float64  `json:"challenge"`
	Log       float64  `json:"log"`
	Action    string   `json:"action,omitempty"`
}

type CertificateConfig struct {
	Mode          string         `json:"mode"`
	CertPEM       string         `json:"cert_pem,omitempty"`
	KeyPEM        string         `json:"key_pem,omitempty"`
	AutoRenew     bool           `json:"auto_renew"`
	ForceHTTPS    bool           `json:"force_https"`
	HSTS          bool           `json:"hsts"`
	MinTLSVersion string         `json:"min_tls_version"`
	ACME          SiteACMEConfig `json:"acme"`
}

type SiteACMEConfig struct {
	ProviderID    string            `json:"provider_id"`
	DNSAPI        string            `json:"dns_api"`
	AccountEmail  string            `json:"account_email"`
	Server        string            `json:"server"`
	KeyType       string            `json:"key_type"`
	ACMESHPath    string            `json:"acme_sh_path"`
	Home          string            `json:"home"`
	CertDir       string            `json:"cert_dir"`
	ReloadCommand string            `json:"reload_command"`
	Domains       []string          `json:"domains"`
	Env           map[string]string `json:"env"`
	Notify        bool              `json:"notify"`
	LastStatus    string            `json:"last_status"`
	LastRunID     string            `json:"last_run_id"`
	LastIssuedAt  time.Time         `json:"last_issued_at,omitempty"`
	ExpiresAt     time.Time         `json:"expires_at,omitempty"`
}

type OriginConfig struct {
	Scheme            string `json:"scheme"`
	PassHost          bool   `json:"pass_host"`
	HostHeader        string `json:"host_header"`
	ProxyTimeout      string `json:"proxy_timeout"`
	MaxBodyBytes      int64  `json:"max_body_bytes"`
	MaxHeaderSize     int    `json:"max_header_size"`
	MaxOriginInflight int    `json:"max_origin_inflight,omitempty"`
}

type SiteHealthCheckConfig struct {
	Enabled            bool   `json:"enabled"`
	Path               string `json:"path"`
	Interval           string `json:"interval"`
	Timeout            string `json:"timeout"`
	HealthyThreshold   int    `json:"healthy_threshold"`
	UnhealthyThreshold int    `json:"unhealthy_threshold"`
}

type SiteProtectionConfig struct {
	AttackGuard      string `json:"attack_guard,omitempty"`
	SemanticSQL      bool   `json:"semantic_sql"`
	SemanticXSS      bool   `json:"semantic_xss"`
	SemanticRCE      bool   `json:"semantic_rce"`
	SemanticLFI      bool   `json:"semantic_lfi"`
	SemanticXXE      bool   `json:"semantic_xxe"`
	SemanticSSRF     bool   `json:"semantic_ssrf"`
	SemanticNoSQL    bool   `json:"semantic_nosql"`
	SemanticSSTI     bool   `json:"semantic_ssti"`
	SemanticWebshell bool   `json:"semantic_webshell,omitempty"`
	Bot              *bool  `json:"bot,omitempty"`
	RateLimit        *bool  `json:"ratelimit,omitempty"`
	ACL              *bool  `json:"acl,omitempty"`
	APISecurity      *bool  `json:"apisec,omitempty"`
}

type SiteProtectionPolicy struct {
	WebAttack   string `json:"web_attack"`
	APISecurity string `json:"api_security"`
	BotCC       string `json:"bot_cc"`
	ThreatIntel string `json:"threat_intel"`
}

type SiteResponseConfig struct {
	Enabled           bool                         `json:"enabled"`
	MaxBodyBytes      int64                        `json:"max_body_bytes"`
	SensitivePatterns []string                     `json:"sensitive_patterns"`
	Inspection        SiteResponseInspectionPolicy `json:"inspection"`
	TamperKey         string                       `json:"tamper_key,omitempty"`
	TamperSnapshots   []SiteTamperSnapshot         `json:"tamper_snapshots,omitempty"`
}

// SiteResponseInspectionPolicy stores the raw configured fail mode. The
// default for an empty value is resolved by internal/config, so the storage
// layer must not substitute one and silently change exposure policy.
type SiteResponseInspectionPolicy struct {
	FailMode string `json:"fail_mode,omitempty"`
}

type SiteTamperSnapshot struct {
	URL        string    `json:"url"`
	MAC        string    `json:"mac"`
	Size       int       `json:"size"`
	CapturedAt time.Time `json:"captured_at"`
}

type SiteRewriteRule struct {
	ID           string `json:"id"`
	Pattern      string `json:"pattern"`
	Replacement  string `json:"replacement"`
	RedirectCode int    `json:"redirect_code"`
	Enabled      bool   `json:"enabled"`
}

// SiteCustomRule is a live site-scoped pattern applied by the request pipeline.
type SiteCustomRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Pattern     string `json:"pattern"`
	Location    string `json:"location"`
	Action      string `json:"action"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
}

type SiteAccessControl struct {
	AuthEnabled           bool                `json:"auth_enabled"`
	WaitingRoom           bool                `json:"waiting_room"`
	DynamicGuard          bool                `json:"dynamic_guard"`
	TrustedCIDRs          []string            `json:"trusted_cidrs"`
	TrustedProxyProviders map[string][]string `json:"trusted_proxy_providers,omitempty"`
}

// Rule represents a custom WAF rule.
// 自定义 WAF 规则。
type Rule struct {
	ID          string `json:"id"`
	SiteID      string `json:"site_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Pattern     string `json:"pattern"`
	Location    string `json:"location"` // uri/query/header/body/cookie
	Action      string `json:"action"`   // block/log/challenge
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
}

// User represents an admin user.
// 管理员用户。
type User struct {
	ID              string    `json:"id"`
	Username        string    `json:"username"`
	PasswordHash    string    `json:"-"`
	Role            string    `json:"role"` // admin/readonly/custom
	TwoFAEnabled    bool      `json:"two_fa_enabled"`
	TwoFASecret     string    `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	CredentialEpoch uint64    `json:"-"`
}

// UserUsernameRepair is the durable audit record for an explicit repair of a
// historical non-canonical username.
type UserUsernameRepair struct {
	ID              string    `json:"id"`
	UserID          string    `json:"user_id"`
	OldUsername     string    `json:"old_username"`
	NewUsername     string    `json:"new_username"`
	Actor           string    `json:"actor"`
	Reason          string    `json:"reason"`
	RevokedSessions int64     `json:"revoked_sessions"`
	CreatedAt       time.Time `json:"created_at"`
}

// Session represents a revocable admin API session.
// 可撤销的管理端 API 会话。
type Session struct {
	ID              string    `json:"id"`
	UserID          string    `json:"user_id"`
	Username        string    `json:"username"`
	Role            string    `json:"role"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	RevokedAt       time.Time `json:"revoked_at,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	CredentialEpoch uint64    `json:"-"`
}
