export type Site = {
  id: string;
  name: string;
  domains: string[];
  upstreams: string[];
  listen_port: number;
  loadbalance: 'round_robin' | 'weighted' | 'ip_hash' | string;
  enable_ssl: boolean;
  cert_file?: string;
  key_file?: string;
  waf_enabled: boolean;
  waf_mode: 'block' | 'monitor' | 'off' | string;
  paranoia_level: number;
  advanced: SiteAdvanced;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
};

/**
 * One parsed nginx `server` block returned by `POST /nginx/import`.
 *
 * This is a *parse result*, not a stored site: the endpoint never writes to the
 * database, so it carries no `created_at`/`updated_at`, its `id` is derived from
 * the first domain (`a.b` -> `a-b`) rather than being a storage UUID, and
 * `upstreams` are `{ address, weight }` objects instead of the plain strings used
 * by `Site`. Callers must convert it before creating a real site.
 */
export type NginxImportSite = {
  id?: string;
  name?: string;
  domains?: string[];
  upstreams?: { address?: string; weight?: number }[];
  listen_port?: number;
  loadbalance?: string;
  enable_ssl?: boolean;
  cert_file?: string;
  key_file?: string;
  enabled?: boolean;
  waf?: {
    enabled?: boolean;
    mode?: 'block' | 'monitor' | 'off' | string;
    rewrite?: SiteRewriteRule[];
  };
};

export type SiteAdvanced = {
  /** Explicit HTTP/2 gRPC pass-through; protobuf/frame inspection is unavailable. */
  grpc_enabled?: boolean;
  websocket_enabled?: boolean;
  certificate: SiteCertificateConfig;
  origin: SiteOriginConfig;
  health_check: SiteHealthCheckConfig;
  protection: SiteProtectionConfig;
  semantic_policy: SiteSemanticPolicy;
  policy: ProtectionPolicyConfig;
  response: SiteResponseConfig;
  rewrite: SiteRewriteRule[];
  custom_rules?: SiteCustomRule[];
  access_control: SiteAccessControl;
  /** When true (default), write normal pass/cache/redirect access logs. Security events always log. */
  access_log_enabled?: boolean;
};

export type BudgetExhaustedPolicy = 'auto' | 'open' | 'observe' | 'closed' | '';

export type SiteSemanticPolicy = {
  budget_exhausted_policy: BudgetExhaustedPolicy | string;
  path_allowlist: string[];
  param_allowlist: string[];
  promote_seconds: number;
  auto_agree: boolean;
  fingerprint_deny?: string[];
};

export type ProtectionLevel = 'off' | 'low' | 'smart' | 'high' | 'strict' | '';

export type ProtectionPolicyConfig = {
  web_attack: ProtectionLevel;
  api_security: ProtectionLevel;
  bot_cc: ProtectionLevel;
  threat_intel: ProtectionLevel;
};

export type SiteCertificateConfig = {
  mode: 'file' | 'inline' | 'acme' | string;
  cert_pem?: string;
  key_pem?: string;
  auto_renew: boolean;
  force_https: boolean;
  hsts: boolean;
  min_tls_version: string;
  acme: SiteACMEConfig;
};

export type SiteACMEConfig = {
  provider_id: string;
  dns_api: string;
  account_email: string;
  server: string;
  key_type: string;
  acme_sh_path: string;
  home: string;
  cert_dir: string;
  reload_command: string;
  domains: string[];
  env: Record<string, string>;
  notify: boolean;
  last_status?: string;
  last_run_id?: string;
  last_issued_at?: string;
  expires_at?: string;
};

export type ACMEDNSProvider = {
  id: string;
  name: string;
  api: string;
  env?: Record<string, string>;
  enabled: boolean;
};

export type ACMEEvent = {
  step: string;
  status: 'pending' | 'running' | 'succeeded' | 'failed' | string;
  message?: string;
  output?: string;
  timestamp: string;
};

export type ACMEIssueRequest = {
  provider_id: string;
  dns_api: string;
  dns_env: Record<string, string>;
  account_email: string;
  server: string;
  key_type: string;
  auto_renew: boolean;
  notify: boolean;
};

export type ACMEIssueResult = {
  run_id: string;
  site_id: string;
  domains: string[];
  cert_file: string;
  key_file: string;
  fullchain: string;
  key_type: string;
  server: string;
  dns_api: string;
  events: ACMEEvent[];
  issued_at: string;
  renew_after?: string;
  auto_renew: boolean;
  notify: boolean;
  elapsed_ms: number;
  provider_id?: string;
  primary_name: string;
};

export type ACMEIssueResponse = {
  site: Site;
  result: ACMEIssueResult;
  events: ACMEEvent[];
  cert: { cert_file: string; key_file: string };
  issued: boolean;
  acme: SiteACMEConfig;
  summary: { site_id: string; domains: string[]; run_id: string };
};

export type SiteOriginConfig = {
  scheme: 'http' | 'https' | string;
  pass_host: boolean;
  host_header: string;
  proxy_timeout: number | string;
  max_body_bytes: number;
  max_header_size: number;
  max_origin_inflight?: number;
};

export type SiteHealthCheckConfig = {
  enabled: boolean;
  path: string;
  interval: number | string;
  timeout: number | string;
  healthy_threshold: number;
  unhealthy_threshold: number;
};

export type SiteProtectionConfig = {
  attack_guard?: '' | 'inherit' | 'monitor' | 'off';
  semantic_sql: boolean;
  semantic_xss: boolean;
  semantic_rce: boolean;
  semantic_lfi: boolean;
  semantic_xxe: boolean;
  semantic_ssrf: boolean;
  semantic_nosql: boolean;
  semantic_ssti: boolean;
  semantic_webshell?: boolean;
  bot?: boolean;
  ratelimit?: boolean;
  acl?: boolean;
  apisec?: boolean;
};

export type SiteResponseConfig = {
  enabled: boolean;
  max_body_bytes: number;
  sensitive_patterns: string[];
  tamper_key?: string;
  tamper_snapshots?: SiteTamperSnapshot[];
  inspection?: { fail_mode?: string };
};

export type SiteTamperSnapshot = {
  url: string;
  mac: string;
  size: number;
  captured_at: string;
};

export type SiteRewriteRule = {
  id: string;
  pattern: string;
  replacement: string;
  redirect_code: number;
  enabled: boolean;
};

export type SiteCustomRule = {
  id: string;
  name: string;
  pattern: string;
  location: string;
  action: string;
  severity: string;
  enabled: boolean;
  priority: number;
};

export type SiteAccessControl = {
  auth_enabled: boolean;
  waiting_room: boolean;
  dynamic_guard: boolean;
  trusted_cidrs: string[];
  trusted_proxy_providers?: Record<string, string[]>;
};

export type Rule = {
  id: string;
  site_id: string;
  name: string;
  description: string;
  pattern: string;
  location: string;
  action: string;
  severity: string;
  enabled: boolean;
  priority: number;
};

export type ACLRule = {
  id: string;
  name: string;
  method: string;
  path_prefix: string;
  header: string;
  header_value: string;
  action: string;
  severity: string;
  enabled: boolean;
};

export type ProtectionCaptchaType =
  | 'random'
  | 'pow'
  | 'curve_draw'
  | 'curve_slider'
  | 'shape_slider'
  | 'rotate'
  | 'restore_slider'
  | 'angle'
  | 'scratch'
  | 'text_click'
  | 'icon_click';

export type ProtectionConfig = {
  policy: ProtectionPolicyConfig;
  ip: {
    whitelist: string[];
    blacklist: string[];
    access_rules: IPAccessRule[];
    reputation_overrides: Record<string, number>;
    geoip: {
      enabled: boolean;
      database: string;
      precision_database: string;
      blocked_countries: string[];
      country_cidrs: Record<string, string[]>;
    };
    tags: Record<string, string[]>;
    threat_intel: ThreatIntelIndicator[];
    providers: ThreatIntelProvider[];
  };
  ratelimit: {
    enabled: boolean;
    default: {
      requests: number;
      window: number | string;
      burst: number;
    };
  };
  bot: {
    enabled: boolean;
    challenge_backend?: 'memory' | 'redis' | string;
    captcha_provider?: 'builtin' | 'cap' | string;
    risk_level?: number;
    risk_low_threshold?: number;
    risk_medium_threshold?: number;
    risk_high_threshold?: number;
    risk_block_threshold?: number;
    risk_confidence_min?: number;
    js_challenge: boolean;
    captcha: boolean;
    captcha_type: ProtectionCaptchaType | string;
    captcha_types: ProtectionCaptchaType[];
    captcha_challenge_ttl: number | string;
    captcha_failure_window: number | string;
    captcha_block_duration: number | string;
    captcha_escalation_types: ProtectionCaptchaType[];
    captcha_binding_mode: 'strict_ip_ua' | 'ip_prefix_ua' | string;
    captcha_policy_version: string;
    captcha_max_attempts: number;
    image_captcha_length: number;
    image_captcha_width: number;
    image_captcha_height: number;
    image_captcha_audio_limit: number;
    slider_captcha_width: number;
    slider_captcha_height: number;
    slider_captcha_piece: number;
    slider_captcha_tolerance: number;
    slider_captcha_min_drag: number | string;
    slider_captcha_track_required: boolean;
    captcha_mobile_type: 'pow' | 'image' | string;
    challenge_difficulty: number;
    altcha_max_number: number;
    altcha_header_name: string;
    clearance_header_enabled?: boolean;
    clearance_header_name?: string;
    clearance_method_scope?: boolean;
    clearance_state_capacity?: number;
    pow_max_difficulty?: number;
    pow_accept_legacy?: boolean;
    clearance_accept_legacy?: boolean;
    waiting_room: boolean;
    waiting_room_max_active: number;
    waiting_room_ttl: number | string;
    challenge_ttl: number | string;
    cookie_name: string;
    secret: string;
    path_prefixes: string[];
    exempt_path_prefixes: string[];
    allowed_user_agents: string[];
    suspicious_user_agents: string[];
  };
  acl: {
    enabled: boolean;
    rules: ACLRule[];
  };
};

export type ScheduledTask = {
  id: string;
  name: string;
  type: string;
  schedule: string;
  every: number | string;
  frequency?: string;
  at?: string;
  target: string;
  channel?: string;
  recipient?: string;
  /** Recipient is blank when redacted; preserve it on an unchanged update. */
  recipient_configured?: boolean;
  period?: string;
  format?: string;
  keep: number;
  enabled: boolean;
  created_at?: string;
};

/** One past execution of a scheduled task (GET /scheduler/history). */
export type ScheduledTaskHistoryEntry = {
  task_id: string;
  started_at: string;
  /** Duration in nanoseconds (Go time.Duration marshals as an integer). */
  duration: number;
  success: boolean;
  error?: string;
};

export type EdgeConfig = {
  headers: {
    enabled: boolean;
    rules: Array<{
      id: string;
      name: string;
      operation: 'set' | 'add' | 'delete';
      header: string;
      value: string;
      path_prefix: string;
      enabled: boolean;
    }>;
  };
  cache: {
    enabled: boolean;
    mode: string;
    ttl: number | string;
    status_codes: number[];
    path_prefixes: string[];
    max_body_bytes: number;
  };
  compression: {
    enabled: boolean;
    algorithms: string[];
    level: number;
    min_bytes: number;
    content_types: string[];
  };
};

export type StorageStats = {
  data_dir: string;
  log_dir: string;
  data: number;
  logs: number;
};

export type StorageCleanupResult = {
  cleaned: boolean;
  target: string;
  keep: number;
  scanned: number;
  removed: number;
  timestamp: string;
};

export type BlockTemplate = {
  id: string;
  name: string;
  description: string;
  html: string;
};

export type BlockPageConfig = {
  template_id: string;
  custom_enabled: boolean;
  custom_html: string;
};

export type BlockPagePreview = {
  html: string;
  event_id: string;
  trace_id: string;
  status: number;
};

export type AIConfig = {
  enabled: boolean;
  provider: 'openai' | 'anthropic' | string;
  api_base: string;
  api_key?: string;
  api_key_set: boolean;
  model: string;
  invocation_model_name?: string;
  display_model_name?: string;
  context_window?: number;
  reasoning_effort?: AIReasoningEffort;
  max_requests?: number;
  max_in_flight?: number;
  max_subjects?: number;
  rate_window?: number | string;
  subject_ttl?: number | string;
  model_list_path?: string;
  balance_path?: string;
  usage_path?: string;
  configured_catalog?: AIModelCatalogEntry[];
  async: boolean;
  allow_private_api_base: boolean;
  assistant?: AIModelConfig;
  reasoning?: AIModelConfig;
  self_learning?: AISelfLearningConfig;
  knowledge?: AIKnowledgeConfig;
};

export type AIModelConfig = {
  provider: 'openai' | 'anthropic' | string;
  api_base: string;
  api_key?: string;
  api_key_set: boolean;
  model: string;
  invocation_model_name?: string;
  display_model_name?: string;
  context_window?: number;
  reasoning_effort?: AIReasoningEffort;
  model_list_path?: string;
  balance_path?: string;
  usage_path?: string;
  configured_catalog?: AIModelCatalogEntry[];
  allow_private_api_base: boolean;
};

export type AIReasoningEffort = 'none' | 'low' | 'medium' | 'high' | 'xhigh';

export type AIModelCatalogEntry = {
  id: string;
  display_name?: string;
  context_window?: number;
  reasoning_efforts?: AIReasoningEffort[];
};

export type AISelfLearningConfig = {
  enabled: boolean;
  auto_apply: boolean;
  dry_run: boolean;
  interval: number | string;
  at: string;
  min_confidence: number;
  min_events: number;
  max_events: number;
  max_rules_per_run: number;
  action: 'block' | 'challenge' | 'log' | string;
};

export type AIKnowledgeConfig = {
  enabled: boolean;
  builtin: boolean;
  max_snippets: number;
  file?: string;
};

export type AIModelInfo = {
  id: string;
  owned_by?: string;
  created?: number;
  display_name?: string;
  invocation_model_name?: string;
  context_window?: number;
  reasoning_efforts?: AIReasoningEffort[];
};

export type AIUsageBreakdown = {
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  call_count: number;
};

export type AIUsageSnapshot = AIUsageBreakdown & {
  range: { start: string; end: string };
  input_tokens_formatted: string;
  output_tokens_formatted: string;
  total_tokens_formatted: string;
  by_provider?: Record<string, AIUsageBreakdown>;
  by_model?: Record<string, AIUsageBreakdown>;
};

export type AIProviderBalance = {
  available?: number;
  used?: number;
  limit?: number;
  currency?: string;
};

export type AIProviderUsage = Partial<AIUsageBreakdown>;

export type AIProviderOpsStatus = {
  target: 'assistant' | 'reasoning' | string;
  provider: string;
  status: 'ready' | 'disabled' | 'degraded' | 'unavailable' | string;
  display_model_name?: string;
  invocation_model_name?: string;
  context_window?: number;
  reasoning_effort?: AIReasoningEffort;
  balance_configured: boolean;
  usage_configured: boolean;
  balance?: AIProviderBalance;
  provider_usage?: AIProviderUsage;
  issue?: string;
};

export type AIProviderOpsResponse = {
  items: AIProviderOpsStatus[];
  total: number;
};

export type AISelfLearningReport = {
  started_at: string;
  finished_at: string;
  dry_run: boolean;
  auto_apply: boolean;
  window_start: string;
  window_end: string;
  scanned: number;
  groups: number;
  candidates: AISelfLearningCandidate[];
  applied: Rule[];
  skipped: Array<{ candidate: AISelfLearningCandidate; reason: string }>;
};

export type AISelfLearningCandidate = {
  site_id: string;
  category: string;
  location: string;
  pattern: string;
  action: string;
  severity: string;
  confidence: number;
  event_count: number;
  evidence_ids: string[];
  reason: string;
  ai_reviewed: boolean;
};

export type IntelCandidateState = 'draft' | 'shadow' | 'canary' | 'active' | 'expired' | 'rejected';

export type IntelTrustLevel = 'official' | 'vendor' | 'community' | 'unknown' | string;

export type IntelProvenance = {
  source_id: string;
  source_trust: IntelTrustLevel;
  item_id: string;
  extractor: string;
  references?: string[];
  approved?: boolean;
  approved_by?: string;
};

/** A compiled rule awaiting review. Imports always start in `draft`, log-only. */
export type IntelCandidate = {
  id: string;
  item_id: string;
  site_id: string;
  rule_json: string;
  action: string;
  state: IntelCandidateState;
  confidence: number;
  provenance: IntelProvenance;
  ttl: number;
  created_at: string;
};

export type IntelItem = {
  id: string;
  source_id: string;
  external_ids?: string[];
  title?: string;
  content_hash?: string;
  published_at?: string;
  products?: string[];
  affected_versions?: string[];
  attack_vector?: string;
  exploit_status?: string;
  references?: string[];
  raw_excerpt?: string;
  corroborating_source_ids?: string[];
};

export type IntelImpactVerdict = 'allow-shadow' | 'needs-review' | 'reject';

export type IntelImpactAssessment = {
  candidate_id: string;
  observations: number;
  would_block: number;
  unique_paths: string[];
  path_coverage: number;
  benign_blocks: number;
  benign_block_rate: number;
  match_rate: number;
  broadness: number;
  multipart_shapes: number;
  status_distribution?: Record<string, number>;
  verdict: IntelImpactVerdict;
  requires_approval_for_block: boolean;
  reasons?: string[];
};

export type IntelPlanState = 'draft' | 'shadow' | 'canary' | 'active' | 'rolled_back' | 'expired';

export type IntelRolloutPlan = {
  candidate_id: string;
  action: string;
  state: IntelPlanState;
  revision: number;
  created_at: string;
  updated_at: string;
  expires_at: string;
  shadow_started_at?: string;
  canary_started_at?: string;
  activated_at?: string;
  rolled_back_at?: string;
  canary_percent?: number;
  approved?: boolean;
  approved_by?: string;
  stable_state: IntelPlanState;
  stable_revision: number;
  rollback_reason?: string;
};

export type IntelImportRequest = {
  url: string;
  site_id: string;
  path_prefix?: string;
  methods?: string[];
};

export type IntelImportCandidate = {
  candidate: IntelCandidate;
  impact: IntelImpactAssessment;
};

export type IntelImportResponse = {
  job_id: string;
  item: IntelItem;
  candidate: IntelCandidate;
  impact: IntelImpactAssessment;
  candidates: IntelImportCandidate[];
  item_created: boolean;
  candidate_created: boolean;
};

export type IntelItemsResponse = {
  items: IntelItem[];
  count: number;
};

export type IntelCandidatesResponse = {
  candidates: IntelCandidate[];
  count: number;
};

export type IntelCandidateResponse = {
  candidate: IntelCandidate;
  plan?: IntelRolloutPlan;
  impact?: IntelImpactAssessment;
};

export type IntelImpactResponse = {
  site_id: string;
  profiles: number;
  assessments: IntelImpactAssessment[];
};

export type IntelCandidateQuery = {
  site_id?: string;
  state?: IntelCandidateState | '';
  limit?: number;
};

export type IntelApproveRequest = {
  approved_by: string;
  confirm: true;
  action?: 'log' | 'challenge' | 'block';
};

export type IntelRejectRequest = {
  rejected_by?: string;
  reason?: string;
};

export type AttackAnalysis = {
  log_id: string;
  risk: string;
  summary: string;
  reasoning_summary?: string;
  evidence: string[];
  event_type: string;
  ai_used: boolean;
  recommended_actions: string[];
  provider?: string;
  model?: string;
  input_tokens?: number;
  output_tokens?: number;
  total_tokens?: number;
};

export type AIEventsAnalysisResponse = {
  items: AttackAnalysis[];
  total: number;
};

export type AIAssistantReply = {
  answer: string;
  reasoning_summary?: string;
  ai_used: boolean;
  log_ids: string[];
  events: number;
  blocked: number;
  challenge: number;
  provider?: string;
  model?: string;
  input_tokens?: number;
  output_tokens?: number;
  total_tokens?: number;
  tool_executions?: AIToolExecution[];
  trace?: AIAssistantTraceEvent[];
};

export type AIAssistantTraceEvent = {
  type: string;
  message: string;
  provider?: string;
  model?: string;
  mode?: string;
  tool_name?: string;
  args?: Record<string, unknown>;
  result?: AIToolResult;
  approval?: AIApprovalRequest;
  error?: string;
  at?: string;
  input_tokens?: number;
  output_tokens?: number;
  total_tokens?: number;
};

export type AIToolSensitivity = 'read_only' | 'modify' | 'destructive' | string;

export type AIApprovalStatus = 'pending' | 'approved' | 'executing' | 'rejected' | 'executed' | 'failed' | string;

export type AIToolResult = {
  success: boolean;
  output: string;
  diff?: string;
  error?: string;
};

export type AIApprovalRequest = {
  id: string;
  tool_name: string;
  args: Record<string, unknown>;
  sensitivity: number | string;
  diff?: string;
  status: AIApprovalStatus;
  requester_subject?: string;
  requester_session_id?: string;
  requester_username?: string;
  approved_by_subject?: string;
  approved_by_session_id?: string;
  approved_by_username?: string;
  rejected_by_subject?: string;
  rejected_by_session_id?: string;
  rejected_by_username?: string;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  consumed_at?: string;
  error?: string;
};

export type AIApprovalList = {
  items: AIApprovalRequest[];
  total: number;
};

export type AIToolExecution = {
  name: string;
  description?: string;
  sensitivity: AIToolSensitivity;
  args?: Record<string, unknown>;
  result?: AIToolResult;
  approval?: AIApprovalRequest;
  error?: string;
};

export type AIToolDefinition = {
  name: string;
  description: string;
  sensitivity: AIToolSensitivity;
  parameters: Record<string, unknown>;
};

export type LogEntry = {
  id: string;
  timestamp: string;
  trace_id: string;
  site_id: string;
  client_ip: string;
  method: string;
  uri: string;
  status_code: number;
  action: 'pass' | 'block' | 'challenge' | 'log' | string;
  detector_id: string;
  category: string;
  severity: string;
  message: string;
  payload: string;
  user_agent: string;
  country: string;
  latency: number;
  tags?: string[];
  metadata?: Record<string, unknown>;
};

export type LogQuery = {
  limit?: number;
  offset?: number;
  id?: string;
  site_id?: string;
  client_ip?: string;
  category?: string;
  action?: string;
  trace_id?: string;
  search?: string;
  kind?: 'security' | 'access' | 'all';
  tag?: string[];
  start?: string;
  end?: string;
  after?: string;
  after_id?: string;
  before?: string;
  before_id?: string;
  watermark?: string;
  watermark_id?: string;
  ascending?: boolean;
};

export type LogResponse = {
  items: LogEntry[];
  total: number;
};

export type AttackMapEvent = {
  id: string;
  timestamp: string;
  trace_id?: string;
  client_ip?: string;
  method?: string;
  uri?: string;
  action?: string;
  category?: string;
  severity?: string;
  status_code?: number;
  country?: string;
  metadata?: Record<string, unknown>;
};

export type AttackMapAggregate = {
  key: string;
  country_code: string;
  country: string;
  continent?: string;
  location_name?: string;
  admin_code?: string;
  precision?: string;
  location_source?: string;
  accuracy_radius_km?: number;
  lat?: number;
  lon?: number;
  mappable: boolean;
  attacks: number;
  blocked: number;
  severity: string;
  severity_rank: number;
  top_category?: string;
  categories?: Record<string, number>;
  source_prefixes?: Record<string, number>;
  events?: AttackMapEvent[];
};

export type AttackMapAggregateResponse = {
  items: AttackMapAggregate[];
  events: AttackMapEvent[];
  total: number;
  has_more: boolean;
  next?: { time: string; id: string };
  generated_at: string;
};

export type AttackMapAggregateQuery = {
  limit?: number;
  after?: string;
  after_id?: string;
};

export type ReviewStatus = 'pending' | 'blocked' | 'allowed' | string;
export type ReviewDecision = 'block_payload' | 'block_uri' | 'block_ip' | 'block_fingerprint' | 'allow' | 'allow_whitelist' | string;

export type ReviewItem = {
  id: string;
  trace_id: string;
  site_id: string;
  client_ip: string;
  method: string;
  uri: string;
  category: string;
  severity: string;
  payload: string;
  protection_level: number;
  shape: string;
  source?: string;
  param_name?: string;
  fingerprint?: string;
  status: ReviewStatus;
  ai_verdict?: string;
  decided_by_subject?: string;
  decided_by_name?: string;
  decided_by_role?: string;
  decided_at?: string;
  decision?: ReviewDecision;
  applied_rule_id?: string;
  created_at: string;
};

export type ReviewQuery = {
  site_id?: string;
  category?: string;
  status?: string;
  search?: string;
  start?: string;
  end?: string;
  after?: string;
  after_id?: string;
  before?: string;
  before_id?: string;
  watermark?: string;
  watermark_id?: string;
  limit?: number;
  offset?: number;
};

export type ReviewResponse = {
  items: ReviewItem[];
  total: number;
};

export type BotChallengeOutcome = 'issued' | 'passed' | 'failed' | 'blocked';
export type BotChallengeEvent = { id: string; traceId: string; timestamp: string; clientIp: string; siteId: string; country: string; challengeType?: string; outcome: BotChallengeOutcome; reason: string };
export type BotChallengeTypeEffect = { type: string; issued: number; passed?: number; failed?: number; passRate?: number };
export type BotChallengeTrendPoint = { timestamp: string; challenged: number; blocked: number; passed: number; failed: number };
export type BotChallengeOverview = { periodStart: string; periodEnd: string; challengedClients: number; blockedClients: number; captchaBlocked: number; passRate?: number; totalChallenges: number; trend: BotChallengeTrendPoint[]; typeEffects: BotChallengeTypeEffect[]; events: BotChallengeEvent[] };
export type BotChallengeMetricTotals = { challenged_people: number; challenges: number; blocked_people: number; blocks: number; captcha_blocks: number; successes: number; failures: number; pass_rate: number };
export type BotChallengeMetricPoint = { time: string; type: string; issued: number; successes: number; failures: number; blocks: number };
export type BotChallengeMetrics = { range: string; bucket: string; site_id?: string; start: string; end: string; totals: BotChallengeMetricTotals; trend: BotChallengeMetricPoint[] };

export type CAPTCHAAssetKind = 'background' | 'font' | 'icon' | 'logo';
export type CAPTCHAAsset = { id: string; kind: CAPTCHAAssetKind; name: string; content_type: string; size: number; sha256: string; created_at: string };
export type CAPTCHAAssetLimits = { max_image_bytes: number; max_font_bytes: number; max_pixels: number; max_assets: number; max_total_bytes: number };
export type CAPTCHAAssetConfig = {
  backend: 'local' | 's3';
  local: { path: string };
  s3: { endpoint: string; bucket: string; region: string; path_style: boolean; prefix: string; use_tls: boolean; allow_private_endpoint: boolean; request_timeout: number; credential_configured: boolean; metadata_key_configured: boolean };
  limits: CAPTCHAAssetLimits;
};
export type CAPTCHAAssetConfigUpdate = Omit<CAPTCHAAssetConfig, 's3'> & {
  s3: Omit<CAPTCHAAssetConfig['s3'], 'credential_configured' | 'metadata_key_configured'> & { credential_file: string; metadata_key_file: string };
};

export type CaptchaShellConfig = {
  logoUrl: string;
  logoAlt: string;
  showRefresh: boolean;
  showClose: boolean;
  failureRefreshDelayMs: number;
};

export type IPReputationEntry = {
  ip: string;
  list: 'whitelist' | 'blacklist' | 'monitor';
  reputation: number;
  reputation_override?: number;
  tags: string[];
  intel: ThreatIntelIndicator[];
  access_rules: IPAccessRuleRef[];
  stats: {
    total: number;
    blocked: number;
    by_type: Record<string, number>;
  };
};

export type IPAccessRule = {
  id: string;
  name: string;
  description: string;
  action: 'allow' | 'block' | 'monitor' | string;
  scope: 'global' | 'site' | 'path' | 'directory' | string;
  site_id: string;
  path_prefix: string;
  entries: string[];
  enabled: boolean;
};

export type IPAccessRuleRef = {
  id: string;
  name: string;
  action: string;
  scope: string;
  site_id?: string;
  path_prefix?: string;
  entries?: string[];
};

export type ThreatIntelIndicator = {
  id: string;
  value: string;
  type: string;
  severity: string;
  source: string;
  labels: string[];
  action?: string;
  confidence?: number;
  enabled?: boolean;
  expires_at?: string;
};

export type ThreatIntelProvider = {
  id: string;
  name: string;
  type: string;
  endpoint: string;
  api_key: string;
  auth_type?: string;
  format: string;
  action: string;
  min_severity: string;
  interval: number | string;
  headers: Record<string, string>;
  notes?: string;
  enabled: boolean;
};

export type IPRulesResponse = {
  whitelist: string[];
  blacklist: string[];
  access_rules: IPAccessRule[];
  reputation_overrides: Record<string, number>;
  tags: Record<string, string[]>;
  threat_intel: ThreatIntelIndicator[];
  providers: ThreatIntelProvider[];
  geoip: ProtectionConfig['ip']['geoip'];
  entries: IPReputationEntry[];
};

export type User = {
  id: string;
  username: string;
  role: string;
  two_fa_enabled: boolean;
  created_at?: string;
  updated_at?: string;
};

export type TOTPSetup = {
  secret: string;
  otpauth_url: string;
};

export type LoginCAPTCHAConfig = {
  enabled: boolean;
  provider?: 'builtin' | 'cap' | string;
  mode?: 'slider' | 'pow' | string;
  max_number: number;
  ttl: number | string;
  slider: LoginSliderCAPTCHAConfig;
};

export type CapStandaloneProviderConfig = {
  api_endpoint: string;
  widget_url: string;
  wasm_url: string;
  hashwx_url: string;
  timeout: number | string;
  secret_set?: boolean;
};

export type CAPTCHAProvidersConfig = {
  cap: CapStandaloneProviderConfig;
};

export type LoginSliderCAPTCHAConfig = {
  width: number;
  height: number;
  piece_size: number;
  tolerance: number;
  min_drag: number | string;
  pow_enabled: boolean;
  pow_max_number: number;
};

export type LoginSecurityEntryConfig = {
  enabled: boolean;
  path: string;
  cookie_name: string;
};

export type LoginBackgroundConfig = {
  enabled: boolean;
  type: 'auto' | 'image' | 'video' | string;
  url: string;
};

export type LoginBranding = {
  copyright: string;
  show_version: boolean;
  product_version: string;
};

export type LoginCAPTCHAPayload = {
  provider?: 'builtin' | 'cap' | string;
  mode?: 'slider' | 'pow' | string;
  receipt?: string;
  username?: string;
  challenge_id?: string;
  token?: string;
  algorithm?: string;
  challenge?: string;
  number?: number;
  salt?: string;
  signature?: string;
  slider?: LoginSliderCAPTCHAPayload;
};

export type LoginSliderCAPTCHAPayload = {
  token: string;
  x: number;
  drag_ms: number;
  track?: string;
};

export type LoginCAPTCHAChallenge = {
  algorithm: string;
  challenge: string;
  salt: string;
  signature: string;
  max_number: number;
  expires_at?: string;
};

export type LoginSliderCAPTCHAChallenge = {
  width: number;
  height: number;
  piece_size: number;
  track_width: number;
  target_y: number;
  tolerance: number;
  min_drag_ms: number;
  image: string;
  piece?: string;
  token: string;
  expires_at?: string;
};

export type LoginOptions = {
  captcha: {
    enabled: boolean;
    provider?: 'builtin' | 'cap' | string;
    mode?: 'slider' | 'pow' | string;
    algorithm?: string;
    max_number?: number;
    slider?: {
      width: number;
      height: number;
      piece_size: number;
      tolerance: number;
      min_drag_ms: number;
      pow_enabled?: boolean;
      pow_max_number?: number;
    };
  };
  background: LoginBackgroundConfig;
  branding?: LoginBranding;
};

export type PasskeyOptions = {
  enabled: boolean;
  rp_id?: string;
  rp_display_name?: string;
  user_verification?: string;
};

export type PasskeyCredentialDescriptorJSON = {
  id: string;
  type?: string;
  transports?: string[];
};

export type PasskeyPublicKeyOptions = {
  publicKey: {
    challenge: string;
    rp?: { id?: string; name?: string };
    user?: { id: string; name: string; displayName?: string };
    pubKeyCredParams?: Array<{ type: string; alg: number }>;
    timeout?: number;
    excludeCredentials?: PasskeyCredentialDescriptorJSON[];
    allowCredentials?: PasskeyCredentialDescriptorJSON[];
    authenticatorSelection?: Record<string, unknown>;
    attestation?: string;
    extensions?: Record<string, unknown>;
    rpId?: string;
    userVerification?: string;
  };
  session_token: string;
};

export type PasskeyCredentialSummary = {
  id: string;
  name: string;
  created_at?: string;
  last_used_at?: string;
  transports?: string[];
  backup_eligible?: boolean;
};

export type PasskeyCredentialList = {
  credentials: PasskeyCredentialSummary[];
};

export type LoginCAPTCHAResponse = {
  enabled: boolean;
  provider?: 'builtin' | 'cap' | string;
  mode?: 'slider' | 'pow' | string;
  challenge?: LoginCAPTCHAChallenge;
  slider?: LoginSliderCAPTCHAChallenge;
  cap?: LoginCapCAPTCHAChallenge;
};

export type LoginCapCAPTCHAChallenge = {
  challenge_id: string;
  api_endpoint: string;
  wasm_url: string;
  hashwx_url: string;
};

export type APISecAuthConfig = {
  enabled: boolean;
  jwt_issuers: string[];
  jwt_audiences: string[];
  required_scopes: string[];
  endpoint_policies: APISecAuthEndpointPolicyConfig[];
  jwt_algorithms: string[];
  jwt_shared_secret: string;
  jwt_public_key_file: string;
  jwt_public_key_pem: string;
  jwks_file: string;
  jwks_json: string;
  jwks_url: string;
  jwks_cache_file: string;
  jwks_refresh_interval: number | string;
};

export type APISecAuthEndpointPolicyConfig = {
  id: string;
  method: string;
  path_pattern: string;
  jwt_issuers: string[];
  jwt_audiences: string[];
  required_scopes: string[];
  enabled: boolean;
};

export type ManagementAPIToken = {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  notes?: string;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
  last_used_at?: string;
  expires_at?: string;
  revoked_at?: string;
  never_expire?: boolean;
};

export type ManagementAPIConfig = {
  enabled: boolean;
  tokens?: ManagementAPIToken[];
};

export type ManagementAPITokenList = {
  enabled: boolean;
  items: ManagementAPIToken[];
  total: number;
};

export type CreateManagementAPITokenRequest = {
  name: string;
  scopes: string[];
  ttl?: string;
  expires_at?: string;
  notes?: string;
  enabled?: boolean;
  never_expire?: boolean;
  confirm_never_expire?: boolean;
  confirmation_id?: string;
};

export type CreateManagementAPITokenResponse = {
  token: string;
  item: ManagementAPIToken;
};

export type APISecSystemConfig = {
  enabled?: boolean;
  auth?: Partial<APISecAuthConfig>;
  management_api?: Partial<ManagementAPIConfig>;
  discovery?: Record<string, unknown>;
  validation?: Record<string, unknown>;
  rate_limits?: Array<Record<string, unknown>>;
  [key: string]: unknown;
};

export type TimeSyncConfig = {
  enabled: boolean;
  sources: string[];
  selection_interval: number | string;
  sync_interval: number | string;
  timeout: number | string;
  samples_per_source: number;
  max_accepted_offset: number | string;
  max_root_dispersion: number | string;
  consensus_tolerance: number | string;
};

export type TimeSyncStatus = {
  enabled: boolean;
  state: 'disabled' | 'local' | 'synchronizing' | 'synchronized' | string;
  primary_source?: string;
  backup_source?: string;
  active_source?: string;
  offset_ms: number;
  rtt_ms: number;
  stratum?: number;
  last_success?: string;
  last_attempt?: string;
  consecutive_failures: number;
  total_failures: number;
  last_error?: string;
  current_time: string;
};

export type SystemConfig = {
	restart_required?: boolean;
	restart_fields?: string[];
	capabilities: {
		acme_auto_renew?: SystemCapability;
		grpc_proxy?: SystemCapability & { mode?: 'passthrough' | string; message?: string };
		grpc_message_inspection?: SystemCapability;
		backup?: SystemCapability;
		storage_cleanup?: SystemCapability;
		diagnostic_upload?: SystemCapability;
		kms_recovery?: SystemCapability;
		scoped_api_tokens?: SystemCapability;
		audit_signing?: SystemCapability;
		control_plane_redis?: SystemCapability & { configured?: boolean; scope?: string };
		request_shared_state?: SystemCapability;
		ota_updates: SystemCapability;
		vulnerability_feeds: SystemCapability;
		bot_challenge_redis: SystemCapability;
	};
  console: {
    login: {
      captcha: LoginCAPTCHAConfig;
      session_ttl?: number | string;
      security_entry: LoginSecurityEntryConfig;
      background: LoginBackgroundConfig;
      copyright: string;
      show_product_version?: boolean;
    };
    map: {
      china_boundary: MapBoundaryConfig;
    };
  };
  captcha_providers: CAPTCHAProvidersConfig;
  server: {
    listen: string;
    listen_tls: string;
    listen_http3: string;
    admin_listen: string;
    admin_public: boolean;
    admin_tls: {
      enabled: boolean;
      cert_file: string;
      key_file: string;
      self_signed: boolean;
    };
    read_timeout: number | string;
    write_timeout: number | string;
    idle_timeout: number | string;
    http3: {
      enabled: boolean;
      zero_rtt: boolean;
    };
  };
  time_sync?: TimeSyncConfig;
  tls: {
    auto_cert: boolean;
    cert_file: string;
    key_file: string;
    min_version: string;
    hsts: boolean;
  };
  storage: {
    sqlite: {
      path: string;
    };
    redis: {
      enabled: boolean;
      address: string;
    };
    clickhouse: {
      enabled: boolean;
      endpoint: string;
      allow_private_endpoint: boolean;
      database: string;
      table: string;
      username: string;
      password: string;
      timeout: number | string;
    };
    victorialogs: {
      enabled: boolean;
      endpoint: string;
      allow_private_endpoint: boolean;
      timeout: number | string;
    };
    postgresql: {
      enabled: boolean;
      dsn: string;
      table: string;
      timeout: number | string;
    };
    elasticsearch: {
      enabled: boolean;
      endpoint: string;
      allow_private_endpoint: boolean;
      index: string;
      username: string;
      password: string;
      api_key: string;
      headers: Record<string, string>;
      timeout: number | string;
    };
  };
  logging: {
    level: string;
    format: string;
    output: {
      type: string;
      file: {
        path: string;
        max_size: string;
        max_backups: number;
      };
    };
  };
  update: {
    ota: {
      enabled: boolean;
      server: string;
      channel: string;
      check_interval: number | string;
      auto_update_rules: boolean;
      auto_update_binary: boolean;
      verify_signature: boolean;
      public_key: string;
    };
  };
  acme: {
    enabled: boolean;
    acme_sh_path: string;
    home: string;
    server: string;
    account_email: string;
    cert_dir: string;
    key_type: string;
    reload_command: string;
    dns_providers: ACMEDNSProvider[];
    notify: boolean;
  };
  vulnerability: {
    enabled: boolean;
    feeds: Array<{
      id: string;
      name: string;
      type: string;
      url: string;
      interval: number | string;
      min_severity: string;
      notify: boolean;
      enabled: boolean;
    }>;
  };
  monitor: Record<string, unknown>;
  apisec: APISecSystemConfig;
  block_page: BlockPageConfig;
  version?: VersionInfo;
};

export type SystemCapability = {
	available: boolean;
	reason: string;
	message?: string;
	mode?: string;
};

export type OTAReleaseCandidate = {
  release_id: string;
  version: string;
  release_sequence: number;
  resource_url: string;
  crp_sha256: string;
  manifest_sha256: string;
  signature_set_sha256: string;
  source_root: string;
  trust_level: string;
  signature_status: string;
  index_sequence?: number;
};

export type OTAStatus = {
  enabled: boolean;
  available: boolean;
  candidate_available: boolean;
  read_only: boolean;
  channel: string;
  reason: string;
  message?: string;
  candidate?: OTAReleaseCandidate;
};

export type VersionInfo = {
  version: string;
  commit: string;
  build_time: string;
  channel: string;
  edition: string;
  go_version: string;
  platform: string;
};

export type MapBoundaryConfig = {
  enabled: boolean;
  source_type: 'file' | 'url' | string;
  source: string;
  license: string;
  review_id: string;
  attribution: string;
  allow_insecure: boolean;
  allow_private: boolean;
};

export type MapBoundaryResponse = {
  enabled: boolean;
  reason?: string;
  source_type?: string;
  source?: string;
  license?: string;
  review_id?: string;
  attribution?: string;
  /**
   * Declared coordinate system of `geojson` (`WGS84` | `GCJ02` | `BD09`).
   * Optional because the endpoint does not emit it yet — until it does, the
   * client falls back to an in-band declaration inside the GeoJSON document
   * itself and refuses to render when neither is present.
   */
  coordinate_system?: string;
  geojson?: unknown;
};

export type MonitorSnapshot = {
  generated_at: string;
  uptime_seconds: number;
  goroutines: number;
  process_count?: number;
  memory_alloc: number;
  host: HostStats;
  sites: number;
  requests: number;
  blocked: number;
  challenges: number;
  origin_capacity_rejections_recent?: number;
  status_codes: Record<string, number>;
  categories: Record<string, number>;
  disk_usage: Record<string, number>;
};

export type HostStats = {
  os: string;
  cpu_count: number;
  cpu_percent: number;
  load1: number;
  memory_total: number;
  memory_used: number;
  memory_percent: number;
  swap_total: number;
  swap_used: number;
  swap_percent: number;
  disk_total: number;
  disk_used: number;
  disk_percent: number;
  sampled_at: string;
};

export type HealthStatus = {
  status: string;
  uptime_seconds: number;
};

/**
 * GET /stats —— 进程运行时快照（internal/api/handler/stats.go）。
 *
 * 注意：这是 `MonitorSnapshot`（GET /monitor）的**子集**，除 `status` 外每个字段
 * 都能在 `MonitorSnapshot` 里找到同名同义的字段：
 * uptime_seconds / goroutines / process_count / memory_alloc / sites 全部重复。
 * 因此前端不给它单独接 UI —— 详见 `client.ts` 中 `fetchStats` 的 JSDoc。
 */
export type RuntimeStats = {
  /** 进程启动至今的秒数，基于 StartedAt 现算，非缓存。 */
  uptime_seconds: number;
  /** 当前 goroutine 数量，即 Go 运行时在跑的并发任务数。 */
  goroutines: number;
  /** CheeseWAF 自身服务进程数。后端保证 >= 1（扫不到进程表时兜底为 1），不会是 0 或缺失。 */
  process_count: number;
  /** 当前已分配且仍在使用的堆内存，单位字节。后端缓存最多 5 秒，不保证是实时值。 */
  memory_alloc: number;
  /** 当前生效配置中的站点数量。 */
  sites: number;
  /** handler 里写死的常量 "running"，不带任何健康状态语义 —— 别拿它当健康位。 */
  status: string;
};

export type ClusterStatus = {
  mode: 'standalone' | 'single-node' | 'dual-node-load-balancing' | 'minimum-ha' | 'multi-node-ha' | string;
  enabled: boolean;
  cluster_id?: string;
  node_id?: string;
  product_mode_label: string;
  can_write_config: boolean;
  can_receive_traffic: boolean;
  majority_confirmed: boolean;
  node_count: number;
  waf_node_count: number;
  monitor_node_count: number;
  online_node_count?: number;
  online_voting_count?: number;
  voting_node_count?: number;
  consensus_provider: string;
  protection_mode_reason?: string;
};

export type ClusterJoinToken = {
  id: string;
  value?: string;
  role: 'waf' | 'monitor' | string;
  expires_at: string;
  max_uses: number;
  used_count: number;
  created_at: string;
  revoked: boolean;
};

export type ClusterJoinTokenList = {
  items: ClusterJoinToken[];
  total: number;
};

export type ClusterBootstrapPlanRequest = {
  role?: string;
  node_id: string;
  controller_url: string;
  advertise_addr: string;
  token_ttl?: string;
  token_max_uses?: number;
};

export type ClusterBootstrapPlan = {
  role: string;
  node_id: string;
  controller_url: string;
  advertise_addr: string;
  token_id: string;
  token_value?: string;
  token_expires_at?: string;
  join_command: string;
  install_hint: string;
  post_join_hint: string;
  recommended_next?: string[];
};

export type ClusterRollingTarget = {
  node_id?: string;
  host: string;
  user: string;
  port?: number;
  password?: string;
  private_key?: string;
  host_key_sha256?: string;
};

export type ClusterRollingUpgradeRequest = {
  targets: ClusterRollingTarget[];
  pause_between?: string;
  stop_on_failure?: boolean;
  restart_service?: boolean;
  auto_rollback?: boolean;
};

export type ClusterRollingStep = {
  index: number;
  node_id?: string;
  host: string;
  stage: string;
  status: string;
  message?: string;
  task_id?: string;
  updated_at: string;
};

export type ClusterRollingJob = {
  id: string;
  status: string;
  message?: string;
  steps: ClusterRollingStep[];
  started_at: string;
  updated_at: string;
  /** Job creation time (RFC 3339). The backend uses it to enforce job TTL. */
  created_at: string;
  finished_at?: string;
  stop_on_failure: boolean;
  restart_service: boolean;
  auto_rollback?: boolean;
  rollback_of?: string;
  rollback_job_id?: string;
  deploy_action?: string;
  /**
   * Identity that started the job: the session username, or `api-token:<id>`
   * for management-token requests. Empty when no identity could be resolved.
   * Only this initiator is allowed to roll the job back.
   */
  initiated_by?: string;
};

export type ClusterTrafficPeer = {
  node_id: string;
  advertise_addr: string;
  region?: string;
  weight: number;
  online: boolean;
  can_receive: boolean;
};

export type ClusterTrafficPeersResponse = {
  mode: string;
  peers: ClusterTrafficPeer[];
  healthy?: ClusterTrafficPeer[];
  selected?: ClusterTrafficPeer;
  ok: boolean;
  status: ClusterStatus;
};

export type ClusterConfigVersionRecord = {
  version: string;
  leader_id: string;
  message?: string;
  created_at: string;
};

export type ClusterConsensusSnapshot = {
  provider: string;
  leader_id?: string;
  local_node_id?: string;
  local_role?: string;
  term: number;
  majority_confirmed: boolean;
  can_write_config: boolean;
  online_voters: number;
  voting_nodes: number;
  etcd_configured?: boolean;
  etcd_endpoints?: string[];
  recent_versions?: ClusterConfigVersionRecord[];
  reason?: string;
};

export type ClusterJoinTokenCreateRequest = {
  role: 'waf' | 'monitor' | string;
  ttl: string;
  max_uses: number;
};

export type ClusterNodeRegistration = {
  node_id: string;
  role: 'waf' | 'monitor' | string;
  cluster_id: string;
  advertise_addr: string;
  joined_at: string;
  certificate_serial: string;
  certificate_expiry: string;
  revoked: boolean;
  revoked_reason?: string;
  runtime?: ClusterRuntimeNodeStatus;
};

export type ClusterRuntimeNodeStatus = {
  node_id: string;
  role: 'waf' | 'monitor' | string;
  advertise_addr?: string;
  region?: string;
  datacenter?: string;
  state: 'online' | 'stale' | 'unknown' | string;
  local: boolean;
  last_heartbeat_at?: string;
  last_seen_ago_seconds?: number;
  config_version?: string;
  can_receive_traffic: boolean;
  can_write_config: boolean;
  reason?: string;
};

export type ClusterNodeList = {
  items: ClusterNodeRegistration[];
  total: number;
};

export type ClusterNodeCertificateRotateRequest = {
  csr: string;
};

export type ClusterNodeCertificateRotateResponse = {
  certificates: {
    ca: string;
    cert: string;
    key?: string;
  };
  node: ClusterNodeRegistration;
};

export type ClusterDeploymentRequest = {
  host: string;
  user: string;
  port: number;
  password?: string;
  private_key?: string;
  host_key_sha256?: string;
  authorization?: string;
  action?: 'check' | 'install' | 'rollback-install' | 'restart-service' | string;
};

export type ClusterAnsibleHost = {
  name: string;
  address: string;
  role: 'waf' | 'monitor' | string;
  ssh_port: number;
  region?: string;
};

export type ClusterAnsiblePlan = {
  cluster_id: string;
  channel: 'dev' | 'canary' | 'stable' | string;
  nodes: ClusterAnsibleHost[];
};

export type ClusterAnsiblePackage = {
  files: Record<string, string>;
};

export type ClusterDeploymentAuthorization = {
  handle: string;
  expires_at: string;
};

/**
 * Outcome of an SSH precheck.
 *
 * `ok:false` is only observable on the **asynchronous** task path, i.e.
 * `ClusterDeploymentTask.check_result`: the task manager stores the
 * `CheckResult` even when `Check()` fails. The synchronous endpoint never
 * yields a failed result — see `ClusterDeploymentCheckPassedResult`.
 */
export type ClusterDeploymentCheckResult = {
  ok: boolean;
  host: string;
  user: string;
  port: number;
  command: string[];
  message?: string;
  checked_at: string;
};

/**
 * The `result` of `POST /cluster/deploy/check`.
 *
 * `ok` is the literal `true` because the backend throws the whole
 * `CheckResult` away on failure: `ClusterDeployCheck`
 * (`internal/api/handler/cluster.go`) returns early with HTTP 400
 * `CLUSTER_SSH_INVALID` as soon as `Check()` errors, so a failed result
 * never reaches the client. Any `ok:false` branch written against this
 * type is dead code — surface the HTTP error instead.
 *
 * If the backend is ever changed to return the failed `CheckResult`
 * alongside the error, widen this back to `ClusterDeploymentCheckResult`.
 */
export type ClusterDeploymentCheckPassedResult = Omit<ClusterDeploymentCheckResult, 'ok'> & { ok: true };

export type ClusterDeploymentCheckResponse = {
  result: ClusterDeploymentCheckPassedResult;
  authorization: ClusterDeploymentAuthorization;
};

export type ClusterDeploymentRunResult = {
  ok: boolean;
  host: string;
  started_at: string;
  finished_at: string;
  output?: string;
  output_truncated?: boolean;
};

export type ClusterDeploymentTaskStatus = 'pending' | 'running' | 'succeeded' | 'failed' | 'cancelled' | string;

export type ClusterDeploymentTaskEvent = {
  at?: string;
  timestamp?: string;
  event?: string;
  stage?: string;
  status?: ClusterDeploymentTaskStatus;
  message?: string;
};

export type ClusterDeploymentCompensationResult = {
  attempted: boolean;
  status: 'not_applicable' | 'succeeded' | 'failed' | string;
  action?: string;
  message?: string;
  started_at?: string;
  finished_at?: string;
  output?: string;
  output_truncated?: boolean;
  error?: string;
};

export type ClusterDeploymentTask = {
  id: string;
  action: 'check' | 'install' | 'rollback-install' | 'restart-service' | string;
  host: string;
  user: string;
  port: number;
  status: ClusterDeploymentTaskStatus;
  stage: string;
  command?: string[];
  message?: string;
  output?: string;
  output_truncated?: boolean;
  error?: string;
  started_at: string;
  updated_at: string;
  finished_at?: string;
  check_result?: ClusterDeploymentCheckResult;
  authorization?: ClusterDeploymentAuthorization;
  deploy_result?: ClusterDeploymentRunResult;
  compensation_result?: ClusterDeploymentCompensationResult;
  events?: ClusterDeploymentTaskEvent[];
};

export type ClusterDeploymentTaskList = {
  items: ClusterDeploymentTask[];
  total: number;
};

export type ClusterAuditEntry = {
  id: string;
  source: 'management_api' | 'deploy_task' | 'cluster_join' | string;
  event_type: string;
  action?: string;
  status?: string;
  status_code?: number;
  actor?: string;
  role?: string;
  method?: string;
  path?: string;
  remote_ip?: string;
  target?: string;
  message?: string;
  task_id?: string;
  node_id?: string;
  latency_ms?: number;
  timestamp: string;
};

export type ClusterAuditList = {
  items: ClusterAuditEntry[];
  total: number;
};

export type Alert = {
  rule_id: string;
  name: string;
  metric: string;
  value: number;
  threshold: number;
  severity: string;
  message: string;
  starts_at: string;
};

export type NotifierProvider = {
  id: string;
  name?: string;
  type: string;
  enabled: boolean;
  configured: boolean;
};

export type NotifierTestResult = {
  id: string;
  delivered: boolean;
};

export type MonitorSummary = {
  snapshot: MonitorSnapshot;
  metrics: Record<string, number>;
  alerts: Alert[];
  config: Record<string, unknown>;
};

export type APIEndpoint = {
  method: string;
  path: string;
  count: number;
  blocked: number;
  last_seen: string;
  status_family: Record<string, number>;
};

export type APISecSummary = {
  endpoints: APIEndpoint[];
  config: Record<string, unknown>;
};

export type AuditEntry = {
  timestamp: string;
  user: string;
  role: string;
  method: string;
  path: string;
  status: number;
  remote_ip: string;
  latency_ms: number;
};

export type NotificationSeverity = 'critical' | 'warning' | 'info';

export type Notification = {
  id: string;
  type: NotificationSeverity;
  title: string;
  message: string;
  target?: string;
  read: boolean;
  pinned: boolean;
  created_at: string;
  updated_at: string;
};

export type NotificationFilter = 'all' | 'unread' | 'read' | 'pinned';

export type NotificationList = {
  items: Notification[];
  total: number;
  filtered_total: number;
  page: number;
  limit: number;
  unread: number;
};
