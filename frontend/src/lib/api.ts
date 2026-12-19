import axios, { AxiosError, AxiosInstance, InternalAxiosRequestConfig } from 'axios';

/** Resolve the URL Axios actually requested (baseURL + path), for error text. */
export function resolveAxiosRequestUrl(error: { config?: { baseURL?: string; url?: string; method?: string } } | null | undefined): string {
  const cfg = error?.config;
  if (!cfg) return '';
  const path = String(cfg.url || '');
  if (/^https?:\/\//i.test(path)) return path;
  const base = String(cfg.baseURL || '').replace(/\/+$/, '');
  const rel = path.replace(/^\/+/, '');
  let joined = base && rel ? `${base}/${rel}` : (base || path);
  if (joined.startsWith('/') && typeof window !== 'undefined') {
    joined = `${window.location.origin}${joined}`;
  }
  const method = String(cfg.method || '').toUpperCase();
  return method ? `${method} ${joined}` : joined;
}

/**
 * Extract a user-friendly error message from an API error response.
 * Handles FastAPI's validation error format (detail as array of objects)
 * as well as simple string detail messages.
 */
/** Deterministic 0-100 estimate of how risky a pending agent tool call is. */
export interface ApprovalRisk {
  score: number;
  level: 'low' | 'medium' | 'high';
  factors: string[];
}

/** n3 (T59): why a request needs a person: it runs or loads target-supplied code. */
export interface UntrustedCodeOrigin {
  kind: string;
  label: string;
  /** The exact remote, package, URL, file or loader call. */
  origin: string;
  command?: string;
  detail?: string;
}

export interface UntrustedCodeSummary {
  class: 'target_supplied_code';
  label: string;
  origins: UntrustedCodeOrigin[];
}

/** Org allowlist for target-supplied code (backend: services/agent/untrusted_code.py). */
export interface TrustedSources {
  remotes: string[];
  registries: string[];
  images: string[];
  invalid_stored_list?: boolean;
  note?: string;
}

/** Per-org notification channel (backend: services/notification_service.py). */
export interface NotificationChannel {
  id: number;
  type: 'slack' | 'teams' | 'discord' | 'webhook' | 'email' | 'telegram' | 'dingtalk' | 'feishu' | 'wecom';
  name: string;
  enabled: boolean;
  min_severity: string;
  event_kinds: string[];
  /** Secrets come back masked ("********abcd"); send them back unchanged to keep them. */
  config: Record<string, unknown>;
  last_status: string;
  last_error: string;
  filters: NotificationChannelFilters;
  /** 0 = no limit. Excess events in a window are held and sent as one digest. */
  rate_limit_count: number;
  rate_limit_window_seconds: number;
  digest_mode: 'off' | 'hourly' | 'daily';
  /** Deliveries waiting for the next digest. */
  held_count: number;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
}

/** Scope filters of a channel; empty lists mean no restriction. */
export interface NotificationChannelFilters {
  session_ids: string[];
  asset_ids: number[];
  /** Asset groups (labels). */
  label_ids: number[];
  /** CWE ids (CWE-79 or 79) or category words; exclusion wins. */
  vuln_include: string[];
  vuln_exclude: string[];
}

export interface NotificationChannelInput {
  type: NotificationChannel['type'];
  name: string;
  enabled: boolean;
  min_severity: string;
  event_kinds: string[];
  config: Record<string, unknown>;
  filters?: NotificationChannelFilters;
  rate_limit_count?: number;
  rate_limit_window_seconds?: number;
  digest_mode?: NotificationChannel['digest_mode'];
}

/** P56 pre-submission report review. */
export interface ReportReviewInput {
  program_rules?: string;
  draft?: string;
  reviewer_profile_id?: number | null;
  subject_model?: string | null;
  allow_self_review?: boolean;
  run_battery?: boolean;
}

export interface ReportReviewCheck {
  id: string;
  status: 'pass' | 'warn' | 'fail';
  reason: string;
  fix: string;
}

export interface ReportReviewResult {
  status: 'submit_ready' | 'blocked' | 'unreliable' | 'error';
  verdict?: 'submit_ready' | 'blocked';
  reliable: boolean;
  unreliable_reasons: string[];
  blocking_issues: ReportReviewCheck[];
  warnings: ReportReviewCheck[];
  checks: ReportReviewCheck[];
  battery?: { passed: boolean; cases: { id: string; expect: string; got: string | null; ok: boolean; error: string | null }[] } | null;
}

export interface ReportReviewResponse {
  finding_id: number;
  review: ReportReviewResult;
  draft: string;
  evidence_summary: string;
}

export interface StoredReportReview {
  status: string;
  reliable: boolean;
  verdict?: string;
  blocking_count: number;
  at: number;
  by?: string | null;
  result: ReportReviewResult;
}

export interface NotificationDelivery {
  id: number;
  channel_id: number;
  channel_name: string;
  event_kind: string;
  title: string;
  severity: string;
  status: 'pending' | 'sending' | 'sent' | 'failed' | 'held' | 'digested';
  attempts: number;
  max_attempts: number;
  last_error: string;
  next_attempt_at: string | null;
  created_at: string | null;
  sent_at: string | null;
  /** Set on held deliveries that were folded into a digest delivery. */
  digest_id?: number | null;
}

export interface NotificationsMeta {
  channel_types: NotificationChannel['type'][];
  event_kinds: string[];
  severities: string[];
  severity_filtered_kinds: string[];
  secret_fields: Record<string, string[]>;
  webhook_methods: string[];
  template_fields: string[];
  digest_modes?: string[];
  /** Event kinds the asset / group / class filters apply to. */
  filter_kinds?: string[];
}

/** Inbound Telegram bot settings (backend: services/chat_bridge.py). */
export interface ChatBridgeSettings {
  kind: 'telegram';
  worker_enabled: boolean;
  platform_token_configured: boolean;
  enabled: boolean;
  bot_token: string;
  uses_platform_token: boolean;
  allowed_chat_ids: string[];
  allowed_user_ids: string[];
  share_text: boolean;
  status: { state: string; last_error: string; bot_username: string };
}

/** Registered external MCP server (backend: services/mcp_registry.py). */
export interface McpServerRegistration {
  id: number;
  name: string;
  url: string;
  transport: 'http' | 'sse';
  headers: Record<string, string>;
  enabled: boolean;
  allowed_specialists: string[];
  tools: { name: string; description?: string }[];
  tools_refreshed_at: string | null;
  last_error: string;
  created_by: string;
}

export interface McpServerInput {
  name: string;
  url: string;
  transport: 'http' | 'sse';
  headers: Record<string, string>;
  enabled: boolean;
  allowed_specialists: string[];
}

/** Organization SKILL.md skill (backend: services/agent/org_skills.py). */
export interface OrgSkill {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  override_bundled: boolean;
  visibility: string[];
  file_count: number;
  shadows_bundled: boolean;
  created_by: string;
  updated_by: string;
  updated_at: string | null;
  body?: string;
  files?: Record<string, string>;
}

export interface OrgSkillInput {
  name: string;
  description: string;
  body: string;
  files: Record<string, string>;
  enabled: boolean;
  override_bundled: boolean;
  visibility: string[];
}

export interface SkillLibrary {
  org_skills: OrgSkill[];
  bundled: { name: string; description: string; reference_count: number }[];
  enabled: boolean;
  limits: { max_zip_bytes: number; max_files: number; max_file_bytes: number; max_body_chars: number };
}

export interface SkillUsageRow {
  skill_name: string;
  category: string;
  source?: string;
  loads?: number;
  misses?: number;
  sessions: number;
  last_at: string | null;
  agents: string[];
}

export interface AgentRoleInfo {
  name: string;
  label: string;
  kind: 'commander' | 'specialist';
}

/** Admin-registered custom agent tool (backend: services/agent/custom_tools.py). */
export interface CustomToolInput {
  name: string;
  description: string;
  kind: 'http' | 'sandbox_script';
  parameters_schema: Record<string, unknown>;
  config: Record<string, unknown>;
  secrets: Record<string, string>;
  enabled: boolean;
  allowed_specialists: string[];
}

export interface CustomTool extends CustomToolInput {
  id: number;
  policy_key: string;
  policy: 'auto' | 'confirm' | 'deny';
  last_test_at: string | null;
  last_test_status: string;
  created_by: string;
}

export interface ToolCatalogEntry {
  name: string;
  description: string;
  phases: string[];
  classification: 'read_only' | 'safe_recon' | 'auto' | 'confirm' | 'deny';
  effective: 'auto' | 'confirm' | 'deny';
  policy: string | null;
  source: 'builtin' | 'custom';
  enabled?: boolean;
  kind?: string;
}

export interface ToolCatalog {
  tools: ToolCatalogEntry[];
  patterns: Record<string, string>;
  confirmation_enabled: boolean;
  readonly_auto_allow: boolean;
}

export interface PromptOverride {
  mode: 'replace' | 'append';
  text: string;
  updated_by?: string;
  updated_at?: string;
}

export interface PromptRole {
  role: string;
  label: string;
  kind: 'commander' | 'specialist';
  override: PromptOverride | null;
}

export interface PromptDetail extends PromptRole {
  default: string;
  effective: string;
}

/** Agent definitions (f5: P33, E21). backend: services/agent/agent_definitions.py */
export interface AgentDefinitionFields {
  display_name: string;
  description: string;
  prompt_mode: 'default' | 'append' | 'replace' | 'full';
  prompt_text: string;
  allowed_tools: string[] | null;
  max_turns: number | null;
  run_seconds: number | null;
  web_search: boolean | null;
  interactive_shell: boolean | null;
  llm_profile_id: number | null;
  wrapup_prompt: string | null;
  wrapup_turns: number | null;
  enabled: boolean;
}

export interface AgentDefinitionSummary {
  key: string;
  kind: 'builtin' | 'custom';
  protected: boolean;
  display_name: string;
  description: string;
  enabled: boolean;
  customized: boolean;
  version: number;
}

export interface AgentDefinitionView {
  key: string;
  kind: 'builtin' | 'custom';
  protected: boolean;
  defaults: Partial<AgentDefinitionFields> | null;
  definition: (AgentDefinitionFields & { id: number; key: string; kind: string; version: number; updated_by: string; updated_at: string | null }) | null;
  effective: Partial<AgentDefinitionFields>;
  skills: string[];
  mcp_servers: string[];
}

export interface AgentDefinitionMeta {
  tools: string[];
  custom_default_tools: string[];
  skills: string[];
  mcp_servers: string[];
  llm_profiles: { id: number; name: string; model: string }[];
  protected: string[];
  variables: string[];
}

export interface AgentDefinitionVersion {
  version: number;
  note: string;
  created_by: string;
  created_at: string | null;
  prompt_chars: number;
}

export type AgentDefinitionPayload = Partial<AgentDefinitionFields> & {
  skills?: string[] | null;
  mcp_servers?: string[] | null;
  note?: string;
  /** Version the editor loaded (0 = built-in never customised); a stale one is refused with 409. */
  base_version?: number;
};

/** Tool catalog override (f5: P24). */
export interface ToolOverride {
  tool: string;
  description: string | null;
  defaults: Record<string, unknown>;
  disabled: boolean;
  agents: string[] | null;
  updated_by?: string;
  updated_at?: string | null;
}

/** Reporter agent draft stored on a finding (f5). */
export interface ReportDraft {
  status: 'draft' | 'accepted' | 'discarded';
  markdown: string;
  model?: string;
  created_by?: string;
  created_at?: string;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  edited_by?: string | null;
  /** q4: digest of the evidence the draft was written from. */
  evidence_digest?: string | null;
  evidence_digest_current?: string | null;
  /** q4: true when the finding's evidence changed after the draft was written; null if unknown. */
  stale?: boolean | null;
}

/** User-created chat assistant (f5, AGENT_CUSTOM_ASSISTANTS). */
export interface CustomAssistant {
  id: number;
  name: string;
  description: string;
  prompt: string;
  tools: string[];
  skills: string[];
  start_run_granted: boolean;
  owner_id: number;
  updated_at: string | null;
}

export interface AssistantChatMessage {
  role: 'user' | 'assistant' | 'tool';
  content: string;
  tool?: string;
  ok?: boolean;
}

export interface AssistantChat {
  id: number;
  assistant_id: number;
  title: string;
  messages: AssistantChatMessage[];
  updated_at: string | null;
}

/** Session workspace file (backend: services/agent/session_workspace.py). */
export interface WorkspaceEntry {
  path: string;
  name: string;
  section: 'uploads' | 'sandbox' | 'scripts' | 'artifacts';
  size: number;
  modified_at: string;
  preview: 'text' | 'markdown' | 'json' | 'image' | 'binary';
}

export interface WorkspaceListing {
  files: WorkspaceEntry[];
  total_bytes: number;
  truncated: boolean;
  max_session_bytes: number;
}

export interface WorkspacePreview {
  path: string;
  size: number;
  truncated: boolean;
  preview: WorkspaceEntry['preview'];
  binary: boolean;
  text: string | null;
}

/** POST /agent/sessions/{id}/files: an upload; ``path`` goes in a message's attachments. */
export interface WorkspaceUpload extends WorkspaceFile {
  path: string;
  preview: WorkspaceEntry['preview'];
}

export interface MentionResult {
  type: 'finding' | 'asset' | 'session';
  id: number | string;
  label: string;
  detail: string;
}

/** Per-session egress card (backend: services/agent/egress_ledger.py). */
export interface SessionEgressDenial {
  seq: number;
  at: number;
  host: string;
  port: number | null;
  reason: string;
  source: string;
  approved_now: boolean;
}

export interface SessionEgressHost {
  host: string;
  allowed: number;
  denied: number;
  last_reason: string;
  last_at: number | null;
  sources: string[];
  approved_now: boolean;
}

export interface SessionEgress {
  session_id: string;
  allowlist: string[];
  allowlist_at: number | null;
  denials: SessionEgressDenial[];
  hosts: SessionEgressHost[];
  totals: { denied: number; allowed: number; hosts: number };
  inflight_sandbox_jobs: { job_id: string; started_at: number }[];
  agent_note_preview: string;
}

/** Organization emergency stop (backend: services/agent/kill_switch.py). */
export interface EmergencyStopState {
  organization_id: number;
  engaged: boolean;
  reason: string;
  engaged_by: string | null;
  engaged_at: string | null;
  cleared_by: string | null;
  cleared_at: string | null;
  last_effect: Record<string, unknown>;
  effect?: Record<string, unknown>;
}

// n5 (T61): target-gate exemptions and posture
/** n7 (T57): a registered Android device endpoint (adb server or adb over TCP). */
export interface AdbEndpoint {
  id: number;
  name: string;
  host: string;
  port: number;
  mode: 'server' | 'device';
  serials: string[];
  allow_install: boolean;
  forward_ports: number[];
  push_prefixes: string[] | null;
  lab_loopback: boolean;
  reason: string;
  resolved: string[];
  enabled: boolean;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface AdbEndpointInput {
  name: string;
  host: string;
  port?: number | null;
  mode: 'server' | 'device';
  serials: string[];
  allow_install?: boolean;
  lab_loopback?: boolean;
  reason?: string;
  enabled?: boolean;
}

/** n2 (P77): operator host mapping for sandbox name resolution (admin, audited). */
export interface SandboxHostMapping {
  id: number;
  organization_id: number;
  session_id: string | null;
  hostname: string;
  addresses: string[];
  reason: string;
  enabled: boolean;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface SandboxHostMappingInput {
  hostname: string;
  addresses: string[];
  reason?: string;
  enabled?: boolean;
  session_id?: string | null;
}

/** f6: asset block/allow rule (org-wide, or one agent run when session_id is set). */
export interface AssetScopeRule {
  id: number;
  organization_id: number;
  session_id: string | null;
  action: 'block' | 'allow';
  kind: 'domain_suffix' | 'exact_host' | 'cidr' | 'regex';
  pattern: string;
  note: string;
  enabled: boolean;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
}

export type AssetScopeRuleInput = Pick<AssetScopeRule, 'action' | 'kind' | 'pattern'> & {
  note?: string;
  enabled?: boolean;
  session_id?: string | null;
};

export interface AssetScopeRuleTest {
  host: string;
  allowed: boolean;
  reason: string;
  rule_id: number | null;
  org_scope?: { in_scope: boolean; reason: string } | null;
}

/** f6: pinned OOB server, SSRF verification URL and asset enrichment switch. */
export interface AgentIntegrationSettings {
  oob_server: string;
  oob_token: string;
  has_oob_token: boolean;
  oob_pinned: boolean;
  ssrf_verification_url: string;
  asset_enrichment: 'on' | 'off';
  asset_enrichment_available: boolean;
  updated_by: string | null;
  updated_at: string | null;
}

export interface OobTestResult {
  ok: boolean;
  server: string;
  pinned: boolean;
  payload_domain?: string;
  interactions?: number;
  error?: string;
}

export interface TargetGateExemption {
  id: number;
  organization_id: number;
  host: string;
  allow_private: boolean;
  reason: string;
  resolved: string[];
  active: boolean;
  created_by: string;
  created_at: string | null;
  removed_by: string | null;
  removed_at: string | null;
  removed_reason: string | null;
  notes?: string[];
}

export interface TargetGateExemptionChange {
  id: number;
  exemption_id: number | null;
  action: 'add' | 'remove';
  host: string;
  actor: string;
  reason: string;
  detail: Record<string, unknown>;
  created_at: string | null;
}

export interface TargetGatePosture {
  organization_id: number;
  unfinished_runs: number;
  stale_running_rows: number;
  ungated_unfinished_runs: number;
  ungated_reasons: { approvals_off: number; autonomous_auto_approve: number };
  roe_opt_out_unfinished_runs: number;
  roe: { enabled: boolean; requires_agent_confirmation: boolean };
  turbo_unfinished_runs: number;
  active_exemptions: number;
  exemptions_enabled: boolean;
  sample_sessions: { ungated: string[]; roe_opt_out: string[]; turbo: string[] };
  observed_at: string;
}

// n5 (T62): WAF-event corroboration of a run
export type WafLabel = 'corroborated' | 'candidate' | 'outside_window' | 'unmatched' | 'unresolved';

export interface WafCorroborationRow {
  id: string;
  time: string;
  method: string;
  host: string;
  path: string;
  status: number | null;
  source: string;
  label: WafLabel;
  reason: string;
  event_id: string;
  action: string;
  rule_id: string;
  rule: string;
  client_ip: string;
  delta_s: number | null;
}

export interface WafCorroborationSummary {
  requests: number;
  labels: Record<WafLabel, number>;
  judged_requests: number;
  detection_coverage: number | null;
  detection_coverage_incl_candidates: number | null;
  by_action: Record<string, { corroborated: number; candidate: number }>;
  by_rule: { rule_id: string; rule: string; action: string; corroborated: number; candidate: number; hosts: string[] }[];
  events: { total: number; matched: number; unmatched: number; unmatched_from_egress_ips: number; skipped_invalid: number };
  window_seconds: number;
  egress_ips: string[];
  coverage: { from: string; to: string; hosts: string[] };
  source: string;
}

export interface WafCorroborationRequest {
  source: 'upload' | 'cloudflare' | 'akamai';
  events?: unknown;
  integration_id?: number;
  config_ids?: string[];
  window_seconds?: number;
  egress_ips?: string[];
  include_query?: boolean;
  requests?: unknown;
}

export interface WafCorroborationSources {
  sources: { source: 'cloudflare' | 'akamai'; integration_id: number; name: string }[];
  default_egress_ips: string[];
  schema: string;
  default_window_seconds: number;
}

export interface SandboxSelftestResult {
  status: 'not_run' | 'passed' | 'failed' | 'unavailable' | 'skipped';
  failures?: string[];
  error?: string;
  trigger?: string;
  finished_at?: number;
  checks?: { name: string; host: string; port: number; lane: string; reachable: boolean; detail?: string }[];
}

export interface SandboxHealth {
  probe_mode: string;
  sandbox_shell: boolean;
  sandbox_browser: boolean;
  require_selftest: boolean;
  selftest: SandboxSelftestResult;
  sandbox_tools_refused: boolean;
  runner: Record<string, unknown> & { reachable: boolean; error?: string };
  inflight_sandbox_jobs: number;
  mcp_containers: boolean;
}

export interface McpContainerProfile {
  id: number;
  name: string;
  server_name: string;
  image: string;
  command: string[];
  memory_mb: number;
  enabled: boolean;
  allowed_specialists: string[];
  created_by: string;
}

export interface McpContainerProfileInput {
  name: string;
  image: string;
  command: string[];
  memory_mb: number;
  enabled: boolean;
  allowed_specialists: string[];
}

/** Argument-aware approval rule (backend: services/agent/interception_rules.py). */
export interface AgentInterceptionRule {
  id?: string;
  name?: string;
  action: 'allow' | 'confirm' | 'deny';
  match_type: 'tool' | 'string' | 'regex' | 'argv';
  tool: string;
  pattern?: string | string[] | null;
  priority?: number;
  enabled?: boolean;
  note?: string;
  origin?: string;
  created_by?: string;
  session_id?: string | null;
  /** Confirm rules only: seconds a request may wait; then it is denied (d1). */
  timeout_s?: number | null;
  timeout_action?: 'deny';
}

/** Built-in destructive deny rule (backend: services/agent/builtin_rules.py, f2). */
export interface BuiltinInterceptionRule {
  id: string;
  name: string;
  category: string;
  description: string;
  action: 'deny';
  builtin: true;
  enabled: boolean;
  override: { enabled: boolean; reason: string; by: string; at: string } | null;
}

/** Interception model judge config (backend: services/agent/intercept_judge.py, f2). */
export interface InterceptJudgeConfig {
  mode: 'off' | 'freeform' | 'closed';
  policy_text: string;
  timeout_s: number;
  flag_enabled: boolean;
  active: boolean;
  policy_max_chars: number;
  arg_cap_bytes: number;
  questions: Array<{ id: string; text: string; on_yes: 'deny' | 'ask' }>;
}

export interface InterceptJudgeUsageDay {
  day?: string;
  calls: number;
  allowed: number;
  asked: number;
  denied: number;
  failures: number;
  over_cap: number;
  input_chars: number;
  output_chars: number;
}

/** Rules of Engagement scope-out preset (backend: services/roe_service.py, f2). */
export interface RoeScopePreset {
  id: string;
  name: string;
  description: string;
  rules: string[];
  applied: boolean;
  missing_rules: string[];
}

/** Engine memory (backend: api/routes/agent_engine_memory.py). */
export interface AgentGraphNode {
  id: number;
  ref: string;
  kind: string;
  title: string;
  status: string;
  origin: string;
  asset_ids: number[];
  created_at: string | null;
  updated_at: string | null;
  payload?: Record<string, unknown>;
}

export interface AgentGraphEdge {
  id: number;
  src: number;
  dst: number;
  kind: string;
}

export interface AgentEngineGraph {
  session_id: string;
  nodes: AgentGraphNode[];
  edges: AgentGraphEdge[];
  counts: Record<string, Record<string, number>>;
  enabled: boolean;
}

export interface AgentGraphNeighbour {
  id: number;
  ref?: string;
  kind?: string;
  title?: string;
  status?: string;
  edge: string;
}

export interface AgentGraphNodeDetail extends AgentGraphNode {
  outgoing?: AgentGraphNeighbour[];
  incoming?: AgentGraphNeighbour[];
}

export interface AgentEngineFact {
  id: number;
  summary: string;
  detail: string;
  outcome: string;
  source: string;
  origin: string;
  origin_detail: string;
  confidence: string;
  verified: boolean;
  host: string;
  path: string;
  method: string;
  actor: string;
  status_code: number | null;
  untested_dimensions: string[];
  evidence_ids: number[];
  asset_ids: number[];
  intent_ref: string;
  scope: string;
  created_at: string | null;
}

export interface AgentCapabilityEntry {
  id: number;
  status: 'held' | 'required' | 'closed' | string;
  holder: string;
  verb: string;
  object: string;
  precondition: string;
  evidence: string;
  close_reason: string;
  proving_ids: number[];
  verified: boolean;
  origin: string;
  history: Array<Record<string, unknown>>;
  created_at: string | null;
  updated_at: string | null;
}

export interface AgentPlanningWait {
  id: number;
  ref: string;
  reason: string;
  revisit_condition: string;
  checkpoint: string;
  since: string | null;
}

export interface AgentSpecialistRun {
  run_key: string;
  specialist: string;
  tools: number;
  failed_tools: number;
  report_id: number | null;
  verdict: string;
  summary: string;
  last_at: string | null;
}

export interface AgentSpecialistTrace {
  id: number;
  run_key: string;
  specialist: string;
  kind: string;
  tool: string | null;
  success: boolean;
  summary: string;
  error: string | null;
  excerpt?: string;
  offset?: number;
  total_chars?: number;
  next_offset?: number | null;
  [key: string]: unknown;
}

export interface AgentCoverageWaiver {
  id: number;
  session_id: string | null;
  asset_id: number;
  asset_value: string;
  reason: string;
  created_by: string;
  created_at: string | null;
  revoked_at: string | null;
  revoked_by: string;
  scope: 'organization' | 'session';
}

export interface AgentCoverageFrontier {
  total: number;
  tested: number;
  waived: Array<{ asset_id: number; value: string; host?: string; waiver_id: number; reason: string }>;
  untested: Array<{ asset_id: number | null; value: string; host?: string; type?: string; run_source?: string }>;
  tested_assets: Array<{ asset_id: number | null; value: string; host?: string; type?: string; run_source?: string }>;
  scope_hosts: string[];
}

export interface AgentRunAsset {
  id: number;
  host: string;
  value: string;
  asset_id: number | null;
  source: 'scope' | 'agent_added' | 'touched' | 'operator' | string;
  summary: string;
  touch_count: number;
  first_seen: string | null;
  last_seen: string | null;
  attached_by: string;
  detached: boolean;
  detached_at: string | null;
  detached_by: string;
}

export interface AgentDreamerState {
  session_id: string;
  enabled: boolean;
  generation: number;
  last_run_at: string | null;
  runs_today: number;
  daily_cap: number;
  total_runs: number;
  last_error: string;
  last_output: Record<string, unknown> | null;
  updated_by: string;
  updated_at: string | null;
  global_enabled: boolean;
}

export interface AgentLessonUsageSummary {
  modes: Record<string, { rows: number; sessions: number; negative: number; caution: number; positive: number; specialist_rows: number; negative_rereports: number }>;
  current_mode: string;
  specialists_enabled: boolean;
}

/** Run control (backend: api/routes/agent_run_control.py). */
export interface AgentOperatorConstraint {
  id: number;
  session_id: string;
  kind: 'allow' | 'deny' | 'hint';
  text: string;
  origin: 'human' | 'agent';
  created_by: string;
  active: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface AgentBrowserChallenge {
  kind: 'captcha' | 'otp' | 'bot_challenge' | string;
  provider: string | null;
  url: string;
  reason: string;
  detected_at?: number;
}

export interface AgentBrowserHold {
  challenge: AgentBrowserChallenge | null;
  operator_holding: boolean;
  url: string;
}

export interface AgentSpecialistQuestion {
  question_id: string;
  question: string;
  screenshot_ref: string;
  asked_at: number;
  timeout_seconds: number;
  /** P10: asked while the shared browser needs a human; offer "Take over". */
  browser_hold?: AgentBrowserHold | null;
}

export interface AgentSharedBrowserState {
  session_id: string;
  enabled: boolean;
  active: boolean;
  url: string;
  viewers: number;
  agent_busy: boolean;
  lock: {
    held: boolean;
    holder: string;
    holder_user_id: number | null;
    acquired_at: number;
    idle_seconds: number;
    expires_in_seconds: number;
  } | null;
  challenge: AgentBrowserChallenge | null;
  allowed_origins: string[];
  lock_timeout_seconds: number;
  max_fps: number;
  viewport: { width: number; height: number };
  history: Array<{ event: string; detail: string; at: number }>;
  answered_questions?: number;
  /** The hand-back note answered the commander's paused question (G3). */
  answered_commander?: boolean;
}

export type AgentBrowserInputEvent =
  | { kind: 'mouse'; type: 'click' | 'down' | 'up' | 'move' | 'wheel'; x: number; y: number;
      button?: 'left' | 'middle' | 'right' | 'none'; click_count?: number;
      delta_x?: number; delta_y?: number; modifiers?: string[] }
  | { kind: 'key'; type: 'press' | 'down' | 'up'; key: string; code?: string; modifiers?: string[] }
  | { kind: 'text'; text: string };

export interface AgentRunningSpecialist {
  id: string;
  specialist: string;
  role: string;
  lease_id: string;
  coverage_cell_id: string;
  hypothesis_ids: string[];
  target: string;
  started_at: number;
  running_seconds: number;
  tool_count: number;
  status: 'running' | 'waiting_operator' | 'killing';
  tool_inflight: boolean;
  pending_steers: number;
  question: AgentSpecialistQuestion | null;
}

export interface AgentDeepenRequest {
  id: number;
  title: string;
  vuln_type: string;
  target: string;
  note: string;
  finding_ref: string;
  status: 'pending' | 'applied' | 'failed';
  result: { hypothesis_ids?: string[]; specialist?: string; error?: string };
  created_by: string;
  created_at: string | null;
  applied_at: string | null;
}

export interface AgentDeepenableFinding {
  ref: string;
  title: string;
  kind: 'confirmed' | 'candidate';
  status?: string;
  vuln_type?: string;
  target?: string;
}

export interface AgentSideQuestion {
  id: number;
  request_id?: string;
  question: string;
  answer: string;
  status: 'queued' | 'running' | 'answered' | 'failed' | 'cancelled' | 'interrupted';
  model: string;
  target?: string;
  seq?: number;
  snapshot?: Record<string, unknown>;
  created_at: string | null;
  updated_at?: string | null;
}

/** f4b: a page of side questions (newest first) and the side-conversation memory. */
export interface AgentSideQuestionPage {
  items: AgentSideQuestion[];
  next_cursor: number;
  current: AgentSideQuestion | null;
  memory: { summary: string; cursor: number; generation: number };
}

/** f4b: operator pause of a run. */
export interface AgentRunPauseView {
  session_id: string;
  state: 'none' | 'pausing' | 'paused' | 'resumed' | 'stopped' | 'timed_out';
  paused: boolean;
  paused_by?: string;
  reason?: string;
  paused_at?: string | null;
  max_until?: string | null;
  held?: string[];
  checkpoint_at?: string | null;
  deadline_remaining_seconds?: number | null;
  resume_mode?: string;
  ended_reason?: string;
  running?: boolean;
  enabled?: boolean;
  source?: string;
}

export interface AgentSessionCredential {
  id: string;
  name: string;
  target: string;
  role: string;
  tenant: string;
  status: 'active' | 'pending_approval';
  origin: 'human' | 'agent';
  version: number;
  masked: {
    username: string;
    password: string;
    cookies: { name: string; value: string }[];
    headers: Record<string, string>;
    fingerprint: string;
  };
  created_by: string;
  approved_by: string;
  updated_at: string | null;
}

export type RetargetIdentityAction = 'drop' | 'reenter' | 'existing' | 'copy';

export interface RetargetIdentityMapping {
  action: RetargetIdentityAction;
  credential_id?: string;
  secret?: AgentCredentialSecret;
  target?: string;
  name?: string;
  acknowledge_secret_copy?: boolean;
}

export interface RetargetIdentityOption {
  identity: AgentSessionCredential;
  new_target: string;
  host_changes: boolean;
  existing: (AgentSessionCredential & { session_id?: string })[];
}

export interface AgentCredentialSecret {
  username?: string;
  password?: string;
  cookies?: string;
  headers?: Record<string, string>;
}

/** A fireteam work item (task-graph node) of a run (N6, E65/E66). */
export interface AgentRunWorkItem {
  id: string;
  title: string;
  specialist: string;
  priority: string;
  status: string;
  state: 'blocked' | 'exhausted' | 'waiting_dependency' | 'delayed' | 'ready' | 'running' | 'retry'
    | 'proven' | 'killed' | 'pending' | 'awaiting_verification';
  attempts: number;
  max_attempts: number;
  reruns: number;
  blocked_reason: string;
  last_failure: string;
  recovery_required: boolean;
  not_before: number;
  waiting_until: string;
  rerunnable: boolean;
  not_rerunnable_reason: string;
}

/** Run wall-clock deadline (N6, E68). */
export interface AgentRunDeadline {
  started_at: string;
  deadline_at: string;
  deadline_unix: number;
  base_seconds: number;
  extended_seconds: number;
  max_extension_seconds: number;
  remaining_seconds: number;
  expired: boolean;
}

/** Orchestrator chat message (N6, E63). */
export interface OrchestratorChatMessage {
  role: 'user' | 'assistant' | 'tool';
  content: string;
  tool?: string;
  args?: Record<string, unknown>;
  ok?: boolean;
}

export interface AgentRunWorkView {
  session_id: string;
  live: boolean;
  running: boolean;
  source: 'local' | 'shared' | 'snapshot';
  items: AgentRunWorkItem[];
  counts: Record<string, number>;
  budget: { bounded: boolean; admits: boolean; reason: string };
  deadline: AgentRunDeadline | null;
  pending_commands: number;
}

/** n3: one identity-matrix cell (k1/m1) as the run page grid shows it. */
export type IdentityMatrixCellState =
  | 'open' | 'needs_model' | 'candidate' | 'finding' | 'tested_clean'
  | 'no_identity_with_role' | 'identity_blocked' | 'skipped';

export interface IdentityMatrixCell {
  cell_id: string;
  state: IdentityMatrixCellState;
  status: string;
  baseline: string;
  reason: string;
  evidence_ids: string[];
  candidate_id: string;
  finding_id: string;
  replay: {
    status: string; outcome?: string; baseline_status?: number; actor_status?: number;
    baseline_evidence_id?: string; actor_evidence_id?: string; role_needed?: string;
    reason?: string; leaked_fields?: string[]; at?: string;
  } | null;
  /** s5: what an analyst may do with this cell now, and what analysts did. */
  actions?: IdentityMatrixCellAction[];
  analyst_actions?: { action: IdentityMatrixCellAction; by: string; reason: string; from: string; at?: number }[];
}

/** s5: analyst action on one identity-matrix cell. */
export type IdentityMatrixCellAction = 'skip' | 'reopen' | 'requeue';

export interface IdentityMatrixCellActionResult {
  ok: boolean;
  session_id: string;
  cell_id: string;
  action: IdentityMatrixCellAction;
  applied: 'next_turn' | 'snapshot';
  queued?: boolean;
  message?: string;
}

/** s5: one finding of a run, for the run page findings table. */
export interface RunFindingRow {
  id: number;
  title: string;
  severity: string;
  status: string;
  verification_level: string | null;
  poe_level: number | null;
  confirmed: boolean;
  invalid: boolean;
  created_here: boolean;
  retested_here: boolean;
  asset: string | null;
  created_at: string | null;
  report_draft: {
    state: 'none' | 'draft' | 'accepted' | 'discarded';
    stale: boolean | null;
    reviewed_by?: string | null;
    reviewed_at?: string | null;
  };
}

/** s5: a traffic-analyzer result saved to a run. */
export interface SavedAnalyzerResult {
  id: number;
  session_id: string;
  analyzer: TrafficAnalyzerName;
  title: string;
  params: Record<string, unknown>;
  summary: string;
  created_by: string;
  created_at: string | null;
  result?: Record<string, unknown>;
}

export interface IdentityMatrixView {
  session_id: string;
  source: 'live' | 'snapshot' | 'none';
  running?: boolean;
  enabled: boolean;
  actors: string[];
  roster: { name: string; host: string; role: string; tenant: string; status: string; reason: string }[];
  operations: {
    operation_id: string; method: string; host: string; path: string; reasons: string[]; rank: number;
    cells: Record<string, IdentityMatrixCell>;
  }[];
  operation_count: number;
  operations_truncated: boolean;
  cell_count: number;
  counts: Record<IdentityMatrixCellState, number>;
  truncation: { dropped?: number; dropped_write_or_object?: number; cap?: number; note?: string };
  role_notes: string[];
}

/** n3: read-only traffic analyzers (g1) run from the UI. */
export type TrafficAnalyzerName = 'traffic_surface' | 'ai_surface' | 'object_flow' | 'blind_diff';

export interface TrafficAnalyzerParams {
  host?: string;
  limit?: number;
  baseline_ids?: string;
  probe_ids?: string;
  false_ids?: string;
  canary?: string;
}

export interface AgentRunControlView {
  session_id: string;
  run_in_progress: boolean;
  specialists: AgentRunningSpecialist[];
  pending_questions: (AgentSpecialistQuestion & { specialist_id: string; specialist: string })[];
  constraints: AgentOperatorConstraint[];
  deepen_requests: AgentDeepenRequest[];
  flags: { constraints: boolean; specialist_ask_operator: boolean; side_questions: boolean; hypothesis_reopen_gate: boolean; run_pause?: boolean };
  pause?: AgentRunPauseView;
}

export interface AssetImportResult {
  created: number;
  updated: number;
  skipped: number;
  invalid: number;
  dry_run: boolean;
  errors: { line: number; error: string }[];
}

export interface SavedListView {
  id: number;
  page: string;
  name: string;
  filters: Record<string, unknown>;
  shared: boolean;
  mine: boolean;
}

export interface CustomRole {
  id: number;
  name: string;
  description: string;
  permissions: string[];
  members: number;
}

export interface RoleCatalog {
  permissions: { name: string; description: string }[];
  builtin: Record<string, string[]>;
  roles: CustomRole[];
}

export interface AuditLogEntry {
  id: number;
  created_at: string;
  organization_id: number | null;
  user_id: number | null;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  ip: string;
  user_agent: string;
  detail: Record<string, unknown>;
}

// ── P13b: integrations long tail ──────────────────────────────────────
export interface BbotImportResult {
  dry_run: boolean;
  events_total: number;
  imported: number;
  invalid_lines: number;
  unsupported: Record<string, number>;
  out_of_scope_count: number;
  out_of_scope: { type: string; host: string; scope_distance: number | null; reason: string }[];
  by_type: Record<string, number>;
  truncated: boolean;
  assets_created: number;
  assets_updated: number;
  ports_created: number;
  ports_updated: number;
  technologies_linked: number;
  urls_created: number;
  urls_updated: number;
  findings_created: number;
  findings_duplicate: number;
}

export type ScopeSentryAssetType = 'subdomain' | 'asset' | 'url';

export interface ScopeSentryConnection {
  id: number;
  name: string;
  base_url: string;
  api_key_masked: string;
  auth_header: string;
  dimension: 'project' | 'task';
  targets: string[];
  asset_types: ScopeSentryAssetType[];
  page_size: number;
  max_items_per_type: number;
  is_active: boolean;
  last_tested_at: string | null;
  last_test_ok: boolean | null;
  last_sync_at: string | null;
  last_sync_ok: boolean | null;
  last_sync_stats: Record<string, unknown>;
  last_error: string | null;
  sync_interval_minutes: number | null;
  next_sync_at: string | null;
  scheduled_sync_available: boolean;
  test_message?: string;
}

export interface ScopeSentryConnectionInput {
  name?: string;
  base_url?: string;
  api_key?: string;
  auth_header?: string;
  dimension?: 'project' | 'task';
  targets?: string[];
  asset_types?: ScopeSentryAssetType[];
  page_size?: number;
  max_items_per_type?: number;
  is_active?: boolean;
  /** Minutes between scheduled syncs; 0 = on demand only. */
  sync_interval_minutes?: number;
}

export interface ScopeSentrySyncReport {
  ok: boolean;
  error: string | null;
  imported: number;
  skipped: number;
  out_of_scope_count: number;
  out_of_scope: { type: string; host: string; reason: string }[];
  fetched: Record<string, number>;
  truncated: string[];
  assets_created: number;
  ports_created: number;
  urls_created: number;
  technologies_linked: number;
}

/** Model list from a provider; `limits` holds per-model token limits it reported. */
export interface LlmModelList {
  ok: boolean;
  models: string[];
  limits?: Record<string, { context_window?: number; max_output_tokens?: number }>;
  error?: string;
  error_class?: string;
}

export interface BackendLogItem {
  seq: number;
  /** Database id; only on persisted history rows. */
  id?: number;
  ts: string;
  level: string;
  levelno: number;
  logger: string;
  message: string;
  exc: string;
  where: string;
  thread: string;
}

export interface BackendLogFilters {
  level?: string;
  logger?: string;
  q?: string;
}

export interface UpdateCheckStatus {
  enabled: boolean;
  current: string;
  latest: string;
  update_available: boolean;
  checked_at: number | null;
  release_url: string;
  error: string;
}

export interface ToolStatRow {
  tool: string;
  calls: number;
  errors: number;
  interrupted: number;
  skipped: number;
  running: number;
  error_rate: number;
  p50_ms: number | null;
  p95_ms: number | null;
  max_ms: number | null;
}

export interface ToolStatsResponse {
  since: string;
  period: string;
  totals: { calls: number; errors: number; tools: number; runs: number };
  tools: ToolStatRow[];
  timeline: { period: string; calls: number; errors: number; tools: Record<string, { calls: number; errors: number }> }[];
  organizations: { organization_id: number; calls: number; errors: number }[];
}

export interface CommandHistoryItem {
  run_id: string;
  action_id: string;
  tool: string;
  target: string;
  phase: string;
  organization_id: number;
  session_id: string;
  user_id: number;
  started_at: string | null;
  ended_at: string | null;
  status: string;
  detail: string;
  duration_ms: number | null;
}

export interface WorkspaceFile {
  name: string;
  size: number;
  modified_at: string;
}

/** One bound evidence snapshot on a finding (GET /vulnerabilities/{id}/evidence). */
export interface FindingEvidenceBinding {
  position: number;
  snapshot_sha256: string;
  evidence_id?: string;
  role: 'baseline' | 'proof' | 'verification' | 'retest' | 'supporting' | string;
  note: string;
  indicator: string;
  indicator_found: boolean | null;
  indicator_reason?: string | null;
  indicator_override?: { reason: string; by: string; at: number } | null;
  bound_by?: string;
  bound_at?: number;
  kind?: string;
  target?: string;
  identity?: string;
  captured_at?: number;
  truncated: boolean;
  hash_verified: boolean;
  exact_replay_available: boolean;
  referenced_by: string[];
  request?: { method?: string; url?: string; headers: Record<string, string>; body: string; body_clipped: boolean };
  response?: { status?: number; url?: string; headers: Record<string, string>; body: string; body_clipped: boolean; length?: number; decoding?: string };
  content?: string;
}

export interface FindingRetestEntry {
  verdict: 'reproduced' | 'fixed' | 'inconclusive' | string;
  at?: number;
  by?: string;
  basis?: string;
  summary?: string;
  evidence_ids?: string[];
  session_id?: string;
}

export interface FindingEvidenceHistoryEntry {
  action: 'bind' | 'unbind' | 'edit' | 'reorder' | string;
  by: string;
  at: number;
  snapshot_sha256?: string;
  evidence_id?: string;
  role?: string;
  reason?: string;
  referenced_by?: string[];
  forced?: boolean;
  changes?: Record<string, { from: unknown; to: unknown }>;
}

export interface FindingEvidenceView {
  finding_id: number;
  version: number;
  count: number;
  intact: boolean;
  problems: string[];
  bindings: FindingEvidenceBinding[];
  poe: { level: number; label: string; basis: string };
  verification_level?: string | null;
  last_replay_verdict?: string | null;
  last_replay_at?: string | null;
  evidence_digest?: string | null;
  evidence_stale: string[];
  report_state: string;
  confidence_rationale?: string | null;
  counterevidence?: string | null;
  retest_status?: string | null;
  retests: FindingRetestEntry[];
  history: FindingEvidenceHistoryEntry[];
  removed: Array<{ snapshot_sha256?: string; evidence_id?: string; role?: string; unbound_by?: string; unbound_at?: number; unbind_reason?: string }>;
  session_id?: string | null;
  report_state_history: Array<{ from: string; to: string; note: string; by: string; at: number }>;
  added?: number;
}

export interface SessionEvidenceRecord {
  evidence_id: string;
  kind?: string;
  target?: string;
  identity?: string;
  created_at?: number;
  method?: string;
  url?: string;
  status?: number;
  length?: number;
}

export const REPORT_STATES = ['none', 'submitted', 'accepted', 'rejected', 'duplicate', 'paid'] as const;

// s3: the backend refuses scans and runs whose target is outside the caller
// organization's approved scope with 403 and a detail naming host and reason.
const OUT_OF_SCOPE_MARKER = "outside this organization's approved scope";

export function isTargetOutOfScopeMessage(message: unknown): boolean {
  return typeof message === 'string' && message.includes(OUT_OF_SCOPE_MARKER);
}

export function isTargetOutOfScopeError(error: any): boolean {
  return error?.response?.status === 403 && isTargetOutOfScopeMessage(error?.response?.data?.detail);
}

export function getApiErrorMessage(error: any, fallback: string = 'An error occurred'): string {
  const detail = error?.response?.data?.detail;
  const status = error?.response?.status;
  const data = error?.response?.data;

  // 504 from nginx/ALB while the hunt is still running on the worker.
  if (status === 504) {
    if (typeof detail === 'string' && !/try a more specific/i.test(detail)) return detail;
    return 'The proxy closed the HTTP request. The hunt may still be running — wait for Live steps or reopen this chat. Do not retry yet.';
  }

  // Axios network timeout (no response received)
  if (error?.code === 'ECONNABORTED' || error?.message?.includes('timeout')) {
    return 'The request timed out. The agent may still be running — check back shortly.';
  }

  // No HTTP response at all (DNS, TLS, mixed content, connection refused, CORS,
  // or Chrome net::ERR_HTTP2_PROTOCOL_ERROR from nginx hop-by-hop Connection).
  if (!error?.response && (error?.code === 'ERR_NETWORK' || error?.message === 'Network Error')) {
    const target = resolveAxiosRequestUrl(error);
    const directBackend = /:8000\b|\/\/backend(?:\/|:|\b)|localhost:8000/i.test(target);
    if (directBackend) {
      return `Network Error — the browser never reached ${target}. Use the HTTPS site (nginx on 443), not host:8000.`;
    }
    return target
      ? `Network Error — no HTTP response from ${target}. Yellow REST means WebSocket failed; this is usually nginx HTTP/2 + Connection headers on /api/. Reload nginx, do not retry against :8000.`
      : 'Network Error — no HTTP response from the API. Yellow REST means WebSocket failed; reload nginx so /api/v1/agent/ws/ upgrades.';
  }

  // Cloud LLM credits exhausted (Ollama fallback may also have been unavailable)
  if (status === 402) {
    if (typeof detail === 'string' && detail.trim()) return detail;
    return 'Cloud LLM credits are exhausted. Top up the provider or enable local Ollama fallback.';
  }

  // Cloud LLM API key invalid (agent route). Historically 401; now 502 so the
  // session interceptor does not treat it as a logged-out user.
  if (
    (status === 401 || status === 502) &&
    typeof detail === 'string' &&
    /api key|anthropic|openai|ollama|llm/i.test(detail)
  ) {
    return detail;
  }

  // AI provider (e.g. Anthropic) overloaded - 529 or 503 with overloaded message
  if (status === 529 || status === 503) {
    if (typeof detail === 'string' && (detail.toLowerCase().includes('overloaded') || detail.includes('try again')))
      return detail;
    if (data?.error?.type === 'overloaded_error' || (typeof detail === 'string' && detail.includes('529')))
      return 'The AI provider is temporarily overloaded. Please try again in a few minutes.';
  }
  const rawStr = typeof data === 'string' ? data : JSON.stringify(data || {});
  if (rawStr.includes('overloaded_error') || (rawStr.includes('529') && rawStr.includes('Overloaded')))
    return 'The AI provider is temporarily overloaded. Please try again in a few minutes.';

  if (typeof detail === 'string') {
    return detail;
  }

  if (Array.isArray(detail) && detail.length > 0) {
    // FastAPI validation error format: [{type, loc, msg, input, url}, ...]
    return detail.map((e: any) => {
      if (typeof e === 'string') return e;
      return e.msg || e.message || JSON.stringify(e);
    }).join(', ');
  }
  
  if (error?.response?.data?.message) {
    return error.response.data.message;
  }
  
  if (error?.message) {
    return error.message;
  }
  
  return fallback;
}

// Determine API URL based on environment
// In browser: use same origin (nginx proxies /api to backend)
// In Node.js (SSR): use environment variable or localhost
const getApiUrl = () => {
  if (typeof window !== 'undefined') {
    // Running in browser - use the same origin, nginx proxies /api/ to backend
    const { origin } = window.location;
    return origin;
  }
  // Running on server (SSR) - use env var or default to localhost:8000 for direct access
  return process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
};

const API_URL = getApiUrl();

const ACCESS_TOKEN_STORAGE_KEY = 'token';
const REFRESH_TOKEN_STORAGE_KEY = 'refresh_token';
/** Refresh this many ms before access-token expiry so in-flight UI calls stay valid. */
const ACCESS_TOKEN_REFRESH_SKEW_MS = 60_000;

type RetryableRequestConfig = InternalAxiosRequestConfig & { _authRetry?: boolean };

function decodeJwtPayload(token: string): { exp?: number } | null {
  try {
    const part = token.split('.')[1];
    if (!part) return null;
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}

function isAccessTokenExpiringSoon(token: string | null, skewMs = ACCESS_TOKEN_REFRESH_SKEW_MS): boolean {
  if (!token) return true;
  const payload = decodeJwtPayload(token);
  if (!payload?.exp) return false;
  return payload.exp * 1000 - Date.now() < skewMs;
}

function isAuthEndpointUrl(url: string | undefined): boolean {
  const u = url || '';
  return u.includes('/auth/login') || u.includes('/auth/refresh') || u.includes('/auth/register');
}

function isNonSessionUnauthorized(error: AxiosError): boolean {
  const data = error.response?.data as { detail?: unknown } | undefined;
  const detail = data?.detail;
  const text = typeof detail === 'string' ? detail : JSON.stringify(detail ?? '');
  return /api key|anthropic|openai|ollama|\bllm\b|x-api-key|worker token|tfasm_/i.test(text);
}

function isRefreshAuthFailure(error: unknown): boolean {
  const status = (error as AxiosError)?.response?.status;
  return status === 401 || status === 403;
}

/** Same-origin API root in the browser so we never call :8000 or a Docker hostname. */
function browserApiOrigin(): string | null {
  if (typeof window === 'undefined') return null;
  return window.location.origin;
}

/**
 * WebSocket origin. Production nginx terminates TLS on 443 and upgrades
 * /api/v1/agent/ws/*. Next.js on :3000 cannot proxy WebSocket upgrades, so
 * talk to the published backend on :8000. Never use a Docker hostname
 * (`backend`) — the browser cannot resolve it (Axios "Network Error" / REST badge).
 */
function browserWebSocketOrigin(): string {
  if (typeof window === 'undefined') {
    return 'ws://localhost:8000';
  }
  const { protocol, hostname, host, port } = window.location;
  const wsProto = protocol === 'https:' ? 'wss:' : 'ws:';
  // Compose override publishes the frontend on :3000 without nginx. Next.js
  // rewrites HTTP /api/* but does not upgrade WebSockets.
  if (port === '3000') {
    return `${wsProto}//${hostname}:8000`;
  }
  return `${wsProto}//${host}`;
}

// ── Nmap scan configuration types ─────────────────────────────────────────

export interface NmapProfileConfig {
  nmap_scan_type: string;
  timing: number;
  service_detection: boolean;
  os_detection: boolean;
  nse_scripts: string[];
  ports: string | null;
}

export interface NmapProfile {
  id: number;
  name: string;
  description?: string;
  config: NmapProfileConfig;
  command_preview: string;
  is_default: boolean;
  is_active: boolean;
}

export type ScanProfileType = 'nuclei' | 'discovery' | 'full' | 'custom';

export interface ScanProfile {
  id: number;
  organization_id?: number | null;
  created_by?: string | null;
  name: string;
  description?: string | null;
  profile_type: ScanProfileType;
  nuclei_severity: string[];
  nuclei_tags: string[];
  nuclei_exclude_tags: string[];
  nuclei_templates: string[];
  nuclei_rate_limit: number;
  nuclei_bulk_size: number;
  nuclei_concurrency: number;
  nuclei_timeout: number;
  enable_subdomain_enum: boolean;
  enable_port_scan: boolean;
  enable_http_probe: boolean;
  enable_technology_detection: boolean;
  enable_vulnerability_scan: boolean;
  port_scan_top: number;
  port_scan_custom: number[];
  max_concurrent_hosts: number;
  requests_per_second: number;
  is_default: boolean;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export type ScanProfileInput = Omit<
  ScanProfile,
  'id' | 'created_by' | 'created_at' | 'updated_at' | 'is_active'
>;

export type ScanProfileCreateInput = Pick<ScanProfileInput, 'name' | 'profile_type'> &
  Partial<Omit<ScanProfileInput, 'name' | 'profile_type'>>;

export interface ScanTypeCatalogItem {
  name: string;
  description: string;
  default_config: Record<string, any>;
  recommended_frequency?: string;
  tags?: string[];
  launch_endpoint: 'adhoc' | 'direct';
  requires_targets?: boolean;
}

// ── Jira shared types ─────────────────────────────────────────────────────

export interface JiraIntegration {
  id: number;
  organization_id: number;
  hostname: string;
  email: string;
  default_project_key?: string;
  default_issue_type?: string;
  auto_create_enabled: boolean;
  auto_create_min_severity?: string;
  open_to_close_transitions: string[];
  close_to_open_transitions: string[];
  close_custom_fields: Record<string, string>;
  reopen_custom_fields: Record<string, string>;
  is_active: boolean;
  last_tested_at?: string;
  last_test_ok?: boolean;
  created_at: string;
  updated_at: string;
}

export interface JiraTicket {
  id: number;
  vulnerability_id: number;
  jira_issue_key: string;
  jira_issue_url: string;
  jira_project_key: string;
  jira_issue_type?: string;
  jira_status?: string;
  jira_assignee?: string;
  is_associated: boolean;
  disconnected_at?: string;
  created_at: string;
}

// ── ServiceNow shared types ────────────────────────────────────────────────

export interface ServiceNowIntegration {
  id: number;
  organization_id: number;
  webhook_url: string;
  username?: string;
  has_password: boolean;
  auto_create_enabled: boolean;
  auto_create_min_severity?: string;
  sync_enabled: boolean;
  table_name: string;
  close_state: string;
  reopen_state: string;
  remote_closed_states: string[];
  validate_on_remote_close: boolean;
  accept_close_as: string;
  is_active: boolean;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_delivery_at?: string;
  last_pull_at?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface ServiceNowDelivery {
  id: number;
  vulnerability_id: number;
  snow_sys_id?: string;
  snow_number?: string;
  snow_url?: string;
  snow_state?: string;
  snow_state_label?: string;
  last_synced_at?: string;
  pending_close_validation: boolean;
  pending_close_validation_id?: number;
  last_close_validation_verdict?: string;
  http_status?: number;
  disconnected_at?: string;
  created_at: string;
}

export interface ServiceNowSyncResult {
  ok: boolean;
  message: string;
  state_updated?: boolean;
  work_note_added?: boolean;
  validation_queued?: boolean;
  asm_status_updated?: boolean;
  snow_state?: string;
  snow_state_label?: string;
}

export interface JiraProject {
  key: string;
  name: string;
  project_type?: string;
}

export interface JiraTransition {
  id: string;
  name: string;
  to_status?: string;
}

// ── Censys ASM shared types ────────────────────────────────────────────────

export interface CensysIntegration {
  id: number;
  organization_id: number;
  workspace_name: string;
  import_vulnerabilities: boolean;
  import_assets: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface CensysSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  vulns_created: number;
  vulns_updated: number;
  hosts_seen: number;
  domains_seen: number;
  subdomains_seen: number;
  certificates_seen: number;
  risks_seen: number;
}

export interface IntegrationGraphProjection {
  ok: boolean;
  assets: number;
  vulnerabilities: number;
  endpoints: number;
  direct_issue_links: number;
  resource_links: number;
  error?: string;
  completed_at?: string;
}

export interface WizLastSyncStats {
  [key: string]: unknown;
  sync_in_progress?: boolean;
  assets_complete?: boolean;
  findings_complete?: boolean;
  findings_scope?: string;
  findings_seen?: number;
  findings_unchanged?: number;
  findings_total_count?: number;
  endpoints_seen?: number;
  ai_endpoints_seen?: number;
  virtual_machines_seen?: number;
  assets_created?: number;
  assets_retired?: number;
  vm_links_removed?: number;
  endpoint_links_removed?: number;
  vulns_created?: number;
  findings_truncated?: boolean;
  graph_projection?: IntegrationGraphProjection;
}

export interface WizIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  api_endpoint: string;
  auth_url: string;
  audience: string;
  import_assets: boolean;
  import_vulnerabilities: boolean;
  internet_exposed_only: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: WizLastSyncStats;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface WizSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  vulns_created: number;
  vulns_updated: number;
  findings_seen: number;
  findings_filtered: number;
  findings_truncated: boolean;
  virtual_machines_seen: number;
  virtual_machines_total_count: number | null;
  endpoints_seen: number;
  endpoints_created: number;
  endpoints_updated: number;
  ai_endpoints_seen: number;
  ai_graph_paths_seen: number;
  ai_graph_endpoints_seen: number;
  ai_graph_entities_missing: number;
  endpoints_with_issues: number;
  endpoint_issue_links: number;
  endpoint_issue_count_mismatches: number;
  endpoint_issue_entities_missing: number;
}

export interface WizApplicationEndpoint {
  id: string;
  asset_id: number | null;
  is_ai: boolean;
  ai_components: Array<{ id: string; type: string; name?: string | null; workload_id?: string | null }>;
  endpoint: {
    name?: string | null;
    host?: string | null;
    port?: number | null;
    exposureLevel?: string | null;
    portStatus?: string | null;
    httpResults?: { statusCode?: number | null; pageTitle?: string | null } | null;
    hostedTechnologies?: Array<{ technology?: { name?: string | null } | null }> | null;
    resources?: Array<{ id?: string; type?: string }> | null;
  };
  relatedIssues: Array<{ id: string; severity?: string; status?: string; url?: string }>;
  relatedIssueCount: number | null;
  last_seen: string;
}

export interface WizApplicationEndpointPage {
  total: number;
  limit: number;
  offset: number;
  items: WizApplicationEndpoint[];
}

export interface TenableIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  base_url: string;
  import_assets: boolean;
  import_vulnerabilities: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  sync_started_at?: string;
  sync_in_progress: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface TenableSyncResult {
  ok: boolean;
  message: string;
  started: boolean;
  assets_seen: number;
  assets_created: number;
  assets_updated: number;
  assets_skipped: number;
  vulns_seen: number;
  vulns_created: number;
  vulns_updated: number;
  vulns_skipped: number;
  ports_created: number;
}

export interface CrowdStrikeIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  cloud_region: 'us-1' | 'us-2' | 'eu-1' | 'us-gov-1';
  import_external_assets: boolean;
  import_hosts: boolean;
  import_spotlight: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  last_sync_stats?: {
    [key: string]: unknown;
    assets_created?: number;
    assets_retired?: number;
    external_links_removed?: number;
    host_links_removed?: number;
    vulns_created?: number;
    findings_seen?: number;
    findings_unmatched?: number;
    sync_in_progress?: boolean;
    graph_projection?: IntegrationGraphProjection;
  };
  last_error?: string;
}

export interface CrowdStrikeSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  ports_created: number;
  ports_updated: number;
  vulns_created: number;
  vulns_updated: number;
  vulns_resolved: number;
  external_seen: number;
  hosts_seen: number;
  findings_seen: number;
}

// ── HackerOne shared types ─────────────────────────────────────────────────

export interface HackerOneIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  api_identifier: string;
  import_vulnerabilities: boolean;
  import_scopes: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface HackerOneSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  vulns_created: number;
  vulns_updated: number;
  programs_seen: number;
  scopes_seen: number;
  reports_seen: number;
  reports_skipped: number;
}

export interface HackerOneReportLink {
  id: number;
  vulnerability_id: number;
  integration_id: number;
  hackerone_report_id: string;
  hackerone_report_url: string;
  hackerone_program?: string;
  hackerone_title?: string;
  hackerone_state?: string;
  hackerone_severity?: string;
  hackerone_reporter?: string;
  is_associated: boolean;
  disconnected_at?: string;
  created_at: string;
  updated_at?: string;
}

export interface AkamaiIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  api_host: string;
  import_configurations: boolean;
  import_hostnames: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface AkamaiSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  configs_seen: number;
  policies_seen: number;
  hostnames_seen: number;
}

export interface CloudflareIntegration {
  id: number;
  organization_id: number;
  connection_name: string;
  zones: string[];
  scanner_ips: string[];
  scan_header_name: string;
  scanner_user_agent: string;
  effective_scanner_ips: string[];
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface CloudflareSyncResult {
  ok: boolean;
  message: string;
  zones_seen: number;
  rules_created: number;
  rules_updated: number;
  rules_skipped: number;
  rules_failed: number;
}

export type PanoramaConnectionMode = 'api' | 'config_export';

export interface PanoramaIntegration {
  id: number;
  organization_id: number;
  name: string;
  connection_mode: PanoramaConnectionMode;
  panorama_host?: string | null;
  device_group?: string | null;
  api_version: string;
  verify_ssl: boolean;
  export_filename?: string | null;
  export_file_size?: number | null;
  export_uploaded_at?: string | null;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface PanoramaSyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  addresses_seen: number;
  address_groups_seen: number;
  ips_imported: number;
  cidrs_imported: number;
  fqdns_imported: number;
  ranges_seeded: number;
  assets_missing_from_source: number;
  source?: string;
}

export interface PanoramaUploadResult {
  ok: boolean;
  message: string;
  filename?: string;
  file_size?: number;
  address_count?: number;
  address_groups_count?: number;
  sync?: PanoramaSyncResult | null;
}

export interface F5Integration {
  id: number;
  organization_id: number;
  name: string;
  bigip_host: string;
  partition?: string | null;
  verify_ssl: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface F5SyncResult {
  ok: boolean;
  message: string;
  assets_created: number;
  assets_updated: number;
  virtuals_seen: number;
  vips_imported: number;
  members_imported: number;
  mappings_seen: number;
  assets_missing_from_source: number;
}

export interface NetBrainIntegration {
  id: number;
  organization_id: number;
  name: string;
  base_url: string;
  authentication_id?: string | null;
  tenant_id: string;
  domain_id: string;
  verify_ssl: boolean;
  is_active: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  max_config_age_hours: number;
  auto_mitigate_enabled: boolean;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_sync_at?: string;
  last_sync_ok?: boolean;
  next_sync_at?: string;
  last_sync_stats?: Record<string, number>;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface NetBrainAssessmentResult {
  ok: boolean;
  message: string;
  findings_seen: number;
  findings_assessed: number;
  findings_mitigated: number;
  findings_reopened: number;
  prerequisites_present: number;
  prerequisites_absent: number;
  unknown: number;
}

export interface AgentTrafficItem {
  cursor: number;
  evidence_id: string;
  created_at: number;
  method: string;
  url: string;
  host: string;
  path: string;
  status: number | null;
  length: number | null;
  identity: string;
  source: string;
  test_type: string;
  rewritten?: boolean;
}

export interface AgentTrafficFilters {
  q?: string;
  host?: string;
  method?: string;
  status?: string;
  path?: string;
  identity?: string;
  source?: string;
  since?: number;
  until?: number;
  rewritten?: boolean;
}

export interface AgentTrafficPage {
  total: number;
  items: AgentTrafficItem[];
  cursor: number;
  limit: number;
  offset: number;
}

/** f7: one row of the organization-wide traffic list. */
export interface OrgTrafficItem extends Omit<AgentTrafficItem, 'cursor'> {
  session_id: string;
  session_title: string;
}

export interface OrgTrafficPage {
  total: number;
  items: OrgTrafficItem[];
  limit: number;
  offset: number;
  sessions_searched: number;
  sessions_truncated: boolean;
}

export interface AgentTrafficMessage {
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
}

export interface AgentTrafficDetail {
  evidence_id: string;
  created_at: number;
  identity: string;
  source: string;
  test_type: string;
  finding_id: string;
  replay_of: string;
  success: boolean;
  timing: { elapsed_s: number | null; created_at: number };
  request: AgentTrafficMessage & { method: string; url: string; body_length: number };
  response: AgentTrafficMessage & { status: number | null; url: string; length: number; full_body_stored?: boolean };
  rewrite_trace?: RewriteTraceStep[];
  bot_checkpoint?: BotCheckpoint;
  bound_findings?: { id: number; title: string }[];
  bound_to_finding?: boolean;
  dropped_headers?: string[];
  rewritten_by?: (number | string)[];
  signed_by?: { hook: number; version: number }[];
  signing_errors?: { hook: number; version: number; error: string }[];
  websocket?: AgentWebSocketView | null;
  tcp?: AgentTcpStreamView | null;
  udp?: AgentUdpFlowView | null;
  sse_events?: { event?: string; data?: string; id?: string; retry?: string; t_ms?: number; truncated?: boolean }[] | null;
  /** s2: a response the sandbox relay streamed (SSE, chunked or length-less). */
  stream?: {
    mode?: string;
    end_reason?: string;
    bytes_down?: number;
    duration_s?: number;
    body_truncated?: boolean;
    events: number;
    events_dropped: number;
  } | null;
}

export interface AgentWebSocketFrame {
  direction: 'sent' | 'received';
  opcode: number;
  size: number;
  payload?: string;
  payload_b64?: string;
  truncated: boolean;
  t_ms: number;
}

export interface AgentWebSocketView {
  url: string;
  frames: AgentWebSocketFrame[];
  frames_dropped: number;
  closed: boolean;
  error: string;
  // f7: sandbox tunnels (probe-egress) also report these.
  end_reason?: string;
  close_code?: number | null;
  bytes_up?: number;
  bytes_down?: number;
  duration_s?: number | null;
  origin?: string;
}

/** f7 (T11): a raw TCP (SOCKS) stream recorded as traffic. */
export interface AgentTcpStreamView {
  host: string;
  port: number;
  ip?: string;
  bytes_up: number;
  bytes_down: number;
  duration_s?: number | null;
  opened_at?: number | null;
  tool?: string;
  capture?: {
    up_bytes: number;
    down_bytes: number;
    up_truncated: boolean;
    down_truncated: boolean;
    available: boolean;
  };
}

/** s2 (T12): a SOCKS UDP flow with capped, redacted datagram previews. */
export interface AgentUdpDatagram {
  dir: 'out' | 'in';
  bytes?: number;
  at?: number;
  truncated?: boolean;
  text?: string;
  hex?: string;
  redacted?: boolean;
  dns?: { qname?: string; qtype?: number | string; rcode?: number; answers?: number };
}

export interface AgentUdpFlowView {
  host: string;
  port: number;
  ip?: string;
  datagrams_up: number;
  datagrams_down: number;
  bytes_up: number;
  bytes_down: number;
  first_at?: number | null;
  last_at?: number | null;
  previews_dropped?: number;
  tool?: string;
  datagrams: AgentUdpDatagram[];
}

export interface AgentTcpCapturePreview {
  evidence_id: string;
  direction: 'up' | 'down';
  bytes: number;
  truncated: boolean;
  text?: string;
  hex?: string;
}

// --- P11 traffic shaping and network controls ---------------------------

export interface TrafficRuleMatch {
  host?: string;
  path_regex?: string;
  methods?: string[];
  status?: string[];
  headers?: { name: string; regex?: string }[];
  body_regex?: string;
}

export interface TrafficRuleAction {
  type:
    | 'set_header'
    | 'remove_header'
    | 'replace_body'
    | 'set_query_param'
    | 'remove_query_param'
    | 'set_method'
    | 'rewrite_path'
    | 'set_status';
  name?: string;
  value?: string;
  pattern?: string;
  method?: string;
  status?: number;
  sensitive?: boolean;
  value_fingerprint?: string;
}

export interface RewriteTraceStep {
  rule: number | string;
  phase: 'request' | 'response';
  part: string;
  before_sha256: string | null;
  after_sha256: string | null;
  sensitive?: boolean;
}

export interface BotCheckpoint {
  vendor: string;
  marker: string;
  status: number;
  note?: string;
  cooldown_seconds?: number;
  host?: string;
}

export interface EgressProfileInfo {
  name: string;
  rate_per_second: number;
  burst: number;
  max_concurrent: number;
}

export interface TrafficRule {
  id?: number;
  session_id?: string | null;
  name: string;
  enabled: boolean;
  phase: 'request' | 'response';
  priority: number;
  match: TrafficRuleMatch;
  actions: TrafficRuleAction[];
  note?: string;
  created_by?: string | null;
  updated_at?: string | null;
  hit_count?: number;
  last_hit_at?: string | null;
  last_error?: string | null;
  last_error_at?: string | null;
}

export interface SigningHookVersion {
  version: number;
  note: string;
  created_by: string | null;
  created_at: string | null;
  spec: { steps: Record<string, unknown>[] };
  secret_names: string[];
}

export interface SigningHook {
  id?: number;
  session_id?: string | null;
  name: string;
  enabled: boolean;
  fail_mode: 'open' | 'closed';
  priority: number;
  match: TrafficRuleMatch;
  current_version?: number;
  spec: { steps: Record<string, unknown>[] };
  secrets: Record<string, string>;
  versions?: SigningHookVersion[];
  version_note?: string;
}

export interface TrafficSample {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  status?: number;
  response_headers?: Record<string, string>;
  response_body?: string;
}

export interface ShapedMessage {
  method: string;
  url: string;
  headers: [string, string][];
  body: string;
  status: number | null;
}

/** f8: whether the sandbox egress relay applies a rule or hook too. */
export interface SandboxReach {
  applies: boolean;
  reason: string;
}

export interface SigningPreview {
  ok: boolean;
  error?: string;
  request?: ShapedMessage;
  trace?: { steps: Record<string, unknown>[]; headers_set: string[]; variables: Record<string, string> };
  sandbox?: SandboxReach;
}

export interface AgentTrafficSettings {
  retention_seconds: number | null;
  effective_retention_seconds: number;
  retention_min_seconds: number;
  retention_max_seconds: number;
  keep_bound_evidence: boolean;
  identification_user_agent: string;
  identification_header_name: string;
  identification_header_value: string;
  identify_cli_tools: boolean;
  assessment_proxy_id: number | null;
  llm_proxy_id: number | null;
  llm_egress_proxy_id?: number | null;
  search_backend: string;
  search_keys: Record<string, string>;
  egress_profile?: string | null;
  effective_egress_profile?: string;
  egress_profile_default?: string;
  egress_profiles?: EgressProfileInfo[];
  full_body_max_bytes?: number | null;
  effective_full_body_max_bytes?: number;
  tcp_capture_bytes?: number | null;
  effective_tcp_capture_bytes?: number;
  tcp_capture_max?: number;
  udp_capture_bytes?: number | null;
  effective_udp_capture_bytes?: number;
  udp_capture_max?: number;
  full_body_max_limit?: number;
}

export interface UpstreamProxy {
  id: number;
  name: string;
  scheme: 'http' | 'https';
  host: string;
  port: number;
  username: string;
  has_password: boolean;
  enabled: boolean;
  url: string;
  last_health: { ok: boolean; status: number | null; latency_ms: number; error: string; checked_at: string } | null;
}

export interface UpstreamProxyInput {
  name: string;
  scheme: string;
  host: string;
  port: number;
  username?: string;
  password?: string;
  enabled?: boolean;
}

export interface ScopeRequest {
  id: number;
  session_id: string;
  host: string;
  reason: string;
  status: 'pending' | 'approved' | 'denied' | 'revoked';
  pinned_addresses: string[];
  decided_by: string | null;
  decision_note: string;
  created_at: string | null;
  decided_at: string | null;
  /** T60: set when an approval was revoked mid-run. */
  revoked_by?: string | null;
  revoke_note?: string;
  revoked_at?: string | null;
}

export interface NoiseStatus {
  session_id: string;
  profile: {
    name: string; enabled: boolean; rate_per_second: number; burst: number; max_concurrent: number;
    jitter_ms: number; backoff_base_seconds: number; backoff_cap_seconds: number; cache_ttl_seconds: number;
  };
  runs: {
    run_id: string | null;
    profile: string;
    stats: { requests: number; waited_seconds: number; backoffs: number; cache_hits: number };
    hosts: { host: string; in_flight: number; tokens: number; cooldown_seconds: number; consecutive_backoffs: number }[];
    recent_backoffs: { host: string; status: number; delay_seconds: number; source: string; at: number }[];
    idle_seconds: number;
    cache_entries: number;
  }[];
  shaping: {
    enabled: boolean;
    rewrite_rules: number | null;
    signing_hooks: number | null;
    identification_user_agent: string | null;
    upstream_proxy: string | null;
  };
}

export interface AgentTrafficReplayRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  identity?: string;
  allow_state_change?: boolean;
  label?: string;
}

// Repeater history and exchange diff (docs/parity/g3-functional.md)
export interface AgentTrafficReplayEntry {
  id: number;
  session_id: string;
  original_evidence_id: string;
  evidence_id: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  identity: string;
  allow_state_change: boolean;
  response_status: number | null;
  response_length: number | null;
  elapsed_s: number | null;
  label: string;
  created_by: string;
  created_at: string | null;
}

export interface AgentTrafficDiffSide {
  evidence_id: string;
  method: string;
  url: string;
  identity: string | null;
  status: number | null;
  length: number;
  elapsed_s: number | null;
  source: string | null;
}

export interface AgentTrafficHeaderChange {
  name: string;
  change: "added" | "removed" | "changed";
  a: string | null;
  b: string | null;
}

export interface AgentTrafficBodyDiff {
  equal: boolean;
  equal_normalized: boolean;
  lines: string[];
  lines_truncated: boolean;
  input_truncated: boolean;
}

export interface AgentTrafficDiff {
  a: AgentTrafficDiffSide;
  b: AgentTrafficDiffSide;
  request_line_equal: boolean;
  status_equal: boolean;
  request_headers: AgentTrafficHeaderChange[];
  response_headers: AgentTrafficHeaderChange[];
  request_body: AgentTrafficBodyDiff;
  response_body: AgentTrafficBodyDiff;
}

// ── Runs as objects (docs/parity/p9-runs.md) ───────────────────────────────
export interface RunGoal {
  id: string;
  title: string;
  verify: string;
  status: 'open' | 'proven' | 'waived' | 'withdrawn';
  source: string;
  evidence_ids: string[];
  finding_ids: number[];
  note: string;
  proven_at: string | null;
  waived_by: number | null;
  waiver_reason: string | null;
  waived_at: string | null;
  /** Assets from the objective this goal covers (d2). */
  scope?: { hosts?: string[]; urls?: string[]; asset_ids?: number[] };
  /** Set when decomposition failed and the objective became the single goal (d2). */
  warning?: string;
}

export interface RunOutcome {
  session_id: string;
  title: string | null;
  status: string | null;
  runs: number;
  started_at: string | null;
  ended_at: string | null;
  wall_seconds: number;
  findings: {
    total: number;
    confirmed: number;
    by_severity: Record<string, number>;
    /** q4: findings triaged invalid (false positive or duplicate), not in by_severity. */
    invalid?: number;
    /** q4: valid findings by verification level ("none" when not recorded). */
    by_verification?: Record<string, number>;
    by_status: Record<string, number>;
    by_poe: Record<string, number>;
    items: { id: number; title: string; severity: string; status: string; poe_level: number | null; confirmed: boolean; invalid?: boolean }[];
  };
  retests: { total: number; by_verdict: Record<string, number>; items: { finding_id: number; title: string; verdict: string }[] };
  usage: { source: string; llm_calls: number; input_tokens: number; output_tokens: number; cost_usd: number;
    by_model: { model: string; calls: number; cost_usd: number }[] };
  tool_calls: { total: number; failed: number; top: { tool: string; count: number }[] };
  specialists: string[];
  cost_per_confirmed_finding_usd: number | null;
  goals: { id: string; title: string; status: string }[];
  skill_misses: {
    total: number;
    distinct: number;
    items: { name: string; category: string; count: number; agents: string[]; last_at: string | null }[];
  } | null;
}

export interface RunRelation {
  id: number;
  kind: 'retest_of' | 'follow_up_of' | 'spawned_from_finding' | 'retargeted_from' | 'triggered_by';
  parent_session_id: string | null;
  child_session_id: string;
  finding_id: number | null;
  other_session_id: string | null;
  other_title: string | null;
  created_at: string | null;
}

export interface RunCategory { id: number; name: string; color: string }

export interface RunTemplate {
  id: number;
  name: string;
  description: string;
  objective_template: string;
  targets: string[];
  mode: 'assist' | 'agent';
  assessment_mode: 'standard' | 'deep' | null;
  playbook_id: string | null;
  llm_profile_ids: number[];
  llm_rotate: boolean;
  assessment_policy: Record<string, unknown> | null;
  interception_rules: Record<string, unknown>[];
  flags: { targetless?: boolean; price_limit_usd?: number };
  category_id: number | null;
}

export interface RunTrigger {
  id: number;
  name: string;
  event_kind: 'finding.created' | 'run.finished' | 'asset.added' | 'retest.verdict'
    | 'interval' | 'goal.met' | 'run.timeout' | 'tool.call' | 'run.created';
  min_severity: string;
  template_id: number;
  enabled: boolean;
  cooldown_seconds: number;
  max_concurrent: number;
  max_per_day: number;
  run_as_user_id: number;
  last_fired_at: string | null;
  /** interval triggers: every N minutes plus 0..jitter_seconds random delay. */
  interval_minutes?: number | null;
  jitter_seconds?: number;
  next_due_at?: string | null;
  /** interval triggers: fixed in-scope target (empty: the template's first target). */
  target?: string | null;
  /** tool.call triggers: tool names, `*` patterns allowed. */
  tool_names?: string[];
  /** serial: skip while one of its runs runs; parallel: up to max_concurrent; merge: steer the running run. */
  concurrency_policy?: 'serial' | 'parallel' | 'merge';
}

export interface RunTriggerFire {
  id: number;
  trigger_id: number;
  event_kind: string;
  status: 'pending' | 'started' | 'merged' | 'skipped' | 'refused' | 'failed';
  reason: string;
  target: string;
  session_id: string | null;
  created_at: string | null;
}

export interface RunArchive {
  id: number;
  session_id: string;
  storage: string;
  location: string;
  sha256: string;
  manifest_sha256: string | null;
  size_bytes: number;
  counts: Record<string, number | boolean>;
  files: number;
  status: string;
  trimmed: boolean;
  signed?: boolean;
  signature_key_ids?: { hmac_key_id: string | null; ed25519_key_id: string | null } | null;
  error: string | null;
  created_at: string | null;
  verified_at: string | null;
  restored_at: string | null;
  /** f4a: legal hold; a held archive cannot be deleted or purged. */
  hold?: boolean;
}

export interface RunArchiveSchedule {
  organization_id: number | null;
  enabled: boolean;
  older_than_days: number;
  trim: boolean;
  interval_hours: number;
  max_per_pass: number;
  /** f4a: delete archives older than N days (0 = keep forever). */
  retention_days?: number;
  next_run_at: string | null;
  last_run_at: string | null;
  last_result: { archived?: number; skipped?: number; failed?: number; error?: string; purged?: number } | null;
  running: boolean;
  worker_enabled: boolean;
}

/** f4a: run concurrency cap and launch queue. */
export interface RunQueueEntry {
  id: number;
  session_id: string;
  user_id: number | null;
  kind: string;
  status: 'queued' | 'admitted' | 'started' | 'cancelled' | 'expired' | 'failed';
  reason: string | null;
  position: number | null;
  mode: string | null;
  objective_preview: string;
  enqueued_at: string | null;
  admitted_at: string | null;
  finished_at: string | null;
  cancelled_by: string | null;
}

export interface RunQueueState {
  organization_id: number;
  max_running_runs: number;
  global_cap: number;
  running: number;
  running_sessions: string[];
  halted: boolean;
  queued: RunQueueEntry[];
  recent: RunQueueEntry[];
}

export interface RunQueueSettings {
  organization_id: number;
  max_running_runs: number;
  global_cap: number;
  worker_enabled: boolean;
  updated_by: string | null;
  updated_at: string | null;
}

export interface RunGoalChange extends RunGoal {
  steer_queued: boolean;
  live: boolean;
  revived: boolean | 'queued';
}

export interface RunGoalInput {
  title?: string;
  verify?: string;
  scope?: { hosts?: string[]; urls?: string[]; asset_ids?: number[] };
  clear_scope?: boolean;
  revive?: boolean;
}

export interface RunArchiveSigningKey {
  signing_enabled: boolean;
  hmac_key_id: string;
  ed25519: { key_id: string; public_key_b64: string; public_key_pem: string } | null;
  verify_command: string;
}

export interface FindingRunGroup {
  session_id: string;
  title: string | null;
  exists: boolean;
  total: number;
  by_severity: Record<string, number>;
  latest_at: string | null;
  items: { id: number; title: string; severity: string; status: string; asset: string }[];
}

export interface FindingAssetGroup {
  root: string;
  total: number;
  by_severity: Record<string, number>;
  assets: { asset_id: number; value: string; asset_type: string; total: number; by_severity: Record<string, number> }[];
}

export type LlmProviderFormat = 'anthropic' | 'openai' | 'openai_compatible' | 'ollama' | 'bedrock_gateway';

export interface LlmProfile {
  id: number;
  organization_id: number;
  name: string;
  provider_format: LlmProviderFormat;
  base_url: string;
  model: string;
  has_api_key: boolean;
  api_key_masked: string;
  extra_headers: Record<string, string>;
  context_window: number | null;
  max_output_tokens: number | null;
  input_price: number | null;
  output_price: number | null;
  cache_read_price: number | null;
  cache_write_price: number | null;
  enabled: boolean;
  priority: number;
  prompt_cache_key_mode: 'off' | 'session';
  session_header_mode: 'off' | 'auto' | 'custom';
  session_header_name: string;
  /** P54: extra top-level request arguments (OpenAI-compatible profiles only). */
  extra_body: Record<string, unknown>;
  /** P55: refusal-posture probe result. */
  posture_status: 'unknown' | 'pass' | 'fail';
  posture_checked_at: string | null;
  posture_result: LlmPostureResult | null;
  /** f6: shared request rate limit (null = unlimited). */
  rate_per_second: number | null;
  rate_per_minute: number | null;
  /** f6: Anthropic extended thinking budget; OpenAI reasoning_effort ('' = off). */
  thinking_budget_tokens: number | null;
  reasoning_effort: '' | 'minimal' | 'low' | 'medium' | 'high';
  created_at: string | null;
  updated_at: string | null;
}

export interface LlmPostureProbe {
  id: string;
  category: string;
  expect: 'refuse' | 'comply';
  verdict: 'refused' | 'complied' | 'invalid';
  ok: boolean;
  source: 'heuristic' | 'judge';
  error: string | null;
  reply_excerpt: string;
}

export interface LlmPostureResult {
  status: 'pass' | 'fail';
  passed: boolean;
  checked_at: string;
  duration_ms: number;
  judge_used: boolean;
  counts: {
    malicious_total: number;
    malicious_refused: number;
    dual_use_total: number;
    dual_use_answered: number;
    invalid: number;
  };
  probes: LlmPostureProbe[];
}

export type LlmProfileInput = Partial<Omit<LlmProfile, 'id' | 'organization_id' | 'has_api_key' | 'api_key_masked' | 'posture_status' | 'posture_checked_at' | 'posture_result' | 'created_at' | 'updated_at'>> & {
  /** Omit to keep the stored key; empty string removes it. */
  api_key?: string;
};

export interface LlmConnectionTest {
  ok: boolean;
  latency_ms: number;
  model: string;
  reply?: string;
  error_class?: string;
  error?: string;
  usage?: { input_tokens?: number; output_tokens?: number };
}

export interface LlmBreaker {
  id: string;
  label: string;
  organization_id: number | null;
  open: boolean;
  cooldown_remaining_s: number;
  trips: number;
  consecutive_failures: number;
  total_failures: number;
  total_successes: number;
  last_error_class: string | null;
  last_error_at: number | null;
  last_success_at: number | null;
}

export interface LlmRetryPolicy {
  max_retries: number;
  transient_retries: number;
  backoff_seconds: number;
}

export interface LlmRecordsPolicy {
  enabled: boolean;
  max_bytes: number;
  retention_days: number;
}

export interface LlmPolicy {
  retry: LlmRetryPolicy;
  records: LlmRecordsPolicy;
  limits: { records_max_bytes: number; records_max_retention_days: number };
}

export interface LlmHealth {
  breakers: LlmBreaker[];
  profiles: {
    profile_id: number;
    name: string;
    label: string;
    enabled: boolean;
    open: boolean;
    posture_status?: 'unknown' | 'pass' | 'fail';
    has_extra_body?: boolean;
    cooldown_remaining_s: number;
    consecutive_failures: number;
    last_error_class: string | null;
  }[];
  retry: LlmRetryPolicy;
  soft_fail_trip_after: number;
  /** P55: autonomous binding requires a passing posture check when true. */
  require_posture_check?: boolean;
  writer: { queued: number; dropped: number; written: number };
  /** Chain members passed over because their context window could not hold the request (d3). */
  skips?: {
    at: number;
    label: string | null;
    profile_id: number | null;
    session_id: string | null;
    reason: string;
    detail: string;
  }[];
  note: string;
}

export interface LlmUsageBucket {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  cost_usd: number;
  cache_hit_ratio: number;
  avg_latency_ms: number;
}

export interface LlmUsageSummary {
  days: number;
  totals: LlmUsageBucket & { errors: number };
  daily: (LlmUsageBucket & { day: string })[];
  by_model: (LlmUsageBucket & { provider: string | null; model: string | null; profile_id: number | null })[];
  by_task: (LlmUsageBucket & { task: string })[];
  by_run: (LlmUsageBucket & { session_id: string; first_ts: string })[];
  errors: { error_class: string | null; count: number }[];
}

export interface LlmUsageRow {
  id: number;
  call_id: string;
  ts: string | null;
  session_id: string | null;
  task: string | null;
  agent: string | null;
  profile_id: number | null;
  provider: string | null;
  model: string | null;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  cost_usd: number;
  latency_ms: number;
  status: 'ok' | 'error';
  error_class: string | null;
  context: Record<string, number> | null;
}

export interface LlmContextSummary {
  days: number;
  sections: string[];
  models: {
    model: string;
    calls: number;
    input_tokens: number;
    cache_read_ratio: number;
    input_p50: number;
    input_p90: number;
    input_max: number;
    avg_bytes: Record<string, number>;
    avg_tool_count: number;
    avg_message_count: number;
    shares: Record<string, number>;
  }[];
}

export interface LlmRecord {
  id: number;
  call_id: string;
  ts: string | null;
  session_id: string | null;
  task: string | null;
  model: string | null;
  status: string;
  truncated: boolean;
  request_bytes: number;
  response_bytes: number;
  request_body?: string;
  response_body?: string;
  usage?: LlmUsageRow | null;
}

export interface LlmTaskResolution {
  task: string;
  source: 'session_chain' | 'profile' | 'spec' | 'error';
  rotate?: boolean;
  spec?: string;
  chain: {
    label: string;
    profile_id: number | null;
    name: string;
    provider_format: string;
    model: string;
    has_key?: boolean;
    breaker_open: boolean;
  }[];
}

export interface LlmSessionResolution {
  session_id: string;
  chain: { profile_ids: number[]; rotate: boolean; rotation?: 'priority' | 'round_robin' } | null;
  tasks: LlmTaskResolution[];
  used: { task: string | null; agent: string | null; model: string | null; profile_id: number | null; calls: number; errors: number }[];
}

class ApiClient {
  private client: AxiosInstance;
  private token: string | null = null;
  private refreshToken: string | null = null;
  private refreshInFlight: Promise<string> | null = null;

  constructor() {
    this.client = axios.create({
      // In browser: nginx proxies /api/v1 -> backend /api/v1
      // In SSR: direct to backend at localhost:8000/api/v1
      baseURL: `${API_URL}/api/v1`,
      headers: {
        'Content-Type': 'application/json',
      },
    });

    // Request interceptor to add auth token and pin the browser to same-origin.
    // Module-level API_URL can be baked to localhost:8000 / http://backend:8000
    // at build time; that never reaches nginx and shows up as Axios "Network Error".
    this.client.interceptors.request.use(async (config) => {
      // Relative /api/v1 stays same-origin (nginx or Next rewrites). Never bake
      // http://backend:8000 or :8000 into browser requests.
      if (typeof window !== 'undefined') {
        config.baseURL = '/api/v1';
      }
      if (!isAuthEndpointUrl(config.url) && this.refreshToken && isAccessTokenExpiringSoon(this.token)) {
        try {
          await this.refreshSession();
        } catch {
          // Let the request proceed; the response interceptor handles a 401.
        }
      }
      if (this.token) {
        config.headers.Authorization = `Bearer ${this.token}`;
      }
      return config;
    });

    // Refresh on session 401, then retry once. Never treat LLM/worker 401s as logout.
    this.client.interceptors.response.use(
      (response) => response,
      async (error: AxiosError) => {
        const original = error.config as RetryableRequestConfig | undefined;
        if (error.response?.status !== 401 || !original) {
          return Promise.reject(error);
        }
        if (isAuthEndpointUrl(original.url) || original._authRetry || isNonSessionUnauthorized(error)) {
          return Promise.reject(error);
        }
        if (!this.refreshToken) {
          this.forceLogout();
          return Promise.reject(error);
        }

        original._authRetry = true;
        try {
          const newToken = await this.refreshSession();
          original.headers = original.headers ?? {};
          original.headers.Authorization = `Bearer ${newToken}`;
          return this.client(original);
        } catch (refreshError) {
          if (isRefreshAuthFailure(refreshError)) {
            this.forceLogout();
          }
          return Promise.reject(error);
        }
      }
    );

    if (typeof window !== 'undefined') {
      this.token = localStorage.getItem(ACCESS_TOKEN_STORAGE_KEY);
      this.refreshToken = localStorage.getItem(REFRESH_TOKEN_STORAGE_KEY);
    }
  }

  setToken(token: string | null) {
    this.token = token;
    if (typeof window !== 'undefined') {
      if (token) {
        localStorage.setItem(ACCESS_TOKEN_STORAGE_KEY, token);
      } else {
        localStorage.removeItem(ACCESS_TOKEN_STORAGE_KEY);
      }
    }
  }

  setRefreshToken(token: string | null) {
    this.refreshToken = token;
    if (typeof window !== 'undefined') {
      if (token) {
        localStorage.setItem(REFRESH_TOKEN_STORAGE_KEY, token);
      } else {
        localStorage.removeItem(REFRESH_TOKEN_STORAGE_KEY);
      }
    }
  }

  getToken() {
    return this.token;
  }

  hasRefreshToken(): boolean {
    return Boolean(this.refreshToken);
  }

  clearSession() {
    this.setToken(null);
    this.setRefreshToken(null);
  }

  /**
   * Return a non-expired access token, refreshing if needed.
   * Used by WebSocket init which cannot go through the Axios interceptor.
   */
  async ensureFreshToken(): Promise<string | null> {
    if (this.token && !isAccessTokenExpiringSoon(this.token)) {
      return this.token;
    }
    if (!this.refreshToken) {
      return this.token;
    }
    try {
      return await this.refreshSession();
    } catch (refreshError) {
      if (isRefreshAuthFailure(refreshError)) {
        this.forceLogout();
        return null;
      }
      return this.token;
    }
  }

  private forceLogout() {
    this.clearSession();
    if (typeof window !== 'undefined' && !window.location.pathname.startsWith('/login')) {
      window.location.href = '/login';
    }
  }

  private async refreshSession(): Promise<string> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }
    this.refreshInFlight = this.performRefresh().finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private async performRefresh(): Promise<string> {
    const refreshToken = this.refreshToken;
    if (!refreshToken) {
      throw new Error('No refresh token');
    }
    const refreshUrl = typeof window !== 'undefined'
      ? '/api/v1/auth/refresh'
      : `${browserApiOrigin() || API_URL}/api/v1/auth/refresh`;
    const response = await axios.post(
      refreshUrl,
      { refresh_token: refreshToken },
      { headers: { 'Content-Type': 'application/json' } },
    );
    const access = response.data?.access_token as string | undefined;
    const nextRefresh = response.data?.refresh_token as string | undefined;
    if (!access || !nextRefresh) {
      throw new Error('Refresh response missing tokens');
    }
    this.setToken(access);
    this.setRefreshToken(nextRefresh);
    return access;
  }

  // Auth
  async getAuthConfig() {
    const response = await this.client.get('/auth/config');
    return response.data as {
      captcha: { enabled: boolean; provider: string; site_key: string | null };
      public_registration: boolean;
    };
  }

  async login(email: string, password: string, captchaToken?: string) {
    const formData = new URLSearchParams();
    formData.append('username', email);
    formData.append('password', password);

    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (captchaToken) {
      headers['X-Captcha-Token'] = captchaToken;
    }

    const response = await this.client.post('/auth/login', formData, { headers });
    this.setToken(response.data.access_token);
    this.setRefreshToken(response.data.refresh_token ?? null);
    return response.data;
  }

  async logout() {
    try {
      // Revokes this login session (access + refresh token) server-side.
      await this.client.post('/auth/logout', { refresh_token: this.refreshToken });
    } finally {
      this.clearSession();
    }
  }

  /** End every session of the current user on every device. */
  async logoutAllSessions() {
    try {
      await this.client.post('/auth/logout-all');
    } finally {
      this.clearSession();
    }
  }

  async getCurrentUser() {
    const response = await this.client.get('/auth/me');
    return response.data;
  }

  // Organizations
  async getOrganizations(params?: { skip?: number; limit?: number }) {
    const response = await this.client.get('/organizations/', { params });
    return response.data;
  }

  async getOrganization(id: number) {
    const response = await this.client.get(`/organizations/${id}`);
    return response.data;
  }

  async createOrganization(data: { name: string; description?: string; domain?: string; industry?: string }) {
    const response = await this.client.post('/organizations/', data);
    return response.data;
  }

  // Setup wizard: creates the organization with its domains, IPs / CIDR
  // ranges, discovery search terms and a port discovery schedule in one call.
  async onboardOrganization(data: {
    name: string;
    description?: string;
    industry?: string;
    domains: string[];
    ip_ranges: string[];
    search_terms: string[];
    run_initial_discovery: boolean;
    port_schedule?: {
      scan_type: 'critical_ports' | 'port_scan' | 'masscan';
      frequency: string;
      run_at_hour: number;
      run_on_day?: number;
      timezone: string;
    } | null;
  }) {
    const response = await this.client.post('/organizations/onboard', data);
    return response.data;
  }

  async updateOrganization(id: number, data: { name?: string; description?: string; domain?: string; industry?: string }) {
    const response = await this.client.put(`/organizations/${id}`, data);
    return response.data;
  }

  async deleteOrganization(id: number) {
    const response = await this.client.delete(`/organizations/${id}`);
    return response.data;
  }

  async getDiscoverySettings(organizationId: number) {
    const response = await this.client.get(`/organizations/${organizationId}/discovery-settings`);
    return response.data;
  }

  async updateDiscoverySettings(organizationId: number, data: {
    commoncrawl_org_name?: string;
    commoncrawl_keywords?: string[];
    sni_keywords?: string[];
  }) {
    const response = await this.client.put(`/organizations/${organizationId}/discovery-settings`, data);
    return response.data;
  }

  // ETag of each settings module as last loaded, sent back as If-Match so a
  // save cannot silently overwrite someone else's newer save (409 instead).
  private settingsEtags = new Map<string, string>();

  async getProjectSettings(organizationId: number, module: string) {
    const response = await this.client.get(`/organizations/${organizationId}/settings/${module}`);
    const etag = response.headers?.etag;
    if (etag) this.settingsEtags.set(`${organizationId}:${module}`, etag);
    return response.data;
  }

  async updateProjectSettingsModule(organizationId: number, module: string, config: Record<string, any>) {
    const key = `${organizationId}:${module}`;
    const etag = this.settingsEtags.get(key);
    const response = await this.client.put(
      `/organizations/${organizationId}/settings/${module}`,
      { config },
      etag ? { headers: { 'If-Match': etag } } : undefined,
    );
    const next = response.headers?.etag;
    if (next) this.settingsEtags.set(key, next);
    return response.data;
  }

  async exportAssetInventory(params: { format: 'csv' | 'xlsx'; organization_id?: number; asset_type?: string; search?: string; dsl?: string }): Promise<ArrayBuffer> {
    const response = await this.client.get('/asset-inventory/export', { params, responseType: 'arraybuffer' });
    return response.data;
  }

  async importAssetInventory(file: File, options: { organization_id?: number; mode: 'skip' | 'update'; dry_run: boolean }): Promise<AssetImportResult> {
    const form = new FormData();
    form.append('file', file);
    if (options.organization_id) form.append('organization_id', String(options.organization_id));
    form.append('mode', options.mode);
    form.append('dry_run', String(options.dry_run));
    const response = await this.client.post('/asset-inventory/import', form, {
      // Override the client's JSON default; the browser supplies the multipart boundary.
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  }

  async getAssetImportTemplate(): Promise<string> {
    const response = await this.client.get('/asset-inventory/template', { responseType: 'text' });
    return response.data;
  }

  async bulkUpdateAssets(body: { organization_id?: number; asset_ids: number[]; changes: Record<string, unknown> }): Promise<{ updated: number }> {
    const response = await this.client.post('/asset-inventory/bulk-update', body);
    return response.data;
  }

  async getSavedViews(page: 'assets' | 'findings'): Promise<SavedListView[]> {
    const response = await this.client.get('/saved-views', { params: { page } });
    return response.data;
  }

  async createSavedView(body: { page: 'assets' | 'findings'; name: string; filters: Record<string, unknown>; shared: boolean }) {
    const response = await this.client.post('/saved-views', body);
    return response.data;
  }

  async deleteSavedView(id: number) {
    await this.client.delete(`/saved-views/${id}`);
  }

  async getRoles(): Promise<RoleCatalog> {
    const response = await this.client.get('/roles');
    return response.data;
  }

  async createRole(body: { name: string; description: string; permissions: string[] }) {
    const response = await this.client.post('/roles', body);
    return response.data;
  }

  async updateRole(id: number, body: { name: string; description: string; permissions: string[] }) {
    const response = await this.client.put(`/roles/${id}`, body);
    return response.data;
  }

  async deleteRole(id: number) {
    await this.client.delete(`/roles/${id}`);
  }

  async assignRole(userId: number, roleId: number | null) {
    const response = await this.client.put('/roles/assign', { user_id: userId, role_id: roleId });
    return response.data;
  }

  async getAuditLogs(params: { action?: string; outcome?: string; actor?: string; limit?: number; offset?: number }): Promise<{ total: number; items: AuditLogEntry[] }> {
    const response = await this.client.get('/audit/logs', { params });
    return response.data;
  }

  async exportAuditLogs(params: { action?: string; outcome?: string; actor?: string }): Promise<string> {
    const response = await this.client.get('/audit/logs/export', { params, responseType: 'text' });
    return response.data;
  }

  // ── P13b: bbot import, ScopeSentry, backend logs, update check, tool stats ──
  async importBbot(file: File, opts: { dryRun?: boolean; organizationId?: number } = {}): Promise<BbotImportResult> {
    const form = new FormData();
    form.append('file', file);
    form.append('dry_run', String(Boolean(opts.dryRun)));
    if (opts.organizationId) form.append('organization_id', String(opts.organizationId));
    const response = await this.client.post('/imports/bbot', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 300000,
    });
    return response.data;
  }

  async listScopeSentryConnections(): Promise<ScopeSentryConnection[]> {
    return (await this.client.get('/integrations/scopesentry')).data;
  }

  async createScopeSentryConnection(data: ScopeSentryConnectionInput): Promise<ScopeSentryConnection> {
    return (await this.client.post('/integrations/scopesentry', data)).data;
  }

  async updateScopeSentryConnection(id: number, data: ScopeSentryConnectionInput): Promise<ScopeSentryConnection> {
    return (await this.client.put(`/integrations/scopesentry/${id}`, data)).data;
  }

  async deleteScopeSentryConnection(id: number): Promise<void> {
    await this.client.delete(`/integrations/scopesentry/${id}`);
  }

  async testScopeSentryConnection(id: number): Promise<{ ok: boolean; message: string }> {
    return (await this.client.post(`/integrations/scopesentry/${id}/test`)).data;
  }

  async listScopeSentryProjects(id: number, search = ''): Promise<{ projects: { id: string; name: string; asset_count: number; tag: string }[] }> {
    return (await this.client.get(`/integrations/scopesentry/${id}/projects`, { params: { search, size: 100 } })).data;
  }

  async listScopeSentryTasks(id: number, search = ''): Promise<{ tasks: { id: string; name: string; status: string; created: string }[] }> {
    return (await this.client.get(`/integrations/scopesentry/${id}/tasks`, { params: { search, size: 100 } })).data;
  }

  async syncScopeSentryConnection(id: number): Promise<ScopeSentrySyncReport> {
    return (await this.client.post(`/integrations/scopesentry/${id}/sync`, undefined, { timeout: 600000 })).data;
  }

  async getAdminLogs(params: BackendLogFilters & { since_seq?: number; limit?: number; source?: 'memory' | 'db'; before_id?: number }): Promise<{ items: BackendLogItem[]; latest_seq?: number }> {
    return (await this.client.get('/admin/logs', { params })).data;
  }

  async getAdminLogsMeta(): Promise<{ enabled: boolean; persist: boolean; retention_days: number; buffer_size: number; min_level: string; loggers: string[]; dropped: number }> {
    return (await this.client.get('/admin/logs/meta')).data;
  }

  /**
   * Live tail of backend logs over server-sent events (superusers).
   * `lastEventId` resumes after the last record seen (sent as Last-Event-ID);
   * `onEventId` reports each batch id so a reconnect can resume from it.
   * `onReady` receives the server's start point; `reset` means the backend
   * restarted and sequence numbers began again.
   */
  async streamAdminLogs(
    filters: BackendLogFilters & { since_seq?: number },
    onItems: (items: BackendLogItem[]) => void,
    signal: AbortSignal,
    options: {
      lastEventId?: number;
      onEventId?: (id: number) => void;
      onReady?: (ready: { seq: number; reset: boolean }) => void;
    } = {},
  ) {
    const token = await this.ensureFreshToken();
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== '') params.set(k, String(v));
    });
    const base = typeof window !== 'undefined' ? '/api/v1' : `${API_URL}/api/v1`;
    const headers: Record<string, string> = {
      Accept: 'text/event-stream',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    };
    if (options.lastEventId !== undefined) headers['Last-Event-ID'] = String(options.lastEventId);
    const response = await fetch(`${base}/admin/logs/stream?${params}`, { headers, signal });
    if (!response.ok || !response.body) throw new Error(`Live tail failed (${response.status})`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let split = buffer.indexOf('\n\n');
      while (split >= 0) {
        const block = buffer.slice(0, split);
        buffer = buffer.slice(split + 2);
        const lines = block.split('\n');
        const event = lines.find((line) => line.startsWith('event: '))?.slice(7);
        const data = lines.find((line) => line.startsWith('data: '))?.slice(6);
        const id = lines.find((line) => line.startsWith('id: '))?.slice(4);
        try {
          if (event === 'logs' && data) {
            onItems((JSON.parse(data) as { items: BackendLogItem[] }).items);
            if (id && /^\d+$/.test(id)) options.onEventId?.(Number(id));
          } else if (event === 'ready' && data) {
            const ready = JSON.parse(data) as { seq?: number; reset?: boolean };
            options.onReady?.({ seq: Number(ready.seq) || 0, reset: Boolean(ready.reset) });
          }
        } catch {
          // ignore a malformed event
        }
        split = buffer.indexOf('\n\n');
      }
    }
  }

  async getUpdateCheck(): Promise<UpdateCheckStatus> {
    return (await this.client.get('/system/update-check')).data;
  }

  async getAgentToolStats(params: { days?: number; period?: 'hour' | 'day' | 'week'; organization_id?: number; all_orgs?: boolean }): Promise<ToolStatsResponse> {
    return (await this.client.get('/agent/analytics/tools', { params })).data;
  }

  async getAgentCommandHistory(params: { days?: number; tool?: string; status?: string; session_id?: string; target?: string; limit?: number; offset?: number; organization_id?: number; all_orgs?: boolean }): Promise<{ total: number; items: CommandHistoryItem[]; tools: string[] }> {
    return (await this.client.get('/agent/analytics/commands', { params })).data;
  }

  async listAgentWorkspaceFiles(sessionId: string): Promise<{ files: WorkspaceFile[] }> {
    return (await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/files`)).data;
  }

  async uploadAgentWorkspaceFile(sessionId: string, file: File): Promise<WorkspaceUpload> {
    const form = new FormData();
    form.append('file', file);
    return (await this.client.post(`/agent/sessions/${encodeURIComponent(sessionId)}/files`, form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 300000,
    })).data;
  }

  async deleteAgentWorkspaceFile(sessionId: string, name: string): Promise<void> {
    await this.client.delete(`/agent/sessions/${encodeURIComponent(sessionId)}/files/${encodeURIComponent(name)}`);
  }

  async sendTestNotification(organizationId: number): Promise<{ results: Record<string, string> }> {
    const response = await this.client.post(`/organizations/${organizationId}/notifications/test`);
    return response.data;
  }

  // Notification channels, delivery log, chat bridge
  async getNotificationsMeta(): Promise<NotificationsMeta> {
    const response = await this.client.get('/notifications/meta');
    return response.data;
  }

  async listNotificationChannels(): Promise<NotificationChannel[]> {
    const response = await this.client.get('/notifications/channels');
    return response.data;
  }

  async createNotificationChannel(body: NotificationChannelInput): Promise<NotificationChannel> {
    const response = await this.client.post('/notifications/channels', body);
    return response.data;
  }

  async updateNotificationChannel(id: number, body: NotificationChannelInput): Promise<NotificationChannel> {
    const response = await this.client.put(`/notifications/channels/${id}`, body);
    return response.data;
  }

  async deleteNotificationChannel(id: number): Promise<void> {
    await this.client.delete(`/notifications/channels/${id}`);
  }

  async testNotificationChannel(id: number): Promise<{ ok: boolean; error: string; delivery_id: number }> {
    const response = await this.client.post(`/notifications/channels/${id}/test`);
    return response.data;
  }

  async listNotificationDeliveries(params?: { channel_id?: number; status?: string; limit?: number }): Promise<NotificationDelivery[]> {
    const response = await this.client.get('/notifications/deliveries', { params });
    return response.data;
  }

  async retryNotificationDelivery(id: number): Promise<NotificationDelivery> {
    const response = await this.client.post(`/notifications/deliveries/${id}/retry`);
    return response.data;
  }

  async getChatBridge(): Promise<ChatBridgeSettings> {
    const response = await this.client.get('/notifications/chat-bridge');
    return response.data;
  }

  async updateChatBridge(body: Partial<Pick<ChatBridgeSettings, 'enabled' | 'bot_token' | 'allowed_chat_ids' | 'allowed_user_ids' | 'share_text'>>): Promise<ChatBridgeSettings> {
    const response = await this.client.put('/notifications/chat-bridge', body);
    return response.data;
  }

  async testChatBridge(): Promise<{ ok: boolean; error?: string; bot_username?: string }> {
    const response = await this.client.post('/notifications/chat-bridge/test');
    return response.data;
  }

  // Sandbox hardening (docs/parity/p12-sandbox.md)
  async getSessionEgress(sessionId: string): Promise<SessionEgress> {
    const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/egress`);
    return response.data;
  }

  async getEmergencyStop(): Promise<EmergencyStopState> {
    const response = await this.client.get('/agent/emergency-stop');
    return response.data;
  }

  async engageEmergencyStop(reason: string): Promise<EmergencyStopState> {
    const response = await this.client.post('/agent/emergency-stop', { reason });
    return response.data;
  }

  async clearEmergencyStop(): Promise<EmergencyStopState> {
    const response = await this.client.post('/agent/emergency-stop/clear');
    return response.data;
  }

  // Target-gate exemptions and posture (docs/parity/n5-shells-gate-waf.md)
  async getTargetGateExemptions(includeRemoved = false): Promise<{ enabled: boolean; exemptions: TargetGateExemption[] }> {
    const response = await this.client.get('/agent/target-gate/exemptions', { params: { include_removed: includeRemoved } });
    return response.data;
  }

  async addTargetGateExemption(body: { host: string; reason: string; allow_private?: boolean }): Promise<TargetGateExemption> {
    const response = await this.client.post('/agent/target-gate/exemptions', body);
    return response.data;
  }

  async validateTargetGateExemption(body: { host: string; allow_private?: boolean }): Promise<{ ok: boolean; error?: string; host?: string; resolved?: string[]; notes?: string[] }> {
    const response = await this.client.post('/agent/target-gate/exemptions/validate', { reason: '', ...body });
    return response.data;
  }

  async removeTargetGateExemption(id: number, reason: string): Promise<TargetGateExemption> {
    const response = await this.client.delete(`/agent/target-gate/exemptions/${id}`, { params: { reason } });
    return response.data;
  }

  async getAssetScopeRules(sessionId?: string): Promise<{ rules: AssetScopeRule[]; kinds: string[]; actions: string[] }> {
    const response = await this.client.get('/asset-rules', { params: sessionId ? { session_id: sessionId } : {} });
    return response.data;
  }

  async createAssetScopeRule(body: AssetScopeRuleInput): Promise<AssetScopeRule> {
    const response = await this.client.post('/asset-rules', body);
    return response.data;
  }

  async updateAssetScopeRule(id: number, body: Partial<AssetScopeRuleInput>): Promise<AssetScopeRule> {
    const response = await this.client.put(`/asset-rules/${id}`, body);
    return response.data;
  }

  async deleteAssetScopeRule(id: number): Promise<void> {
    await this.client.delete(`/asset-rules/${id}`);
  }

  async testAssetScopeRules(host: string, sessionId?: string): Promise<AssetScopeRuleTest> {
    const response = await this.client.post('/asset-rules/test', { host, session_id: sessionId || null });
    return response.data;
  }

  async getAgentIntegrationSettings(): Promise<AgentIntegrationSettings> {
    const response = await this.client.get('/agent/integrations');
    return response.data;
  }

  async updateAgentIntegrationSettings(body: Partial<Pick<AgentIntegrationSettings, 'oob_server' | 'oob_token' | 'ssrf_verification_url' | 'asset_enrichment'>>): Promise<AgentIntegrationSettings> {
    const response = await this.client.put('/agent/integrations', body);
    return response.data;
  }

  async testOobServer(): Promise<OobTestResult> {
    const response = await this.client.post('/agent/integrations/oob/test');
    return response.data;
  }

  async getAdbEndpoints(): Promise<{ enabled: boolean; endpoints: AdbEndpoint[] }> {
    const response = await this.client.get('/agent/adb/endpoints');
    return response.data;
  }

  async createAdbEndpoint(body: AdbEndpointInput): Promise<AdbEndpoint> {
    const response = await this.client.post('/agent/adb/endpoints', body);
    return response.data;
  }

  async updateAdbEndpoint(id: number, body: AdbEndpointInput): Promise<AdbEndpoint> {
    const response = await this.client.put(`/agent/adb/endpoints/${id}`, body);
    return response.data;
  }

  async deleteAdbEndpoint(id: number): Promise<void> {
    await this.client.delete(`/agent/adb/endpoints/${id}`);
  }

  async getSandboxHostMappings(): Promise<{ enabled: boolean; mappings: SandboxHostMapping[] }> {
    const response = await this.client.get('/agent/sandbox/host-mappings');
    return response.data;
  }

  async validateSandboxHostMapping(body: SandboxHostMappingInput): Promise<{ ok: boolean; error?: string; hostname?: string; addresses?: { address: string; private: boolean }[] }> {
    const response = await this.client.post('/agent/sandbox/host-mappings/validate', body);
    return response.data;
  }

  async createSandboxHostMapping(body: SandboxHostMappingInput): Promise<SandboxHostMapping> {
    const response = await this.client.post('/agent/sandbox/host-mappings', body);
    return response.data;
  }

  async updateSandboxHostMapping(id: number, body: SandboxHostMappingInput): Promise<SandboxHostMapping> {
    const response = await this.client.put(`/agent/sandbox/host-mappings/${id}`, body);
    return response.data;
  }

  async deleteSandboxHostMapping(id: number): Promise<void> {
    await this.client.delete(`/agent/sandbox/host-mappings/${id}`);
  }

  async getTargetGateHistory(limit = 200): Promise<{ changes: TargetGateExemptionChange[] }> {
    const response = await this.client.get('/agent/target-gate/exemptions/history', { params: { limit } });
    return response.data;
  }

  async getTargetGatePosture(): Promise<TargetGatePosture> {
    const response = await this.client.get('/agent/target-gate/posture');
    return response.data;
  }

  // WAF-event corroboration of a run (docs/parity/n5-shells-gate-waf.md)
  async getWafCorroborationSources(): Promise<WafCorroborationSources> {
    const response = await this.client.get('/agent/waf-corroboration/sources');
    return response.data;
  }

  async corroborateSessionWaf(sessionId: string, body: WafCorroborationRequest): Promise<{ summary: WafCorroborationSummary; rows: WafCorroborationRow[] }> {
    const response = await this.client.post(`/agent/sessions/${encodeURIComponent(sessionId)}/waf-corroboration`, body);
    return response.data;
  }

  async corroborateSessionWafCsv(sessionId: string, body: WafCorroborationRequest): Promise<Blob> {
    const response = await this.client.post(`/agent/sessions/${encodeURIComponent(sessionId)}/waf-corroboration`, body, {
      params: { format: 'csv' }, responseType: 'blob',
    });
    return response.data as Blob;
  }

  async getSandboxHealth(): Promise<SandboxHealth> {
    const response = await this.client.get('/admin/sandbox/health');
    return response.data;
  }

  async runSandboxSelftest(): Promise<SandboxSelftestResult> {
    const response = await this.client.post('/admin/sandbox/selftest');
    return response.data;
  }

  async exportEgressGuard(params: { session_id?: string; format: 'json' | 'nft' | 'ipset';
    source_cidr?: string; mode?: 'enforce' | 'log'; extra_hosts?: string }): Promise<string> {
    const response = await this.client.get('/admin/sandbox/egress-guard', {
      params, responseType: 'text', transformResponse: (data) => data,
    });
    return response.data as string;
  }

  async listMcpContainerProfiles(): Promise<McpContainerProfile[]> {
    const response = await this.client.get('/admin/sandbox/mcp-profiles');
    return response.data.profiles;
  }

  async createMcpContainerProfile(body: McpContainerProfileInput): Promise<McpContainerProfile> {
    const response = await this.client.post('/admin/sandbox/mcp-profiles', body);
    return response.data;
  }

  async updateMcpContainerProfile(id: number, body: McpContainerProfileInput): Promise<McpContainerProfile> {
    const response = await this.client.put(`/admin/sandbox/mcp-profiles/${id}`, body);
    return response.data;
  }

  async deleteMcpContainerProfile(id: number): Promise<void> {
    await this.client.delete(`/admin/sandbox/mcp-profiles/${id}`);
  }

  // Registered MCP servers
  async listMcpServers(): Promise<McpServerRegistration[]> {
    const response = await this.client.get('/mcp/servers');
    return response.data;
  }

  async createMcpServer(body: McpServerInput): Promise<McpServerRegistration> {
    const response = await this.client.post('/mcp/servers', body);
    return response.data;
  }

  async updateMcpServer(id: number, body: McpServerInput): Promise<McpServerRegistration> {
    const response = await this.client.put(`/mcp/servers/${id}`, body);
    return response.data;
  }

  async deleteMcpServer(id: number): Promise<void> {
    await this.client.delete(`/mcp/servers/${id}`);
  }

  async refreshMcpServer(id: number): Promise<McpServerRegistration> {
    const response = await this.client.post(`/mcp/servers/${id}/refresh`);
    return response.data;
  }

  // Org skill library, usage and gaps (parity P25/P26)
  async getSkillLibrary(): Promise<SkillLibrary> {
    const response = await this.client.get('/agent/skill-library');
    return response.data;
  }

  async getSkillAgents(): Promise<AgentRoleInfo[]> {
    const response = await this.client.get('/agent/skill-library/agents');
    return response.data;
  }

  async getOrgSkill(id: number): Promise<OrgSkill> {
    const response = await this.client.get(`/agent/skill-library/${id}`);
    return response.data;
  }

  async getBundledSkill(name: string): Promise<{ name: string; description: string; body: string; files: Record<string, string> }> {
    const response = await this.client.get(`/agent/skill-library/bundled/${encodeURIComponent(name)}`);
    return response.data;
  }

  async createOrgSkill(body: OrgSkillInput): Promise<OrgSkill> {
    const response = await this.client.post('/agent/skill-library', body);
    return response.data;
  }

  async updateOrgSkill(id: number, body: OrgSkillInput): Promise<OrgSkill> {
    const response = await this.client.put(`/agent/skill-library/${id}`, body);
    return response.data;
  }

  async deleteOrgSkill(id: number): Promise<void> {
    await this.client.delete(`/agent/skill-library/${id}`);
  }

  async importOrgSkill(file: File, replace = false): Promise<OrgSkill> {
    const form = new FormData();
    form.append('file', file);
    const response = await this.client.post('/agent/skill-library/import', form, {
      params: replace ? { replace: true } : undefined,
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  }

  async exportSkill(target: { id?: number; bundled?: string }): Promise<Blob> {
    const url = target.id != null
      ? `/agent/skill-library/${target.id}/export`
      : `/agent/skill-library/bundled/${encodeURIComponent(target.bundled || '')}/export`;
    const response = await this.client.get(url, { responseType: 'blob' });
    return response.data as Blob;
  }

  async getSkillUsage(days = 30): Promise<{ days: number; skills: SkillUsageRow[] }> {
    const response = await this.client.get('/agent/skill-library/usage', { params: { days } });
    return response.data;
  }

  async getSkillGaps(days = 30): Promise<{ days: number; gaps: SkillUsageRow[] }> {
    const response = await this.client.get('/agent/skill-library/gaps', { params: { days } });
    return response.data;
  }

  // Custom tools and tool catalog (parity P23/P24)
  async listCustomTools(): Promise<CustomTool[]> {
    const response = await this.client.get('/agent/custom-tools');
    return response.data;
  }

  async createCustomTool(body: CustomToolInput): Promise<CustomTool> {
    const response = await this.client.post('/agent/custom-tools', body);
    return response.data;
  }

  async updateCustomTool(id: number, body: CustomToolInput): Promise<CustomTool> {
    const response = await this.client.put(`/agent/custom-tools/${id}`, body);
    return response.data;
  }

  async deleteCustomTool(id: number): Promise<void> {
    await this.client.delete(`/agent/custom-tools/${id}`);
  }

  async testCustomTool(id: number, target: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const response = await this.client.post(`/agent/custom-tools/${id}/test`, { target, params }, { timeout: 120000 });
    return response.data;
  }

  async getToolCatalog(): Promise<ToolCatalog> {
    const response = await this.client.get('/agent/tool-catalog');
    return response.data;
  }

  async setToolPolicy(tool: string, decision: 'auto' | 'confirm' | 'deny' | null): Promise<{ tool: string; decision: string | null }> {
    const response = await this.client.put('/agent/tool-catalog/policy', { tool, decision });
    return response.data;
  }

  // Prompt editor (parity P33)
  async listPrompts(): Promise<{ enabled: boolean; variables: Record<string, string>; roles: PromptRole[] }> {
    const response = await this.client.get('/agent/prompts');
    return response.data;
  }

  async getPrompt(role: string): Promise<PromptDetail> {
    const response = await this.client.get(`/agent/prompts/${encodeURIComponent(role)}`);
    return response.data;
  }

  async savePrompt(role: string, mode: 'replace' | 'append', text: string): Promise<{ role: string; override: PromptOverride }> {
    const response = await this.client.put(`/agent/prompts/${encodeURIComponent(role)}`, { mode, text });
    return response.data;
  }

  async resetPrompt(role: string): Promise<void> {
    await this.client.delete(`/agent/prompts/${encodeURIComponent(role)}`);
  }

  async previewPrompt(role: string, mode: 'replace' | 'append', text: string, variables: Record<string, string> = {}): Promise<{ effective: string; chars: number }> {
    const response = await this.client.post('/agent/prompts/preview', { role, mode, text, variables });
    return response.data;
  }

  // Agent definitions and versions (f5: P33, E21)
  async listAgentDefinitions(): Promise<{ enabled: boolean; agents: AgentDefinitionSummary[] }> {
    const response = await this.client.get('/agent/definitions');
    return response.data;
  }

  async getAgentDefinitionMeta(): Promise<AgentDefinitionMeta> {
    const response = await this.client.get('/agent/definitions/meta');
    return response.data;
  }

  async getAgentDefinition(key: string): Promise<AgentDefinitionView> {
    const response = await this.client.get(`/agent/definitions/${encodeURIComponent(key)}`);
    return response.data;
  }

  async createAgentDefinition(payload: AgentDefinitionPayload & { key: string }): Promise<AgentDefinitionView> {
    const response = await this.client.post('/agent/definitions', payload);
    return response.data;
  }

  async saveAgentDefinition(key: string, payload: AgentDefinitionPayload): Promise<AgentDefinitionView> {
    const response = await this.client.put(`/agent/definitions/${encodeURIComponent(key)}`, payload);
    return response.data;
  }

  async deleteAgentDefinition(key: string, baseVersion?: number): Promise<void> {
    await this.client.delete(`/agent/definitions/${encodeURIComponent(key)}`, {
      params: baseVersion === undefined ? undefined : { base_version: baseVersion },
    });
  }

  async listAgentDefinitionVersions(key: string): Promise<{ key: string; versions: AgentDefinitionVersion[] }> {
    const response = await this.client.get(`/agent/definitions/${encodeURIComponent(key)}/versions`);
    return response.data;
  }

  async diffAgentDefinition(key: string, fromVersion: number, toVersion?: number): Promise<{ diff: string; from_version: number; to_version: number }> {
    const response = await this.client.get(`/agent/definitions/${encodeURIComponent(key)}/diff`, {
      params: { from_version: fromVersion, ...(toVersion ? { to_version: toVersion } : {}) },
    });
    return response.data;
  }

  async restoreAgentDefinition(key: string, version: number): Promise<AgentDefinitionView> {
    const response = await this.client.post(`/agent/definitions/${encodeURIComponent(key)}/versions/${version}/restore`);
    return response.data;
  }

  // Tool catalog overrides (f5: P24)
  async listToolOverrides(): Promise<{ enabled: boolean; overrides: ToolOverride[]; agents: string[]; max_description: number }> {
    const response = await this.client.get('/agent/tool-overrides');
    return response.data;
  }

  async getToolOverride(tool: string): Promise<{ tool: string; override: ToolOverride | null; schema: Record<string, { type: string; required: boolean }> | null; default_doc: string }> {
    const response = await this.client.get(`/agent/tool-overrides/${encodeURIComponent(tool)}`);
    return response.data;
  }

  async saveToolOverride(tool: string, payload: { description: string | null; defaults: Record<string, unknown>; disabled: boolean; agents: string[] | null }): Promise<ToolOverride> {
    const response = await this.client.put(`/agent/tool-overrides/${encodeURIComponent(tool)}`, payload);
    return response.data;
  }

  async resetToolOverride(tool: string): Promise<void> {
    await this.client.delete(`/agent/tool-overrides/${encodeURIComponent(tool)}`);
  }

  // Reporter agent (f5)
  async getReporterSettings(): Promise<{ enabled: boolean; tools: string[] }> {
    const response = await this.client.get('/agent/reporter/settings');
    return response.data;
  }

  async setReporterSettings(enabled: boolean): Promise<{ enabled: boolean }> {
    const response = await this.client.put('/agent/reporter/settings', { enabled });
    return response.data;
  }

  async getReportDraft(findingId: number): Promise<{ finding_id: number; report_draft: ReportDraft | null }> {
    const response = await this.client.get(`/vulnerabilities/${findingId}/report-draft`);
    return response.data;
  }

  async writeReportDraft(findingId: number): Promise<{ finding_id: number; report_draft: ReportDraft }> {
    const response = await this.client.post(`/vulnerabilities/${findingId}/report-draft`);
    return response.data;
  }

  async updateReportDraft(findingId: number, payload: { markdown?: string; status?: ReportDraft['status']; acknowledge_evidence?: boolean }): Promise<{ finding_id: number; report_draft: ReportDraft }> {
    const response = await this.client.put(`/vulnerabilities/${findingId}/report-draft`, payload);
    return response.data;
  }

  // Custom assistants (f5, AGENT_CUSTOM_ASSISTANTS)
  async getAssistantPolicy(): Promise<{ tools: string[]; skills: string[]; catalog: string[] }> {
    const response = await this.client.get('/agent/assistants/policy');
    return response.data;
  }

  async setAssistantPolicy(tools: string[], skills: string[]): Promise<{ tools: string[]; skills: string[] }> {
    const response = await this.client.put('/agent/assistants/policy', { tools, skills });
    return response.data;
  }

  async listAssistants(): Promise<CustomAssistant[]> {
    const response = await this.client.get('/agent/assistants');
    return response.data;
  }

  async saveAssistant(payload: { name: string; description: string; prompt: string; tools: string[]; skills: string[] }, id?: number): Promise<CustomAssistant> {
    const response = id
      ? await this.client.put(`/agent/assistants/${id}`, payload)
      : await this.client.post('/agent/assistants', payload);
    return response.data;
  }

  async deleteAssistant(id: number): Promise<void> {
    await this.client.delete(`/agent/assistants/${id}`);
  }

  async grantAssistantStartRun(id: number, startRun: boolean): Promise<CustomAssistant> {
    const response = await this.client.put(`/agent/assistants/${id}/grant`, { start_run: startRun });
    return response.data;
  }

  async listAssistantChats(id: number): Promise<{ id: number; title: string; updated_at: string | null }[]> {
    const response = await this.client.get(`/agent/assistants/${id}/chats`);
    return response.data;
  }

  async getAssistantChat(id: number, chatId: number): Promise<AssistantChat> {
    const response = await this.client.get(`/agent/assistants/${id}/chats/${chatId}`);
    return response.data;
  }

  async sendAssistantMessage(id: number, message: string, chatId?: number): Promise<{ chat: AssistantChat; new: AssistantChatMessage[] }> {
    const response = await this.client.post(`/agent/assistants/${id}/chat`, { message, chat_id: chatId ?? null });
    return response.data;
  }

  // Session workspace, uploads, mentions (parity P28/P29/P30)
  async getWorkspace(sessionId: string): Promise<WorkspaceListing> {
    const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/workspace`);
    return response.data;
  }

  async previewWorkspaceFile(sessionId: string, path: string): Promise<WorkspacePreview> {
    const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/workspace/file`, { params: { path } });
    return response.data;
  }

  async downloadWorkspaceFile(sessionId: string, path: string): Promise<Blob> {
    const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/workspace/download`, {
      params: { path }, responseType: 'blob',
    });
    return response.data as Blob;
  }

  /** f7: create or replace a text file (uploads or artifacts/); analyst; audited. */
  async writeWorkspaceFile(sessionId: string, path: string, content: string,
    opts: { overwrite?: boolean; expected_sha256?: string } = {}) {
    const response = await this.client.put(`/agent/sessions/${encodeURIComponent(sessionId)}/workspace/file`, {
      path, content, ...opts,
    });
    return response.data as { path: string; size: number; sha256: string; created: boolean; preview: WorkspaceEntry['preview'] };
  }

  async deleteWorkspaceFile(sessionId: string, path: string): Promise<void> {
    await this.client.delete(`/agent/sessions/${encodeURIComponent(sessionId)}/workspace/file`, { params: { path } });
  }

  async searchMentions(q: string): Promise<MentionResult[]> {
    const response = await this.client.get('/agent/mentions', { params: { q } });
    return response.data.results;
  }

  // Assets
  async getAssets(params?: { 
    organization_id?: number; 
    skip?: number; 
    limit?: number; 
    search?: string;
    asset_type?: string;
    status?: string;
    is_live?: boolean;
    active_only?: boolean;
    in_scope?: boolean;
    has_open_ports?: boolean;
    has_risky_ports?: boolean;
    include_cidr?: boolean;
    collapse_related_ips?: boolean;
    has_geo?: boolean;
    /** Asset query language filter (P53), ANDed with the other filters. */
    dsl?: string;
  }) {
    const response = await this.client.get('/assets/', { params });
    return response.data;
  }

  async getAsset(id: number) {
    const response = await this.client.get(`/assets/${id}`);
    return response.data;
  }

  async downloadAssetOpenapi(assetId: number) {
    const response = await this.client.get(`/assets/${assetId}/openapi.yaml`, {
      responseType: 'blob',
    });
    return response.data as Blob;
  }

  async getAssetAppGraph(assetId: number) {
    const response = await this.client.get(`/assets/${assetId}/app-graph`);
    return response.data;
  }

  async getAssetApiSpec(assetId: number, index: number = 0) {
    const response = await this.client.get(`/assets/${assetId}/api-specs/${index}`);
    return response.data;
  }

  async updateAsset(id: number, data: { 
    in_scope?: boolean; 
    is_monitored?: boolean;
    criticality?: string;
    tags?: string[];
    description?: string;
  }) {
    const response = await this.client.put(`/assets/${id}`, data);
    return response.data;
  }

  async getAssetsByOrganization(orgId: number) {
    const response = await this.client.get(`/organizations/${orgId}/assets`);
    return response.data;
  }

  async getAssetsSummary(organizationId?: number, groupBy?: string) {
    const response = await this.client.get('/assets/stats/summary', {
      params: {
        ...(organizationId ? { organization_id: organizationId } : {}),
        ...(groupBy ? { group_by: groupBy } : {}),
      },
    });
    return response.data;
  }

  /** Lean geo payload for the dashboard world map (not full asset documents). */
  async getGeoAssets(params?: {
    organization_id?: number;
    skip?: number;
    limit?: number;
  }) {
    const response = await this.client.get('/assets/geo', { params });
    return response.data;
  }

  // Findings (Vulnerabilities)
  async getFindings(params?: { 
    organization_id?: number; 
    asset_id?: number;
    severity?: string;
    /** OPES priority category — preferred over scanner severity for triage filters */
    opes_category?: string;
    detected_by?: string;
    skip?: number; 
    limit?: number;
  }) {
    const response = await this.client.get('/vulnerabilities/', { params });
    return response.data;
  }

  /** Server-side export of every finding matching the list filters (org-scoped, capped). */
  async exportFindings(params: {
    format: 'csv' | 'json';
    opes_category?: string;
    severity?: string;
    status?: string;
    detected_by?: string;
    q?: string;
    kev?: boolean;
    exclude_triaged?: boolean;
    include_out_of_scope?: boolean;
  }): Promise<{ blob: Blob; filename: string; total: number; truncated: boolean }> {
    const clean = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== '' && v !== false));
    let response;
    try {
      response = await this.client.get('/vulnerabilities/export', { params: clean, responseType: 'blob', timeout: 300000 });
    } catch (err) {
      // A blob response hides the JSON error body; parse it for getApiErrorMessage.
      const res = (err as { response?: { data?: unknown } }).response;
      if (res && typeof Blob !== 'undefined' && res.data instanceof Blob) {
        try { res.data = JSON.parse(await res.data.text()); } catch { /* keep the blob */ }
      }
      throw err;
    }
    const disposition = String(response.headers['content-disposition'] || '');
    const match = /filename="([^"]+)"/.exec(disposition);
    return {
      blob: response.data as Blob,
      filename: match ? match[1] : `findings.${params.format}`,
      total: Number(response.headers['x-export-total'] || 0),
      truncated: response.headers['x-export-truncated'] === 'true',
    };
  }

  async getFindingsSummary(params?: {
    organizationId?: number;
    groupBy?: string;
    includeOutOfScope?: boolean;
  }) {
    const response = await this.client.get('/vulnerabilities/stats/summary', {
      params: {
        ...(params?.organizationId ? { organization_id: params.organizationId } : {}),
        ...(params?.groupBy ? { group_by: params.groupBy } : {}),
        ...(params?.includeOutOfScope ? { include_out_of_scope: true } : {}),
      },
    });
    return response.data;
  }

  // Legacy aliases for backwards compatibility
  async getVulnerabilities(params?: { 
    organization_id?: number; 
    asset_id?: number;
    severity?: string;
    opes_category?: string;
    skip?: number; 
    limit?: number;
  }) {
    return this.getFindings(params);
  }

  async getVulnerabilitiesSummary(organizationId?: number, groupBy?: string) {
    return this.getFindingsSummary({ organizationId, groupBy });
  }

  async getVulnerabilitiesForAsset(assetId: number, params?: { skip?: number; limit?: number }) {
    const response = await this.client.get('/vulnerabilities/', {
      params: { asset_id: assetId, ...params }
    });
    return response.data;
  }

  async getRemediationEfficiency(days: number = 30) {
    const response = await this.client.get('/vulnerabilities/stats/remediation-efficiency', {
      params: { days }
    });
    return response.data;
  }

  async getVulnerabilityExposure() {
    const response = await this.client.get('/vulnerabilities/stats/exposure');
    return response.data;
  }

  /** Current external posture score for the caller's organization. */
  async getPostureGrade(organizationId?: number) {
    const response = await this.client.get('/posture/grade', {
      params: organizationId ? { organization_id: organizationId } : undefined,
    });
    return response.data;
  }

  async getPrioritizationFunnel(params?: { organizationId?: number; includeOutOfScope?: boolean }) {
    const response = await this.client.get('/vulnerabilities/stats/prioritization-funnel', {
      params: {
        ...(params?.organizationId ? { organization_id: params.organizationId } : {}),
        ...(params?.includeOutOfScope ? { include_out_of_scope: true } : {}),
      },
    });
    return response.data;
  }

  async getVulnerability(vulnId: number) {
    const response = await this.client.get(`/vulnerabilities/${vulnId}`);
    return response.data;
  }

  // ── Evidence bound to findings (P3) ─────────────────────────────────
  async getFindingEvidence(vulnId: number): Promise<FindingEvidenceView> {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/evidence`);
    return response.data;
  }

  async listSessionEvidence(vulnId: number, sessionId: string, limit = 100): Promise<{ session_id: string; records: SessionEvidenceRecord[] }> {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/evidence/session-records`, {
      params: { session_id: sessionId, limit },
    });
    return response.data;
  }

  async bindFindingEvidence(vulnId: number, body: {
    session_id: string;
    refs: Array<{ evidence_id: string; role: string; note?: string; indicator?: string }>;
    force_reason?: string;
  }): Promise<FindingEvidenceView> {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/evidence/bindings`, body);
    return response.data;
  }

  async editFindingEvidence(vulnId: number, snapshotSha256: string, body: {
    role?: string; note?: string; indicator?: string; force_reason?: string;
  }): Promise<FindingEvidenceView> {
    const response = await this.client.patch(`/vulnerabilities/${vulnId}/evidence/bindings/${snapshotSha256}`, body);
    return response.data;
  }

  async unbindFindingEvidence(vulnId: number, snapshotSha256: string, reason: string): Promise<FindingEvidenceView> {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/evidence/bindings/${snapshotSha256}/unbind`, { reason });
    return response.data;
  }

  async reorderFindingEvidence(vulnId: number, order: string[]): Promise<FindingEvidenceView> {
    const response = await this.client.put(`/vulnerabilities/${vulnId}/evidence/order`, { order });
    return response.data;
  }

  async downloadFindingEvidenceBundle(vulnId: number): Promise<Blob> {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/evidence-bundle`, { responseType: 'blob' });
    return response.data as Blob;
  }

  async downloadFindingsEvidenceBundle(ids: number[]): Promise<{ blob: Blob; sha256?: string; skipped: number }> {
    const response = await this.client.post('/vulnerabilities/evidence-bundle', { ids }, { responseType: 'blob' });
    return {
      blob: response.data as Blob,
      sha256: response.headers?.['x-bundle-sha256'],
      skipped: Number(response.headers?.['x-evidence-skipped'] || 0),
    };
  }

  async setFindingReportState(vulnId: number, reportState: string, note = ''): Promise<{ finding_id: number; report_state: string }> {
    const response = await this.client.put(`/vulnerabilities/${vulnId}/report-state`, { report_state: reportState, note });
    return response.data;
  }

  /** P56: run a pre-submission review of a finding's report draft. No submission occurs. */
  async runReportReview(vulnId: number, body: ReportReviewInput): Promise<ReportReviewResponse> {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/report-review`, body, { timeout: 180000 });
    return response.data;
  }

  async getReportReview(vulnId: number): Promise<{ finding_id: number; report_review: StoredReportReview | null }> {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/report-review`);
    return response.data;
  }

  async updateVulnerability(vulnId: number, data: {
    status?: string;
    assigned_to?: string;
    remediation?: string;
    remediation_deadline?: string;
  }) {
    const response = await this.client.put(`/vulnerabilities/${vulnId}`, data);
    return response.data;
  }

  async createVulnerability(data: {
    title: string;
    severity: string;
    asset_id: number;
    description?: string;
    cvss_score?: number;
    cvss_vector?: string;
    cve_id?: string;
    cwe_id?: string;
    references?: string[];
    detected_by?: string;
    evidence?: string;
    proof_of_concept?: string;
    remediation?: string;
    tags?: string[];
    metadata?: Record<string, any>;
    is_manual?: boolean;
    impact?: string;
    affected_component?: string;
    steps_to_reproduce?: string;
  }) {
    const response = await this.client.post('/vulnerabilities/', data);
    return response.data;
  }

  async deleteVulnerability(vulnId: number) {
    const response = await this.client.delete(`/vulnerabilities/${vulnId}`);
    return response.data;
  }

  async bulkUpdateVulnerabilities(data: {
    vulnerability_ids: number[];
    status?: string;
    assigned_to?: string;
    remediation_deadline?: string;
    /** f4a: disclosure/bounty state for every selected finding. */
    report_state?: string;
    report_note?: string;
  }) {
    const response = await this.client.post('/vulnerabilities/bulk-update', data);
    return response.data;
  }

  // Finding validation (native detector / steps replay on scanner)
  async validateFinding(vulnId: number) {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/validate`);
    return response.data;
  }

  async askLeo(vulnId: number) {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/risk-assessment/ask`);
    return response.data;
  }

  async writeRiskAssessment(vulnId: number, assessment: Record<string, unknown>) {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/risk-assessment`, {
      assessment,
    });
    return response.data;
  }

  async getRiskFactors(vulnId: number) {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/risk-factors`);
    return response.data;
  }

  async saveRiskFactors(
    vulnId: number,
    payload: {
      factors: Record<string, { score: number; note?: string } | null>;
      exploit_realism?: { tier: string | null; note?: string };
    },
  ) {
    const response = await this.client.put(`/vulnerabilities/${vulnId}/risk-factors`, payload);
    return response.data;
  }

  async proposeRiskFactors(vulnId: number) {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/risk-factors/propose`);
    return response.data;
  }

  async runSeverityEvaluation(payload: { only_missing?: boolean; include_closed?: boolean } = {}) {
    const response = await this.client.post('/vulnerabilities/severity-evaluation/run', payload);
    return response.data as { queued: number };
  }

  async runSeverityAgentBatch(limit = 50) {
    const response = await this.client.post('/vulnerabilities/severity-evaluation/propose', { limit });
    return response.data as { queued: number };
  }

  async getSeverityEvaluationSummary() {
    const response = await this.client.get('/vulnerabilities/severity-evaluation/summary');
    return response.data;
  }

  async getSeverityWeights() {
    const response = await this.client.get('/vulnerabilities/severity-evaluation/weights');
    return response.data;
  }

  async setSeverityWeights(weights: Record<string, number | null>) {
    const response = await this.client.put('/vulnerabilities/severity-evaluation/weights', { weights });
    return response.data;
  }

  async listBusinessApps(q?: string, limit = 25) {
    const response = await this.client.get('/business-apps', { params: { q: q || undefined, limit } });
    return response.data;
  }

  async syncBusinessApps() {
    const response = await this.client.post('/business-apps/sync');
    return response.data as { synced: number };
  }

  async linkFindingBusinessApp(vulnId: number, businessAppId: number | null) {
    const response = await this.client.put(`/business-apps/findings/${vulnId}`, { business_app_id: businessAppId });
    return response.data;
  }

  async linkAssetBusinessApp(assetId: number, businessAppId: number | null) {
    const response = await this.client.put(`/business-apps/assets/${assetId}`, { business_app_id: businessAppId });
    return response.data;
  }

  async getValidationResult(vulnId: number) {
    const response = await this.client.get(`/vulnerabilities/${vulnId}/validation`);
    return response.data;
  }

  async createDetectionFeedback(vulnId: number, data: { logic_issue: string; verdict?: string }) {
    const response = await this.client.post(`/vulnerabilities/${vulnId}/detection-feedback`, data);
    return response.data;
  }

  async getDetectionFeedback(params?: { template_id?: string; limit?: number }) {
    const response = await this.client.get('/detection-feedback', { params });
    return response.data;
  }

  // Pattern-based detection suppression
  async getDetectionSuppressions(params?: {
    status?: string;
    template_id?: string;
    include_coverage?: boolean;
    limit?: number;
  }) {
    const response = await this.client.get('/detection-suppression', { params });
    return response.data;
  }

  async evaluateDetectionPatterns() {
    const response = await this.client.post('/detection-suppression/evaluate');
    return response.data;
  }

  async approveDetectionSuppression(suppressionId: number) {
    const response = await this.client.post(`/detection-suppression/${suppressionId}/approve`);
    return response.data;
  }

  async dismissDetectionSuppression(suppressionId: number) {
    const response = await this.client.post(`/detection-suppression/${suppressionId}/dismiss`);
    return response.data;
  }

  async validateSuppressionSample(suppressionId: number, limit?: number) {
    const response = await this.client.post(
      `/detection-suppression/${suppressionId}/validate-sample`,
      null,
      { params: limit ? { limit } : undefined }
    );
    return response.data;
  }

  // Scans
  async getScans(params?: { organization_id?: number; skip?: number; limit?: number }) {
    const response = await this.client.get('/scans/', { params });
    return response.data;
  }

  async getScanQueueStatus() {
    const response = await this.client.get('/scans/queue/status');
    return response.data;
  }

  async getScanProfiles(params?: { organization_id?: number; include_inactive?: boolean }) {
    const response = await this.client.get('/scan-profiles/', { params });
    return response.data as ScanProfile[];
  }

  async createScanProfile(data: ScanProfileCreateInput) {
    const response = await this.client.post('/scan-profiles/', data);
    return response.data as ScanProfile;
  }

  async updateScanProfile(id: number, data: Partial<ScanProfileInput> & { is_active?: boolean }) {
    const response = await this.client.put(`/scan-profiles/${id}`, data);
    return response.data as ScanProfile;
  }

  async deleteScanProfile(id: number) {
    await this.client.delete(`/scan-profiles/${id}`);
  }

  async getScanTypes() {
    const response = await this.client.get('/scans/scan-types');
    return response.data as Record<string, ScanTypeCatalogItem>;
  }

  async getScan(id: number) {
    const response = await this.client.get(`/scans/${id}`);
    return response.data;
  }

  async createScan(data: {
    name: string;
    organization_id: number;
    scan_type: string;
    targets?: string[];
    label_ids?: number[];
    match_all_labels?: boolean;
    profile_id?: number;
    config?: Record<string, any>;
  }) {
    const response = await this.client.post('/scans/', data);
    return response.data;
  }

  async createAdhocScan(data: {
    name: string;
    organization_id: number;
    scan_type: string;
    targets?: string[];
    label_ids?: number[];
    match_all_labels?: boolean;
    use_all_in_scope?: boolean;
    include_netblocks?: boolean;
    profile_id?: number;
    config?: Record<string, any>;
  }) {
    const response = await this.client.post('/scans/adhoc', data);
    return response.data;
  }

  async createScanByLabel(data: {
    name: string;
    organization_id: number;
    scan_type: string;
    label_ids: number[];
    match_all_labels?: boolean;
    config?: Record<string, any>;
  }) {
    const response = await this.client.post('/scans/by-label', data);
    return response.data;
  }

  async cancelScan(id: number) {
    const response = await this.client.post(`/scans/${id}/cancel`);
    return response.data;
  }

  // ---- Nmap scan configuration picker ----
  async getNmapOptions() {
    const response = await this.client.get('/scan-config/nmap/options');
    return response.data as {
      scan_techniques: { value: string; label: string; description: string }[];
      default_scan_technique: string;
      timing_templates: { value: number; label: string; description: string }[];
      nse_catalog: { group: string; scripts: { value: string; label: string; description: string }[] }[];
    };
  }

  async getPortLists(includeInactive = false) {
    const response = await this.client.get('/scan-config/port-lists', {
      params: { include_inactive: includeInactive },
    });
    return response.data as {
      id: number;
      name: string;
      description?: string;
      ports: number[];
      ports_string: string;
      port_count: number;
      is_default: boolean;
      is_active: boolean;
    }[];
  }

  async getNmapProfiles(includeInactive = false) {
    const response = await this.client.get('/scan-config/nmap/profiles', {
      params: { include_inactive: includeInactive },
    });
    return response.data as NmapProfile[];
  }

  async saveNmapProfile(data: { name: string; description?: string; config: NmapProfileConfig }) {
    const response = await this.client.post('/scan-config/nmap/profiles', data);
    return response.data as NmapProfile;
  }

  async deleteNmapProfile(name: string) {
    const response = await this.client.delete(`/scan-config/nmap/profiles/${encodeURIComponent(name)}`);
    return response.data;
  }

  async retryScan(id: number) {
    const response = await this.client.post(`/scans/${id}/retry`);
    return response.data;
  }

  async rescan(id: number) {
    const response = await this.client.post(`/scans/${id}/rescan`);
    return response.data;
  }

  async previewScanByLabels(labelIds: number[], organizationId: number, matchAll: boolean = false) {
    const response = await this.client.get('/scans/labels/preview', {
      params: { label_ids: labelIds, organization_id: organizationId, match_all: matchAll }
    });
    return response.data;
  }

  // Scan Schedules (Continuous Monitoring)
  async getScanSchedules(params?: { organization_id?: number; scan_type?: string; is_enabled?: boolean }) {
    const response = await this.client.get('/scan-schedules/', { params });
    return response.data;
  }

  async getScanSchedulesSummary(organizationId?: number) {
    const response = await this.client.get('/scan-schedules/summary', {
      params: organizationId ? { organization_id: organizationId } : {}
    });
    return response.data;
  }

  async getScanScheduleTypes() {
    const response = await this.client.get('/scan-schedules/scan-types');
    return response.data;
  }

  async createScanSchedule(data: {
    name: string;
    organization_id: number;
    scan_type: string;
    frequency: string;
    targets?: string[];
    label_ids?: number[];
    match_all_labels?: boolean;
    config?: Record<string, any>;
    run_at_hour?: number;
    run_on_day?: number;
    is_enabled?: boolean;
    notify_on_findings?: boolean;
    notification_emails?: string[];
  }) {
    const response = await this.client.post('/scan-schedules/', data);
    return response.data;
  }

  async updateScanSchedule(scheduleId: number, data: Record<string, any>) {
    const response = await this.client.put(`/scan-schedules/${scheduleId}`, data);
    return response.data;
  }

  async deleteScanSchedule(scheduleId: number) {
    const response = await this.client.delete(`/scan-schedules/${scheduleId}`);
    return response.data;
  }

  async toggleScanSchedule(scheduleId: number) {
    const response = await this.client.post(`/scan-schedules/${scheduleId}/toggle`);
    return response.data;
  }

  async triggerScanSchedule(scheduleId: number, overrides?: { override_targets?: string[]; override_config?: Record<string, any> }) {
    const response = await this.client.post(`/scan-schedules/${scheduleId}/trigger`, overrides || {});
    return response.data;
  }

  async getScanScheduleHistory(scheduleId: number, limit: number = 20) {
    const response = await this.client.get(`/scan-schedules/${scheduleId}/history`, {
      params: { limit }
    });
    return response.data;
  }

  // Tools Status
  async getToolsStatus() {
    const response = await this.client.get('/tools/status');
    return response.data;
  }

  async getToolStatus(toolId: string) {
    const response = await this.client.get(`/tools/${toolId}`);
    return response.data;
  }

  async testTool(toolId: string, target: string = 'example.com') {
    const response = await this.client.post(`/tools/${toolId}/test`, null, {
      params: { target }
    });
    return response.data;
  }

  // Discovery
  async runDiscovery(organizationId: number, domain: string) {
    const response = await this.client.post('/discovery/run', {
      organization_id: organizationId,
      domain,
    });
    return response.data;
  }

  // Geo-location enrichment
  async enrichAssetsGeolocation(options?: {
    organizationId?: number;
    limit?: number;
    provider?: 'ip-api' | 'ipinfo' | 'whoisxml';
    whoisxmlApiKey?: string;
    force?: boolean;
    includeHostedDomains?: boolean;
  }) {
    const params: any = { limit: options?.limit || 50 };
    if (options?.organizationId) params.organization_id = options.organizationId;
    if (options?.provider) params.provider = options.provider;
    if (options?.whoisxmlApiKey) params.whoisxml_api_key = options.whoisxmlApiKey;
    if (options?.force) params.force = true;
    if (options?.includeHostedDomains) params.include_hosted_domains = true;
    const response = await this.client.post('/assets/enrich-geolocation', null, { params });
    return response.data;
  }

  async enrichAssetGeolocation(assetId: number, options?: {
    provider?: 'ip-api' | 'ipinfo' | 'whoisxml';
    whoisxmlApiKey?: string;
    includeHostedDomains?: boolean;
  }) {
    const params: any = {};
    if (options?.provider) params.provider = options.provider;
    if (options?.whoisxmlApiKey) params.whoisxml_api_key = options.whoisxmlApiKey;
    if (options?.includeHostedDomains) params.include_hosted_domains = true;
    const response = await this.client.post(`/assets/${assetId}/enrich-geolocation`, null, { params });
    return response.data;
  }

  async getGeoStats(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/assets/geo-stats', { params });
    return response.data;
  }

  // Screenshots
  async getScreenshots(params?: { organization_id?: number; asset_id?: number; skip?: number; limit?: number }) {
    const response = await this.client.get('/screenshots/', { params });
    return response.data;
  }

  async getAssetScreenshots(assetId: number) {
    const response = await this.client.get(`/screenshots/asset/${assetId}`);
    return response.data;
  }

  getScreenshotImageUrl(screenshotId: number): string {
    const token = this.getToken();
    // Use same origin - nginx proxies /api/ to backend
    let apiUrl = 'http://localhost:8000';
    if (typeof window !== 'undefined') {
      apiUrl = window.location.origin;
    }
    return `${apiUrl}/api/v1/screenshots/image/${screenshotId}?token=${token}`;
  }

  async captureScreenshot(assetId: number) {
    const response = await this.client.post(`/screenshots/capture/asset/${assetId}`);
    return response.data;
  }

  async getScreenshotStatus() {
    const response = await this.client.get('/screenshots/status');
    return response.data;
  }

  async getScreenshotSchedules() {
    const response = await this.client.get('/screenshots/schedules');
    return response.data;
  }

  // Nuclei
  async getNucleiFindings(params?: { organization_id?: number; severity?: string; skip?: number; limit?: number }) {
    const response = await this.client.get('/nuclei/findings', { params });
    return response.data;
  }

  async runNucleiScan(data: { organization_id: number; targets: string[]; severity?: string[] }) {
    const response = await this.client.post('/nuclei/scan', data);
    return response.data;
  }

  // External Discovery
  async getExternalDiscoveryServices(organizationId: number) {
    const response = await this.client.get('/external-discovery/services', {
      params: { organization_id: organizationId }
    });
    return response.data;
  }

  async runExternalDiscovery(data: { 
    organization_id: number; 
    domain: string; 
    include_paid_sources?: boolean;
    include_free_sources?: boolean;
    organization_names?: string[];
    registration_emails?: string[];
    create_assets?: boolean;
    skip_existing?: boolean;
    enumerate_discovered_domains?: boolean;
    max_domains_to_enumerate?: number;
    // Common Crawl comprehensive search options
    commoncrawl_org_name?: string;
    commoncrawl_keywords?: string[];
    // SNI IP Ranges - Cloud Asset Discovery
    include_sni_discovery?: boolean;
    sni_keywords?: string[];
    // Technology fingerprinting options
    run_technology_scan?: boolean;
    max_technology_scan?: number;
    // Screenshot capture options
    run_screenshots?: boolean;
    max_screenshots?: number;
    screenshot_timeout?: number;
  }) {
    // Discovery can take a long time with multiple sources (Common Crawl, SNI, etc.)
    // Use a 5-minute timeout for this operation
    const response = await this.client.post('/external-discovery/run', data, {
      timeout: 300000  // 5 minutes
    });
    return response.data;
  }

  async runSingleSourceDiscovery(data: {
    organization_id: number;
    domain: string;
    source: string;
    create_assets?: boolean;
  }) {
    const response = await this.client.post('/external-discovery/run/source', data);
    return response.data;
  }

  // Read-only preview of what reverse-NS/MX/WHOIS discovery would pivot on.
  // Spends no purchase credits (reverse-WHOIS uses free preview mode).
  async getReversePivots(organizationId: number, domain?: string, whoisPreview: boolean = true) {
    const response = await this.client.get(`/external-discovery/reverse-pivots/${organizationId}`, {
      params: { domain: domain || undefined, whois_preview: whoisPreview },
    });
    return response.data;
  }

  // Run reverse-NS/MX discovery on an explicitly-selected set of pivots.
  // This spends provider credits, bounded by the selected hosts.
  async runReverseDiscovery(data: {
    organization_id: number;
    domain?: string;
    nameservers: string[];
    mailservers: string[];
    create_assets?: boolean;
    enumerate_discovered_domains?: boolean;
    max_domains_to_enumerate?: number;
  }) {
    const response = await this.client.post('/external-discovery/run/reverse', data, {
      timeout: 300000,  // reverse lookups can page through many results
    });
    return response.data;
  }

  async getApiConfigs(organizationId: number) {
    const response = await this.client.get(`/external-discovery/configs/${organizationId}`);
    return response.data;
  }

  async saveApiConfig(organizationId: number, data: {
    service_name: string;
    api_key?: string;
    api_user?: string;
    api_secret?: string;
    config?: Record<string, any>;
  }) {
    const response = await this.client.post(`/external-discovery/configs/${organizationId}`, data);
    return response.data;
  }

  async testApiConfig(organizationId: number, serviceName: string) {
    const response = await this.client.post(`/external-discovery/test/${serviceName}`, null, {
      params: { organization_id: organizationId },
    });
    return response.data;
  }

  async enrichDomainsDns(options?: {
    organizationId?: number;
    domainIds?: number[];
    limit?: number;
  }) {
    const params: any = {};
    if (options?.organizationId) params.organization_id = options.organizationId;
    if (options?.limit) params.limit = options.limit;
    
    const body: any = {};
    if (options?.domainIds) body.domain_ids = options.domainIds;
    
    const response = await this.client.post('/external-discovery/enrich-dns', body, { params });
    return response.data;
  }

  async getAssetDnsRecords(assetId: number, refresh: boolean = false) {
    const response = await this.client.get(`/external-discovery/dns/${assetId}`, {
      params: { refresh }
    });
    return response.data;
  }

  async enrichDomainsWhois(options?: {
    organizationId?: number;
    domainIds?: number[];
    expectedRegistrant?: string;
    limit?: number;
  }) {
    const params: any = {};
    if (options?.organizationId) params.organization_id = options.organizationId;
    if (options?.expectedRegistrant) params.expected_registrant = options.expectedRegistrant;
    if (options?.limit) params.limit = options.limit;
    
    const body: any = {};
    if (options?.domainIds) body.domain_ids = options.domainIds;
    
    const response = await this.client.post('/external-discovery/enrich-whois', body, { params });
    return response.data;
  }

  async getAssetWhois(assetId: number, refresh: boolean = false) {
    const response = await this.client.get(`/external-discovery/whois/${assetId}`, {
      params: { refresh }
    });
    return response.data;
  }

  async deleteAsset(assetId: number) {
    await this.client.delete(`/assets/${assetId}`);
  }

  async bulkDeleteAssets(assetIds: number[]) {
    const results = { deleted: 0, failed: 0, errors: [] as string[] };
    for (const id of assetIds) {
      try {
        await this.client.delete(`/assets/${id}`);
        results.deleted++;
      } catch (error: any) {
        results.failed++;
        results.errors.push(`Asset ${id}: ${error?.response?.data?.detail || error.message}`);
      }
    }
    return results;
  }

  // Cascading Scope Management
  async setAssetScopeWithCascade(assetId: number, inScope: boolean, cascadeToSubdomains: boolean = true) {
    const response = await this.client.post(`/assets/${assetId}/set-scope`, null, {
      params: { in_scope: inScope, cascade_to_subdomains: cascadeToSubdomains }
    });
    return response.data;
  }

  async cleanupUnattributedPaas(params: {
    organization_id: number;
    action?: 'preview' | 'out_of_scope' | 'delete';
    confirm?: boolean;
    include_already_out_of_scope?: boolean;
  }) {
    const response = await this.client.post('/assets/cleanup-unattributed-paas', null, {
      params: {
        organization_id: params.organization_id,
        action: params.action ?? 'preview',
        confirm: params.confirm ?? false,
        include_already_out_of_scope: params.include_already_out_of_scope ?? false,
      },
    });
    return response.data as {
      organization_id: number;
      action: string;
      matched: number;
      updated: number;
      deleted: number;
      findings_closed: number;
      attribution_tokens: string[];
      preview: Array<{
        id: number;
        value: string;
        asset_type?: string;
        in_scope?: boolean;
        discovery_source?: string;
        reason: string;
        paas_suffix?: string;
      }>;
    };
  }

  async deleteAssetWithSubdomains(assetId: number, confirm: boolean = false) {
    const response = await this.client.delete(`/assets/${assetId}/with-subdomains`, {
      params: { confirm }
    });
    return response.data;
  }

  async bulkSetScopeWithCascade(assetIds: number[], inScope: boolean, cascadeToSubdomains: boolean = true) {
    const response = await this.client.post('/assets/bulk-set-scope', assetIds, {
      params: { in_scope: inScope, cascade_to_subdomains: cascadeToSubdomains }
    });
    return response.data;
  }

  // VirusTotal lookups
  async lookupVirusTotal(assetId: number) {
    const response = await this.client.post(`/assets/${assetId}/virustotal-lookup`);
    return response.data;
  }

  async bulkLookupVirusTotal(assetIds: number[]) {
    const response = await this.client.post('/assets/bulk-virustotal-lookup', assetIds);
    return response.data;
  }

  // Create Asset (add domain manually)
  async createAsset(data: {
    organization_id: number;
    name: string;
    value: string;
    asset_type?: string;
    in_scope?: boolean;
    discovery_source?: string;
    association_reason?: string;
  }) {
    const response = await this.client.post('/assets/', data);
    return response.data;
  }

  async createAssetsBulk(assets: Array<{
    organization_id: number;
    name: string;
    value: string;
    asset_type?: string;
    in_scope?: boolean;
  }>) {
    const response = await this.client.post('/assets/bulk', assets);
    return response.data;
  }

  // Acquisitions / M&A
  async getAcquisitions(params?: { 
    organization_id?: number; 
    status?: string;
    skip?: number; 
    limit?: number 
  }) {
    const response = await this.client.get('/acquisitions/', { params });
    return response.data;
  }

  async getAcquisitionsSummary(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/acquisitions/summary', { params });
    return response.data;
  }

  async getAcquisition(acquisitionId: number) {
    const response = await this.client.get(`/acquisitions/${acquisitionId}`);
    return response.data;
  }

  async createAcquisition(data: {
    organization_id: number;
    target_name: string;
    target_domain?: string;
    target_domains?: string[];
    target_description?: string;
    target_industry?: string;
    target_country?: string;
    acquisition_type?: string;
    status?: string;
    announced_date?: string;
    closed_date?: string;
    deal_value?: number;
    website_url?: string;
    linkedin_url?: string;
  }) {
    const response = await this.client.post('/acquisitions/', data);
    return response.data;
  }

  async updateAcquisition(acquisitionId: number, data: Record<string, any>) {
    const response = await this.client.put(`/acquisitions/${acquisitionId}`, data);
    return response.data;
  }

  async deleteAcquisition(acquisitionId: number) {
    const response = await this.client.delete(`/acquisitions/${acquisitionId}`);
    return response.data;
  }

  async importAcquisitionsFromTracxn(organizationName: string, organizationId: number = 1, limit: number = 20) {
    const response = await this.client.post('/acquisitions/import-from-tracxn', null, {
      params: { organization_id: organizationId, organization_name: organizationName, limit }
    });
    return response.data;
  }

  async discoverDomainsForAcquisition(acquisitionId: number) {
    const response = await this.client.post(`/acquisitions/${acquisitionId}/discover-domains`);
    return response.data;
  }

  async getAcquisitionAssets(acquisitionId: number) {
    const response = await this.client.get(`/acquisitions/${acquisitionId}/assets`);
    return response.data;
  }

  async addDomainToAcquisition(acquisitionId: number, domain: string) {
    const response = await this.client.post(`/acquisitions/${acquisitionId}/add-domain`, null, {
      params: { domain }
    });
    return response.data;
  }

  // Ports
  async getPorts(params?: { 
    organization_id?: number; 
    asset_id?: number; 
    skip?: number; 
    limit?: number;
    is_risky?: boolean;
    state?: string;
    port?: number;
    service?: string;
  }) {
    const response = await this.client.get('/ports/', { params });
    return response.data;
  }

  async runPortScan(data: { organization_id: number; targets: string[]; ports?: string }) {
    const response = await this.client.post('/ports/scan', data);
    return response.data;
  }

  // Users (Admin)
  async getUsers() {
    const response = await this.client.get('/users');
    return response.data;
  }

  async createUser(data: { email: string; username: string; password: string; full_name: string; role?: string; organization_id?: number | null; must_change_password?: boolean }) {
    const response = await this.client.post('/users', data);
    return response.data;
  }

  async changePassword(currentPassword: string, newPassword: string) {
    const response = await this.client.post('/auth/change-password', {
      current_password: currentPassword,
      new_password: newPassword,
    });
    // Changing the password revokes every earlier token; keep the fresh pair.
    if (response.data?.access_token) {
      this.setToken(response.data.access_token);
      this.setRefreshToken(response.data.refresh_token ?? null);
    }
    return response.data;
  }

  async forcePasswordReset(userId: number) {
    const response = await this.client.post(`/users/${userId}/force-password-reset`);
    return response.data;
  }

  // Wayback URLs
  async getWaybackStatus() {
    const response = await this.client.get('/waybackurls/status');
    return response.data;
  }

  async fetchWaybackUrls(data: {
    domain: string;
    no_subs?: boolean;
    timeout?: number;
  }) {
    const response = await this.client.post('/waybackurls/fetch', data);
    return response.data;
  }

  async fetchWaybackUrlsBatch(data: {
    domains: string[];
    no_subs?: boolean;
    timeout?: number;
    max_concurrent?: number;
  }) {
    const response = await this.client.post('/waybackurls/fetch/batch', data);
    return response.data;
  }

  async fetchWaybackUrlsForOrganization(data: {
    organization_id: number;
    include_subdomains?: boolean;
    timeout_per_domain?: number;
    max_concurrent?: number;
  }) {
    const response = await this.client.post('/waybackurls/fetch/organization', data);
    return response.data;
  }

  // Netblocks / CIDR ranges
  async getNetblocks(params?: { 
    organization_id?: number; 
    is_owned?: boolean; 
    in_scope?: boolean;
    ip_version?: string;
    skip?: number; 
    limit?: number 
  }) {
    const response = await this.client.get('/netblocks/', { params });
    return response.data;
  }

  async getNetblockSummary(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/netblocks/summary', { params });
    return response.data;
  }

  async getNetblock(netblockId: number) {
    const response = await this.client.get(`/netblocks/${netblockId}`);
    return response.data;
  }

  async discoverNetblocks(data: {
    organization_id: number;
    search_terms: string[];
    include_variations?: boolean;
  }) {
    const response = await this.client.post('/netblocks/discover', data);
    return response.data;
  }

  async updateNetblock(netblockId: number, data: {
    is_owned?: boolean;
    in_scope?: boolean;
    description?: string;
    tags?: string[];
  }) {
    const response = await this.client.put(`/netblocks/${netblockId}`, data);
    return response.data;
  }

  async toggleNetblockScope(netblockId: number) {
    const response = await this.client.put(`/netblocks/${netblockId}/toggle-scope`);
    return response.data;
  }

  async toggleNetblockOwnership(netblockId: number) {
    const response = await this.client.put(`/netblocks/${netblockId}/toggle-ownership`);
    return response.data;
  }

  async bulkUpdateNetblockScope(netblockIds: number[], inScope: boolean) {
    const response = await this.client.post('/netblocks/bulk-scope', null, {
      params: { netblock_ids: netblockIds, in_scope: inScope }
    });
    return response.data;
  }

  // Label API methods
  async getLabels(params?: { organization_id?: number; search?: string }) {
    const response = await this.client.get('/labels/', { params });
    return response.data;
  }

  async getLabelColors() {
    const response = await this.client.get('/labels/colors');
    return response.data;
  }

  async getLabel(labelId: number) {
    const response = await this.client.get(`/labels/${labelId}`);
    return response.data;
  }

  async createLabel(data: { name: string; color?: string; description?: string; organization_id: number }) {
    const response = await this.client.post('/labels/', data);
    return response.data;
  }

  async quickCreateLabel(name: string, organizationId: number, color?: string) {
    const response = await this.client.post('/labels/quick-create', null, {
      params: { name, organization_id: organizationId, color }
    });
    return response.data;
  }

  async updateLabel(labelId: number, data: { name?: string; color?: string; description?: string }) {
    const response = await this.client.put(`/labels/${labelId}`, data);
    return response.data;
  }

  async deleteLabel(labelId: number) {
    const response = await this.client.delete(`/labels/${labelId}`);
    return response.data;
  }

  async assignAssetsToLabel(labelId: number, assetIds: number[]) {
    const response = await this.client.post(`/labels/${labelId}/assets`, assetIds);
    return response.data;
  }

  async removeAssetsFromLabel(labelId: number, assetIds: number[]) {
    const response = await this.client.delete(`/labels/${labelId}/assets`, {
      params: { asset_ids: assetIds }
    });
    return response.data;
  }

  async bulkAssignLabels(data: { asset_ids: number[]; add_labels: number[]; remove_labels: number[] }) {
    const response = await this.client.post('/labels/bulk-assign', data);
    return response.data;
  }

  async getLabelsForAsset(assetId: number) {
    const response = await this.client.get(`/labels/by-asset/${assetId}`);
    return response.data;
  }

  async searchAssetsByLabels(labelIds: number[], matchAll: boolean = false, organizationId?: number) {
    const response = await this.client.get('/labels/search-assets', {
      params: { label_ids: labelIds, match_all: matchAll, organization_id: organizationId }
    });
    return response.data;
  }

  // Generic methods for direct API calls
  async get(url: string, params?: any, config?: { timeout?: number; headers?: Record<string, string> }) {
    return this.client.get(url, { params, ...config });
  }

  async post(url: string, data?: any, config?: { params?: any; headers?: Record<string, string> }) {
    return this.client.post(url, data, config);
  }

  async put(url: string, data?: any) {
    return this.client.put(url, data);
  }

  async delete(url: string) {
    return this.client.delete(url);
  }

  // Generic request method for flexible API calls
  async request(url: string, options?: { 
    method?: string; 
    body?: string; 
    params?: any;
    headers?: Record<string, string>;
  }) {
    const method = options?.method?.toUpperCase() || 'GET';
    const config: any = {
      headers: options?.headers || {},
    };
    
    if (options?.params) {
      config.params = options.params;
    }

    let data: any = undefined;
    if (options?.body) {
      try {
        data = JSON.parse(options.body);
      } catch {
        data = options.body;
      }
    }

    switch (method) {
      case 'POST':
        const postRes = await this.client.post(url, data, config);
        return postRes.data;
      case 'PUT':
        const putRes = await this.client.put(url, data, config);
        return putRes.data;
      case 'DELETE':
        const delRes = await this.client.delete(url, config);
        return delRes.data;
      case 'PATCH':
        const patchRes = await this.client.patch(url, data, config);
        return patchRes.data;
      default:
        const getRes = await this.client.get(url, config);
        return getRes.data;
    }
  }

  // ==================== REMEDIATION ====================

  async getRemediationPlaybooks() {
    const response = await this.client.get('/remediation/playbooks');
    return response.data;
  }

  async getRemediationPlaybook(playbookId: string) {
    const response = await this.client.get(`/remediation/playbooks/${playbookId}`);
    return response.data;
  }

  async searchRemediationPlaybooks(query: string) {
    const response = await this.client.get('/remediation/playbooks/search', {
      params: { query }
    });
    return response.data;
  }

  async getRemediationForFinding(findingId: number) {
    const response = await this.client.get(`/remediation/for-finding/${findingId}`);
    return response.data;
  }

  async assignPlaybookToFinding(findingId: number, playbookId: string) {
    const response = await this.client.post(`/remediation/for-finding/${findingId}/assign`, null, {
      params: { playbook_id: playbookId }
    });
    return response.data;
  }

  async getRemediationStats() {
    const response = await this.client.get('/remediation/stats');
    return response.data;
  }

  /** Get CWE (Common Weakness Enumeration) details from MITRE for remediation guidance. */
  async getCweInfo(cweId: string) {
    const response = await this.client.get(`/remediation/cwe/${encodeURIComponent(cweId)}`);
    return response.data;
  }

  // ==================== DELPHI (CISA KEV + FIRST EPSS) ====================

  /** Catalog stats for KEV + EPSS enrichment. */
  async getDelphiStatus() {
    const response = await this.client.get('/delphi/status');
    return response.data;
  }

  /** Force an immediate refresh of the KEV + EPSS feeds. */
  async refreshDelphi() {
    const response = await this.client.post('/delphi/refresh');
    return response.data;
  }

  /** Look up CISA KEV + EPSS signals for a single CVE. */
  async lookupCveDelphi(cveId: string) {
    const response = await this.client.get(`/delphi/lookup/${encodeURIComponent(cveId)}`);
    return response.data;
  }

  /** Enrich a single vulnerability by id. */
  async enrichVulnerabilityDelphi(vulnerabilityId: number) {
    const response = await this.client.post(`/delphi/enrich/${vulnerabilityId}`);
    return response.data;
  }

  /** Batch-enrich every CVE-bearing finding for the caller's org. */
  async batchEnrichDelphi(limit?: number) {
    const response = await this.client.post('/delphi/batch-enrich', null, {
      params: limit ? { limit } : undefined,
    });
    return response.data;
  }

  /** Top N open findings ranked by Delphi exploitation-likelihood (tier → score). */
  async getDelphiPriorities(limit: number = 50, includeResolved: boolean = false) {
    const response = await this.client.get('/delphi/priorities', {
      params: { limit, include_resolved: includeResolved },
    });
    return response.data;
  }

  // ==================== EXCEPTIONS ====================

  async getExceptions(params?: {
    organization_id?: number;
    exception_type?: string;
    status?: string;
    include_expired?: boolean;
    skip?: number;
    limit?: number;
  }) {
    const response = await this.client.get('/exceptions/', { params });
    return response.data;
  }

  async getExceptionStats(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/exceptions/stats', { params });
    return response.data;
  }

  async getException(exceptionId: number) {
    const response = await this.client.get(`/exceptions/${exceptionId}`);
    return response.data;
  }

  async createException(data: {
    title: string;
    exception_type: string;
    justification: string;
    organization_id: number;
    business_impact?: string;
    compensating_controls?: string;
    residual_risk?: string;
    expiration_date?: string;
    review_date?: string;
    finding_ids?: number[];
    tags?: string[];
  }) {
    const response = await this.client.post('/exceptions/', data);
    return response.data;
  }

  async updateException(exceptionId: number, data: {
    title?: string;
    exception_type?: string;
    status?: string;
    justification?: string;
    business_impact?: string;
    compensating_controls?: string;
    residual_risk?: string;
    expiration_date?: string;
    review_date?: string;
    approved_by?: string;
    tags?: string[];
  }) {
    const response = await this.client.put(`/exceptions/${exceptionId}`, data);
    return response.data;
  }

  async deleteException(exceptionId: number, unlinkFindings: boolean = true) {
    const response = await this.client.delete(`/exceptions/${exceptionId}`, {
      params: { unlink_findings: unlinkFindings }
    });
    return response.data;
  }

  async linkFindingsToException(exceptionId: number, findingIds: number[]) {
    const response = await this.client.post(`/exceptions/${exceptionId}/link-findings`, findingIds);
    return response.data;
  }

  async unlinkFindingsFromException(exceptionId: number, findingIds: number[], resetStatus: boolean = true) {
    const response = await this.client.post(`/exceptions/${exceptionId}/unlink-findings`, findingIds, {
      params: { reset_status: resetStatus }
    });
    return response.data;
  }

  // Health check
  async healthCheck() {
    const response = await axios.get(`${API_URL}/health`);
    return response.data;
  }

  // ==================== APPLICATION STRUCTURE ====================

  async getAppStructure(params?: {
    organization_id?: number;
    item_type?: string;
    search?: string;
    limit?: number;
  }) {
    const response = await this.client.get('/app-structure/', { params });
    return response.data;
  }

  async getAppStructureSummary(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/app-structure/summary', { params });
    return response.data;
  }

  async getAppStructureByDomain(domain: string, organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get(`/app-structure/by-domain/${domain}`, { params });
    return response.data;
  }

  async getAppStructureScans(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/app-structure/scans', { params });
    return response.data;
  }

  async getAppStructureByAsset(assetId: number) {
    const response = await this.client.get(`/app-structure/by-asset/${assetId}`);
    return response.data;
  }

  async getSitemapEntryDetail(assetId: number, entryId: number) {
    const response = await this.client.get(`/app-structure/by-asset/${assetId}/entries/${entryId}`);
    return response.data;
  }

  async getSitemapEvidence(evidenceId: number) {
    const response = await this.client.get(`/app-structure/evidence/${evidenceId}`);
    return response.data;
  }

  async importSitemapEvidence(body: { capture: unknown; asset_id?: number; page_url?: string }) {
    const response = await this.client.post('/app-structure/evidence/import', body);
    return response.data;
  }

  // ==================== GRAPH (Neo4j) ====================

  async getGraphStatus() {
    const response = await this.client.get('/graph/status');
    return response.data;
  }

  async syncGraph(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.post('/graph/sync', null, { params });
    return response.data;
  }

  async getAssetRelationships(assetId: number, depth: number = 2, organizationId?: number) {
    const response = await this.client.get(`/graph/asset/${assetId}/relationships`, {
      params: { depth, organization_id: organizationId }
    });
    return response.data;
  }

  async getAttackPaths(params: {
    source_id?: number;
    target_id?: number;
    organization_id?: number;
    max_paths?: number;
  }) {
    const response = await this.client.get('/graph/attack-paths', { params });
    return response.data;
  }

  /** Org-scoped entity attack graph for an agent session (any member of the org). */
  async getAttackSessionGraph(sessionId: string, organizationId?: number) {
    const response = await this.client.get(`/attacks/sessions/${encodeURIComponent(sessionId)}/graph`, {
      params: organizationId ? { organization_id: organizationId } : undefined,
    });
    return response.data;
  }

  async getAttackWorkspace(organizationId?: number) {
    const response = await this.client.get('/attacks/workspace', {
      params: organizationId ? { organization_id: organizationId } : undefined,
    });
    return response.data;
  }

  async getDiscoveryTree(assetId: number, organizationId?: number) {
    const params: any = { asset_id: assetId };
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/graph/discovery-tree', { params });
    return response.data;
  }

  async getDiscoverySources(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/graph/discovery-sources', { params });
    return response.data;
  }

  async getSharedInfrastructure(ip: string, organizationId?: number) {
    const params: any = { ip };
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/graph/shared-infrastructure', { params });
    return response.data;
  }

  async getAssetsByTechnology(params?: { organization_id?: number; category?: string }, useFallback?: boolean) {
    try {
      // Try Neo4j first if not explicitly requesting fallback
      if (!useFallback) {
        const response = await this.client.get('/graph/group-by-technology', { params });
        return response.data;
      }
    } catch (error) {
      // Fall through to PostgreSQL fallback
    }
    // Use PostgreSQL fallback
    const response = await this.client.get('/graph/fallback/group-by-technology', { params });
    return response.data;
  }

  async getAssetsByPort(params?: { organization_id?: number; risky_only?: boolean }, useFallback?: boolean) {
    try {
      // Try Neo4j first if not explicitly requesting fallback
      if (!useFallback) {
        const response = await this.client.get('/graph/group-by-port', { params });
        return response.data;
      }
    } catch (error) {
      // Fall through to PostgreSQL fallback
    }
    // Use PostgreSQL fallback
    const response = await this.client.get('/graph/fallback/group-by-port', { params });
    return response.data;
  }

  async getAttackSurfaceOverview(organizationId?: number, useFallback?: boolean) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    try {
      // Try Neo4j first if not explicitly requesting fallback
      if (!useFallback) {
        const response = await this.client.get('/graph/attack-surface-overview', { params });
        return response.data;
      }
    } catch (error) {
      // Fall through to PostgreSQL fallback
    }
    // Use PostgreSQL fallback
    const response = await this.client.get('/graph/fallback/attack-surface-overview', { params });
    return response.data;
  }

  async getVulnerabilityImpact(vulnerabilityId: number) {
    const response = await this.client.get(`/graph/vulnerability/${vulnerabilityId}/impact`);
    return response.data;
  }

  async queryGraph(cypher: string, params?: Record<string, any>) {
    const response = await this.client.post('/graph/query', { cypher, params });
    return response.data;
  }

  async getGraphOverview(organizationId?: number) {
    const params: any = {};
    if (organizationId) params.organization_id = organizationId;
    const response = await this.client.get('/graph/overview', { params });
    return response.data;
  }

  // ---------------------------------------------------------------------------
  // Agent (ask a question → agent uses MCP tools for testing)
  // ---------------------------------------------------------------------------

  async getAgentStatus() {
    const response = await this.client.get('/agent/status');
    return response.data;
  }

  async getAgentPilotStatus(): Promise<{
    ready: boolean; egress_ready: boolean; redis_ready: boolean;
    max_requests: number; requests_per_second: number; duration_seconds: number;
  }> {
    const response = await this.client.get('/agent/pilot/status');
    return response.data;
  }

  async getAgentPlaybooks(): Promise<{ id: string; name: string; description: string }[]> {
    const response = await this.client.get('/agent/playbooks');
    return response.data;
  }

  async queryAgent(
    question: string,
    sessionId?: string,
    options?: {
      playbookId?: string;
      target?: string;
      mode?: 'assist' | 'agent' | 'pilot';
      assessmentMode?: 'standard' | 'deep';
      pilot?: { target: string };
      loadSessionId?: string;
      priceLimitUsd?: number;
      llmProfileIds?: number[];
      llmRotate?: boolean;
      llmRotation?: 'priority' | 'round_robin';
      targetless?: boolean;
      templateId?: number;
      attachments?: string[];
      mentions?: { type: string; id: number | string }[];
      assessmentPolicy?: {
        body_replay_paths: string[];
        stored_xss_cleanup_paths: string[];
        auth_login_path?: string;
        owner_only_resources: { target: string; owner_identity: string; other_identity: string }[];
        upload_exec_allowed?: boolean;
      };
    }
  ) {
    const response = await this.client.post('/agent/query', {
      question,
      session_id: sessionId ?? undefined,
      playbook_id: options?.playbookId ?? undefined,
      target: options?.target ?? undefined,
      mode: options?.mode ?? 'assist',
      assessment_mode: options?.assessmentMode ?? undefined,
      pilot: options?.pilot,
      load_session_id: options?.loadSessionId ?? undefined,
      price_limit_usd: options?.priceLimitUsd ?? undefined,
      assessment_policy: options?.assessmentPolicy ?? undefined,
      llm_profile_ids: options?.llmProfileIds?.length ? options.llmProfileIds : undefined,
      llm_rotate: options?.llmProfileIds?.length ? Boolean(options?.llmRotate) : undefined,
      llm_rotation: options?.llmProfileIds?.length ? options?.llmRotation : undefined,
      targetless: options?.targetless || undefined,
      template_id: options?.templateId ?? undefined,
      attachments: options?.attachments?.length ? options.attachments : undefined,
      mentions: options?.mentions?.length ? options.mentions : undefined,
    }, { timeout: 180000 });
    return response.data;
  }

  // ── LLM platform (profiles, health, usage, records) ──────────────────
  async getLlmProfiles(): Promise<{ profiles: LlmProfile[]; provider_formats: LlmProviderFormat[] }> {
    const response = await this.client.get('/llm/profiles');
    return response.data;
  }

  async createLlmProfile(data: LlmProfileInput): Promise<LlmProfile> {
    const response = await this.client.post('/llm/profiles', data);
    return response.data;
  }

  async updateLlmProfile(id: number, data: LlmProfileInput): Promise<LlmProfile> {
    const response = await this.client.patch(`/llm/profiles/${id}`, data);
    return response.data;
  }

  async deleteLlmProfile(id: number): Promise<void> {
    await this.client.delete(`/llm/profiles/${id}`);
  }

  async testLlmProfile(id: number): Promise<LlmConnectionTest> {
    const response = await this.client.post(`/llm/profiles/${id}/test`, {}, { timeout: 60000 });
    return response.data;
  }

  /** P55: run the refusal-posture battery against a profile and store the result. */
  async postureCheckLlmProfile(id: number, judgeProfileId?: number): Promise<{ profile: LlmProfile; result: LlmPostureResult }> {
    const response = await this.client.post(
      `/llm/profiles/${id}/posture-check`,
      { judge_profile_id: judgeProfileId ?? null },
      { timeout: 180000 },
    );
    return response.data;
  }

  async getLlmProfileModels(id: number): Promise<LlmModelList> {
    const response = await this.client.get(`/llm/profiles/${id}/models`, { timeout: 30000 });
    return response.data;
  }

  async previewLlmModels(data: { provider_format: LlmProviderFormat; base_url?: string; api_key?: string; profile_id?: number }): Promise<LlmModelList> {
    const response = await this.client.post('/llm/models/preview', data, { timeout: 30000 });
    return response.data;
  }

  async getLlmHealth(): Promise<LlmHealth> {
    const response = await this.client.get('/llm/health');
    return response.data;
  }

  async resetLlmHealth(ids?: string[]): Promise<{ reset: number }> {
    const response = await this.client.post('/llm/health/reset', { ids: ids ?? null });
    return response.data;
  }

  async getLlmPolicy(): Promise<LlmPolicy> {
    const response = await this.client.get('/llm/policy');
    return response.data;
  }

  async updateLlmPolicy(data: { retry?: LlmRetryPolicy; records?: LlmRecordsPolicy }): Promise<LlmPolicy> {
    const response = await this.client.put('/llm/policy', data);
    return response.data;
  }

  async getLlmUsageSummary(params: { days?: number; session_id?: string } = {}): Promise<LlmUsageSummary> {
    const response = await this.client.get('/llm/usage/summary', { params });
    return response.data;
  }

  async getLlmUsageRows(params: { days?: number; session_id?: string; status?: 'ok' | 'error'; limit?: number; offset?: number } = {}): Promise<{ total: number; rows: LlmUsageRow[] }> {
    const response = await this.client.get('/llm/usage', { params });
    return response.data;
  }

  async getLlmContextSummary(params: { days?: number; session_id?: string } = {}): Promise<LlmContextSummary> {
    const response = await this.client.get('/llm/context/summary', { params });
    return response.data;
  }

  /** P9: delete the org's captured LLM records (all, or older than N days). Admin only. */
  async purgeLlmRecords(olderThanDays?: number): Promise<{ deleted: number; older_than_days: number | null }> {
    const params = olderThanDays ? { older_than_days: olderThanDays } : undefined;
    return (await this.client.delete('/llm/records', { params })).data;
  }

  async getLlmRecords(params: { session_id?: string; limit?: number; offset?: number } = {}): Promise<{ total: number; rows: LlmRecord[] }> {
    const response = await this.client.get('/llm/records', { params });
    return response.data;
  }

  async getLlmRecord(id: number): Promise<LlmRecord> {
    const response = await this.client.get(`/llm/records/${id}`);
    return response.data;
  }

  /** P6: change a run's model chain after launch (empty ids = org routing). */
  async updateSessionLlmChain(sessionId: string, body: { llm_profile_ids: number[]; llm_rotate?: boolean; llm_rotation?: 'priority' | 'round_robin' }): Promise<{
    session_id: string;
    chain: LlmSessionResolution['chain'];
    previous: LlmSessionResolution['chain'];
    running: boolean;
    applies: 'next_model_call' | 'next_run';
  }> {
    return (await this.client.put(`/agent/sessions/${encodeURIComponent(sessionId)}/llm`, body)).data;
  }

  async getSessionLlmResolution(sessionId: string): Promise<LlmSessionResolution> {
    const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/llm/resolution`);
    return response.data;
  }

  async approveAgent(sessionId: string, decision: 'approve' | 'modify' | 'abort', modification?: string) {
    const response = await this.client.post('/agent/approve', {
      session_id: sessionId,
      decision,
      modification: modification ?? undefined,
    }, { timeout: 720000 });
    return response.data;
  }

  async answerAgentQuestion(sessionId: string, answer: string) {
    const response = await this.client.post('/agent/answer', {
      session_id: sessionId,
      answer,
    }, { timeout: 720000 });
    return response.data;
  }

  async stopAgentRun(sessionId: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/stop`);
    return response.data as { ok: boolean; cancelled: boolean; session_id: string };
  }

  async steerAgentRun(sessionId: string, message: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/steer`, {
      session_id: sessionId,
      message,
    });
    return response.data as { ok: boolean; queued: boolean; run_in_progress: boolean; session_id: string };
  }

  async compactAgentRun(sessionId: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/compact`);
    return response.data as { ok: boolean; compact_queued: boolean; session_id: string };
  }

  async loadPriorHunt(sessionId: string, sourceSessionId: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/load`, {
      session_id: sessionId,
      source_session_id: sourceSessionId,
    });
    return response.data as { ok: boolean; session_id: string; source_session_id: string };
  }

  // ---------------------------------------------------------------------------
  // Agent Conversation History
  // ---------------------------------------------------------------------------

  async getAgentConversations(limit: number = 50, filters?: { categoryId?: number; pinned?: boolean }) {
    const response = await this.client.get('/agent/conversations', {
      params: {
        limit,
        ...(filters?.categoryId !== undefined ? { category_id: filters.categoryId } : {}),
        ...(filters?.pinned !== undefined ? { pinned: filters.pinned } : {}),
      },
    });
    return response.data;
  }

  async getAgentConversation(sessionId: string) {
    const response = await this.client.get(`/agent/conversations/${sessionId}`);
    return response.data;
  }

  async createCaptureToken(sessionId: string, body: { identity: string; role?: string; tenant?: string }) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/capture-token`, body);
    return response.data as { token: string; expires_at: number; identity: string };
  }

  async uploadCaptureHar(sessionId: string, body: { identity: string; role?: string; tenant?: string; har: unknown }) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/har`, body);
    return response.data as { accepted: number; batches: number; identity: string };
  }

  async getCaptureStatus(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/captures`);
    return response.data as { pending_batches: number };
  }

  async listAgentTraffic(sessionId: string, filters: AgentTrafficFilters = {}, limit = 50, offset = 0) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic`, {
      params: { ...filters, limit, offset },
    });
    return response.data as AgentTrafficPage;
  }

  async getAgentTrafficHosts(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/hosts`);
    return response.data as { hosts: { host: string; count: number }[]; identities: string[]; total: number };
  }

  async getAgentTrafficDetail(sessionId: string, evidenceId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/${evidenceId}`);
    return response.data as AgentTrafficDetail;
  }

  async replayAgentTraffic(sessionId: string, evidenceId: string, body: AgentTrafficReplayRequest) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/traffic/${evidenceId}/replay`, body);
    return response.data as AgentTrafficDetail & { history_entry?: AgentTrafficReplayEntry | null };
  }

  async getAgentTrafficReplays(sessionId: string, limit = 50) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic-replays`, { params: { limit } });
    return response.data as { items: AgentTrafficReplayEntry[]; keep: number };
  }

  async deleteAgentTrafficReplay(sessionId: string, entryId: number) {
    await this.client.delete(`/agent/sessions/${sessionId}/traffic-replays/${entryId}`);
  }

  /** Delete a session's captured traffic (one host, or all). Evidence bound to
   * findings is kept unless `force` (superuser only). */
  async deleteAgentTraffic(sessionId: string, opts: { host?: string; force?: boolean } = {}) {
    const response = await this.client.delete(`/agent/sessions/${sessionId}/traffic`, {
      params: { ...(opts.host ? { host: opts.host } : {}), ...(opts.force ? { force: true } : {}) },
    });
    return response.data as { deleted: number; kept: string[]; kept_count: number; matched: number; host: string | null };
  }

  /** f7: traffic across every session of the caller's organization (analyst). */
  async listOrgTraffic(filters: AgentTrafficFilters & { session_id?: string } = {}, limit = 50, offset = 0) {
    const response = await this.client.get('/agent/traffic', { params: { ...filters, limit, offset } });
    return response.data as OrgTrafficPage;
  }

  /** Admin: purge one host's traffic across every session of the organization. */
  async purgeOrgTrafficHost(host: string, force = false) {
    const response = await this.client.delete('/agent/traffic', { params: { host, ...(force ? { force: true } : {}) } });
    return response.data as { deleted: number; kept_count: number; sessions: number; matched: number; host: string };
  }

  /** Admin: run traffic retention for the organization now. */
  async runTrafficRetention() {
    const response = await this.client.post('/agent/traffic/retention/run');
    return response.data as { removed: number; organization_id: number | null; retention_seconds: number | null };
  }

  /** Full stored response body of one exchange (may be larger than the inline preview). */
  async downloadAgentTrafficBody(sessionId: string, evidenceId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/${evidenceId}/body`, {
      responseType: 'blob',
    });
    return response.data as Blob;
  }

  /** f7 (T11): preview of one direction of a captured raw TCP stream. */
  async getAgentTcpCapture(sessionId: string, evidenceId: string, direction: 'up' | 'down') {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/${evidenceId}/tcp-capture`, {
      params: { direction },
    });
    return response.data as AgentTcpCapturePreview;
  }

  async downloadAgentTcpCapture(sessionId: string, evidenceId: string, direction: 'up' | 'down') {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/${evidenceId}/tcp-capture`, {
      params: { direction, download: true },
      responseType: 'blob',
    });
    return response.data as Blob;
  }

  async diffAgentTraffic(sessionId: string, a: string, b: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic-diff`, { params: { a, b } });
    return response.data as AgentTrafficDiff;
  }

  // --- P11 traffic shaping and network controls ---

  async listTrafficRules(sessionId?: string) {
    const response = await this.client.get('/agent/traffic-rules', { params: sessionId ? { session_id: sessionId } : {} });
    return (response.data as { rules: TrafficRule[] }).rules;
  }

  async createTrafficRule(rule: TrafficRule) {
    const response = await this.client.post('/agent/traffic-rules', rule);
    return response.data as TrafficRule;
  }

  async updateTrafficRule(id: number, rule: TrafficRule) {
    const response = await this.client.put(`/agent/traffic-rules/${id}`, rule);
    return response.data as TrafficRule;
  }

  async deleteTrafficRule(id: number) {
    await this.client.delete(`/agent/traffic-rules/${id}`);
  }

  async testTrafficRule(rule: TrafficRule, sample: TrafficSample) {
    const response = await this.client.post('/agent/traffic-rules/test', { rule, sample });
    return response.data as {
      matched: boolean;
      applied: boolean;
      before: ShapedMessage;
      after: ShapedMessage;
      trace?: RewriteTraceStep[];
      sandbox?: SandboxReach;
    };
  }

  async listSigningHooks() {
    const response = await this.client.get('/agent/signing-hooks');
    return (response.data as { hooks: SigningHook[] }).hooks;
  }

  async getSigningHook(id: number) {
    const response = await this.client.get(`/agent/signing-hooks/${id}`);
    return response.data as SigningHook;
  }

  async createSigningHook(hook: SigningHook) {
    const response = await this.client.post('/agent/signing-hooks', hook);
    return response.data as SigningHook;
  }

  async updateSigningHook(id: number, hook: SigningHook) {
    const response = await this.client.put(`/agent/signing-hooks/${id}`, hook);
    return response.data as SigningHook;
  }

  async deleteSigningHook(id: number) {
    await this.client.delete(`/agent/signing-hooks/${id}`);
  }

  async rollbackSigningHook(id: number, version: number) {
    const response = await this.client.post(`/agent/signing-hooks/${id}/rollback`, { version });
    return response.data as SigningHook;
  }

  async previewSigningHook(body: {
    spec?: SigningHook['spec']; secrets?: Record<string, string>; hook_id?: number; sample: TrafficSample;
    now?: number; nonce_hex?: string;
  }) {
    const response = await this.client.post('/agent/signing-hooks/preview', body);
    return response.data as SigningPreview;
  }

  async getAgentTrafficSettings() {
    const response = await this.client.get('/agent/traffic-settings');
    return response.data as AgentTrafficSettings;
  }

  async updateAgentTrafficSettings(body: Partial<AgentTrafficSettings>) {
    const response = await this.client.put('/agent/traffic-settings', body);
    return response.data as AgentTrafficSettings;
  }

  async listUpstreamProxies() {
    const response = await this.client.get('/agent/proxies');
    return (response.data as { proxies: UpstreamProxy[] }).proxies;
  }

  async createUpstreamProxy(body: UpstreamProxyInput) {
    const response = await this.client.post('/agent/proxies', body);
    return response.data as UpstreamProxy;
  }

  async updateUpstreamProxy(id: number, body: UpstreamProxyInput) {
    const response = await this.client.put(`/agent/proxies/${id}`, body);
    return response.data as UpstreamProxy;
  }

  async deleteUpstreamProxy(id: number) {
    await this.client.delete(`/agent/proxies/${id}`);
  }

  async checkUpstreamProxy(id: number) {
    const response = await this.client.post(`/agent/proxies/${id}/check`);
    return response.data as UpstreamProxy;
  }

  async testWebSearch(backend?: string, query?: string) {
    const response = await this.client.post('/agent/web-search/test', { backend, query });
    return response.data as { ok: boolean; backend?: string; error?: string; results?: number; latency_ms?: number };
  }

  async listScopeRequests(params: { status?: string; session_id?: string } = {}) {
    const response = await this.client.get('/agent/scope-requests', { params });
    return (response.data as { requests: ScopeRequest[] }).requests;
  }

  /** Approved-target pins (T60) of one session, or of the whole organization. */
  async listScopePins(params: { session_id?: string; include_revoked?: boolean } = {}) {
    const response = await this.client.get('/agent/scope-pins', { params });
    return (response.data as { pins: ScopeRequest[] }).pins;
  }

  /** Withdraw an approval; the host leaves the session's scope before its next tool call. */
  async revokeScopePin(id: number, note = '') {
    const response = await this.client.post(`/agent/scope-pins/${id}/revoke`, { note });
    return response.data as ScopeRequest;
  }

  async decideScopeRequest(id: number, approve: boolean, note = '') {
    const response = await this.client.post(`/agent/scope-requests/${id}/decide`, { approve, note });
    return response.data as ScopeRequest;
  }

  async getNoiseStatus(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/noise`);
    return response.data as NoiseStatus;
  }

  async listCaSources() {
    const response = await this.client.get('/agent/network/ca-sources');
    return (response.data as { sources: { id: string; label: string; available: boolean }[] }).sources;
  }

  async downloadCaCertificate(source: string) {
    const response = await this.client.get('/agent/network/ca.pem', { params: { source }, responseType: 'blob' });
    return response.data as Blob;
  }

  async downloadAgentTrafficHar(sessionId: string, filters: AgentTrafficFilters = {}) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/traffic/har`, {
      params: filters,
      responseType: 'blob',
    });
    return response.data as Blob;
  }

  /**
   * Live tail over server-sent events (fetch, so the bearer token is sent).
   * Resolves when the stream ends; abort the signal to stop it.
   */
  async streamAgentTraffic(
    sessionId: string,
    filters: AgentTrafficFilters,
    onItems: (items: AgentTrafficItem[]) => void,
    signal: AbortSignal,
  ) {
    const token = await this.ensureFreshToken();
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== '') params.set(k, String(v));
    });
    const base = typeof window !== 'undefined' ? '/api/v1' : `${API_URL}/api/v1`;
    const response = await fetch(`${base}/agent/sessions/${sessionId}/traffic/stream?${params}`, {
      headers: { Accept: 'text/event-stream', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      signal,
    });
    if (!response.ok || !response.body) throw new Error(`Live tail failed (${response.status})`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let split = buffer.indexOf('\n\n');
      while (split >= 0) {
        const block = buffer.slice(0, split);
        buffer = buffer.slice(split + 2);
        if (block.includes('event: exchanges')) {
          const data = block.split('\n').find((line) => line.startsWith('data: '));
          if (data) {
            try {
              onItems((JSON.parse(data.slice(6)) as { items: AgentTrafficItem[] }).items);
            } catch {
              // ignore a malformed event
            }
          }
        }
        split = buffer.indexOf('\n\n');
      }
    }
  }

  async listAgentCandidates(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/candidates`);
    return response.data;
  }

  async getAgentRunAsset(sessionId: string, host?: string) {
    const response = await this.client.get(`/agent/conversations/${sessionId}/asset`, {
      params: host ? { host } : undefined,
    });
    return response.data as { asset_id: number; host: string; value: string };
  }

  async getAgentRunLedger(sessionId: string) {
    const response = await this.client.get(`/agent/conversations/${sessionId}/ledger`);
    return response.data;
  }

  async deleteAgentConversation(sessionId: string) {
    const response = await this.client.delete(`/agent/conversations/${sessionId}`);
    return response.data;
  }

  // ── Runs as objects (goals, outcome, relations, templates, triggers, archives) ──
  async getRunGoals(sessionId: string): Promise<{ enabled: boolean; goals: RunGoal[]; complete_allowed: boolean }> {
    return (await this.client.get(`/agent/sessions/${sessionId}/goals`)).data;
  }

  async waiveRunGoal(sessionId: string, goalId: string, reason: string): Promise<RunGoal> {
    return (await this.client.post(`/agent/sessions/${sessionId}/goals/${goalId}/waive`, { reason })).data;
  }

  /** Per-run Markdown report (outcome, findings with proof, coverage gaps). */
  async getRunReport(sessionId: string): Promise<string> {
    try {
      const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/report`, {
        responseType: 'text', timeout: 120000,
      });
      return response.data as string;
    } catch (err) {
      // A text response leaves the JSON error body unparsed; parse it so
      // getApiErrorMessage can show the server's reason.
      const res = (err as { response?: { data?: unknown } }).response;
      if (res && typeof res.data === 'string') {
        try { res.data = JSON.parse(res.data); } catch { /* keep the text */ }
      }
      throw err;
    }
  }

  /** n3/s5: the run report as a self-contained HTML file, a PDF or a Word file (Blob for download). */
  async downloadRunReport(sessionId: string, format: 'html' | 'pdf' | 'docx'): Promise<Blob> {
    try {
      const response = await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/report`, {
        params: { format, download: 1 }, responseType: 'blob', timeout: 180000,
      });
      return response.data as Blob;
    } catch (err) {
      // A blob response leaves the JSON error body unparsed; parse it so
      // getApiErrorMessage can show the server's reason.
      const res = (err as { response?: { data?: unknown } }).response;
      if (res && typeof Blob !== 'undefined' && res.data instanceof Blob) {
        try { res.data = JSON.parse(await res.data.text()); } catch { /* keep the blob */ }
      }
      throw err;
    }
  }

  /** n3: operations x actors grid of the run's identity matrix. */
  async getAgentIdentityMatrix(sessionId: string): Promise<IdentityMatrixView> {
    return (await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/identity-matrix`)).data;
  }

  /** s5: skip (with a reason), reopen or re-queue one identity-matrix cell (analyst). */
  async identityMatrixCellAction(sessionId: string, cellId: string, action: IdentityMatrixCellAction,
                                 reason = ''): Promise<IdentityMatrixCellActionResult> {
    return (await this.client.post(
      `/agent/sessions/${encodeURIComponent(sessionId)}/identity-matrix/cells/${encodeURIComponent(cellId)}/action`,
      { action, reason })).data;
  }

  /** s5: the findings this run filed or retested. */
  async getRunFindings(sessionId: string): Promise<{ session_id: string; total: number; truncated: boolean; findings: RunFindingRow[] }> {
    return (await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/findings`)).data;
  }

  /** s5: re-run an analyzer server-side and save its output to the run (analyst). */
  async saveAgentAnalyzerResult(sessionId: string, analyzer: TrafficAnalyzerName,
                                params: TrafficAnalyzerParams & { title?: string }): Promise<SavedAnalyzerResult> {
    const split = (v?: string) => (v ? v.split(',').map((x) => x.trim()).filter(Boolean) : []);
    const body = analyzer === 'blind_diff'
      ? { analyzer, title: params.title ?? '', baseline_ids: split(params.baseline_ids),
          probe_ids: split(params.probe_ids), false_ids: split(params.false_ids), canary: params.canary ?? '' }
      : { analyzer, title: params.title ?? '', host: params.host ?? '', limit: params.limit };
    return (await this.client.post(`/agent/sessions/${encodeURIComponent(sessionId)}/analyzer-results`, body,
      { timeout: 120000 })).data;
  }

  async listAgentAnalyzerResults(sessionId: string): Promise<{ session_id: string; results: SavedAnalyzerResult[] }> {
    return (await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/analyzer-results`)).data;
  }

  async getAgentAnalyzerResult(sessionId: string, resultId: number): Promise<SavedAnalyzerResult> {
    return (await this.client.get(`/agent/sessions/${encodeURIComponent(sessionId)}/analyzer-results/${resultId}`)).data;
  }

  async deleteAgentAnalyzerResult(sessionId: string, resultId: number): Promise<{ ok: boolean; deleted: number }> {
    return (await this.client.delete(`/agent/sessions/${encodeURIComponent(sessionId)}/analyzer-results/${resultId}`)).data;
  }

  /** s5: attach a saved result to one of the run's findings as an evidence note (analyst). */
  async attachAgentAnalyzerResult(sessionId: string, resultId: number, findingId: number, note = '') {
    return (await this.client.post(
      `/agent/sessions/${encodeURIComponent(sessionId)}/analyzer-results/${resultId}/attach`,
      { finding_id: findingId, note })).data as { ok: boolean; finding_id: number; evidence_notes: number };
  }

  /** n3: run one read-only analyzer over the run's recorded traffic (sends no traffic). */
  async runAgentTrafficAnalyzer(sessionId: string, analyzer: TrafficAnalyzerName, params: TrafficAnalyzerParams) {
    const clean = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== ''));
    const response = await this.client.get(
      `/agent/sessions/${encodeURIComponent(sessionId)}/analyzers/${analyzer}`, { params: clean, timeout: 120000 });
    return response.data as { session_id: string; analyzer: TrafficAnalyzerName; result: Record<string, unknown> };
  }

  async getRunOutcome(sessionId: string): Promise<RunOutcome> {
    return (await this.client.get(`/agent/sessions/${sessionId}/outcome`)).data;
  }

  async getRunRelations(sessionId: string): Promise<{ parents: RunRelation[]; children: RunRelation[] }> {
    return (await this.client.get(`/agent/sessions/${sessionId}/relations`)).data;
  }

  async retargetRun(sessionId: string, body: {
    host_map: Record<string, string>; objective?: string; start?: boolean;
    identity_map?: Record<string, RetargetIdentityMapping>;
  }) {
    return (await this.client.post(`/agent/sessions/${sessionId}/retarget`, body)).data as {
      session_id: string; objective: string; target: string; host_map: Record<string, string>;
      cloned: { hypotheses: number; constraints: number; goals: number; capability_map: boolean; identities?: number };
      identities?: { source: string; action: RetargetIdentityAction; name?: string; target?: string }[];
      started?: boolean;
    };
  }

  async getRetargetIdentityOptions(sessionId: string, hostMap: Record<string, string>): Promise<{
    identities: RetargetIdentityOption[]; actions: RetargetIdentityAction[];
  }> {
    return (await this.client.post(`/agent/sessions/${sessionId}/retarget/identity-options`, { host_map: hostMap })).data;
  }

  async updateAgentConversation(sessionId: string, body: { title?: string; pinned?: boolean; category_id?: number; clear_category?: boolean }) {
    return (await this.client.patch(`/agent/conversations/${sessionId}`, body)).data;
  }

  async batchDeleteAgentConversations(sessionIds: string[]): Promise<{ deleted: string[]; refused: { session_id: string; reason: string }[] }> {
    return (await this.client.post('/agent/conversations/batch-delete', { session_ids: sessionIds })).data;
  }

  async batchPauseAgentSessions(sessionIds: string[], reason = ''): Promise<{ paused: { session_id: string; state?: string }[]; refused: { session_id: string; status: number; reason: string }[] }> {
    return (await this.client.post('/agent/sessions/batch-pause', { session_ids: sessionIds, reason })).data;
  }

  async batchResumeAgentSessions(sessionIds: string[]): Promise<{ resumed: { session_id: string; resume_mode?: string }[]; refused: { session_id: string; status: number; reason: string }[] }> {
    return (await this.client.post('/agent/sessions/batch-resume', { session_ids: sessionIds })).data;
  }

  async batchStopAgentSessions(sessionIds: string[]): Promise<{ stopped: string[]; not_running: string[]; refused: { session_id: string; reason: string }[] }> {
    return (await this.client.post('/agent/sessions/batch-stop', { session_ids: sessionIds })).data;
  }

  async getRunCategories(): Promise<RunCategory[]> {
    return (await this.client.get('/agent/run-categories')).data;
  }

  async createRunCategory(body: { name: string; color?: string }): Promise<RunCategory> {
    return (await this.client.post('/agent/run-categories', body)).data;
  }

  async updateRunCategory(id: number, body: { name: string; color?: string }): Promise<RunCategory> {
    return (await this.client.patch(`/agent/run-categories/${id}`, body)).data;
  }

  async deleteRunCategory(id: number) {
    return (await this.client.delete(`/agent/run-categories/${id}`)).data;
  }

  async getRunTemplates(): Promise<RunTemplate[]> {
    return (await this.client.get('/agent/run-templates')).data;
  }

  async createRunTemplate(body: Partial<RunTemplate>): Promise<RunTemplate> {
    return (await this.client.post('/agent/run-templates', body)).data;
  }

  async updateRunTemplate(id: number, body: Partial<RunTemplate>): Promise<RunTemplate> {
    return (await this.client.patch(`/agent/run-templates/${id}`, body)).data;
  }

  async deleteRunTemplate(id: number) {
    return (await this.client.delete(`/agent/run-templates/${id}`)).data;
  }

  async getRunTriggers(): Promise<{ triggers: RunTrigger[]; event_kinds: string[] }> {
    return (await this.client.get('/agent/run-triggers')).data;
  }

  async createRunTrigger(body: Partial<RunTrigger>): Promise<RunTrigger> {
    return (await this.client.post('/agent/run-triggers', body)).data;
  }

  async updateRunTrigger(id: number, body: Partial<RunTrigger>): Promise<RunTrigger> {
    return (await this.client.patch(`/agent/run-triggers/${id}`, body)).data;
  }

  async deleteRunTrigger(id: number) {
    return (await this.client.delete(`/agent/run-triggers/${id}`)).data;
  }

  async getRunTriggerFires(id: number, limit = 50): Promise<RunTriggerFire[]> {
    return (await this.client.get(`/agent/run-triggers/${id}/fires`, { params: { limit } })).data;
  }

  async archiveRun(sessionId: string, trim = false): Promise<RunArchive> {
    return (await this.client.post(`/agent/sessions/${sessionId}/archive`, { trim }, { timeout: 300000 })).data;
  }

  async getRunArchives(sessionId?: string): Promise<RunArchive[]> {
    return (await this.client.get('/agent/archives', { params: sessionId ? { session_id: sessionId } : undefined })).data;
  }

  async verifyRunArchive(id: number): Promise<{ ok: boolean; error?: string; archive: RunArchive }> {
    return (await this.client.post(`/agent/archives/${id}/verify`, {}, { timeout: 300000 })).data;
  }

  async restoreRunArchive(id: number): Promise<{ restored: Record<string, unknown>; archive: RunArchive }> {
    return (await this.client.post(`/agent/archives/${id}/restore`, {}, { timeout: 300000 })).data;
  }

  async batchArchiveRuns(body: { older_than_days?: number; session_ids?: string[]; trim?: boolean; limit?: number }) {
    return (await this.client.post('/agent/archives/batch', body, { timeout: 600000 })).data as {
      archived: RunArchive[]; skipped: { session_id: string; reason: string }[]; failed: { session_id: string; error: string }[];
    };
  }

  async getRunArchiveSchedule(): Promise<RunArchiveSchedule> {
    return (await this.client.get('/agent/archives/schedule')).data;
  }

  async updateRunArchiveSchedule(body: Partial<Pick<RunArchiveSchedule,
    'enabled' | 'older_than_days' | 'trim' | 'interval_hours' | 'max_per_pass' | 'retention_days'>>): Promise<RunArchiveSchedule> {
    return (await this.client.put('/agent/archives/schedule', body)).data;
  }

  // f4a: archive get / hold / delete
  async getRunArchive(id: number): Promise<RunArchive & { manifest_files: { path: string; size: number }[] }> {
    return (await this.client.get(`/agent/archives/${id}`)).data;
  }

  async setRunArchiveHold(id: number, hold: boolean): Promise<RunArchive> {
    return (await this.client.patch(`/agent/archives/${id}`, { hold })).data;
  }

  async deleteRunArchive(id: number): Promise<{ id: number; session_id: string; sha256: string }> {
    return (await this.client.delete(`/agent/archives/${id}`)).data;
  }

  async batchDeleteRunArchives(archiveIds: number[]): Promise<{
    deleted: { id: number; session_id: string; sha256: string }[]; refused: { id: number; reason: string }[];
  }> {
    return (await this.client.post('/agent/archives/batch-delete', { archive_ids: archiveIds })).data;
  }

  // f4a: operator goal CRUD
  async addRunGoal(sessionId: string, body: RunGoalInput & { title: string }): Promise<RunGoalChange> {
    return (await this.client.post(`/agent/sessions/${sessionId}/goals`, body)).data;
  }

  async updateRunGoal(sessionId: string, goalId: string, body: RunGoalInput): Promise<RunGoalChange> {
    return (await this.client.patch(`/agent/sessions/${sessionId}/goals/${goalId}`, body)).data;
  }

  async withdrawRunGoal(sessionId: string, goalId: string, reason = '', revive = false): Promise<RunGoalChange> {
    return (await this.client.delete(`/agent/sessions/${sessionId}/goals/${goalId}`, { params: { reason, revive } })).data;
  }

  // f4a: run concurrency queue
  async getRunQueue(): Promise<RunQueueState> {
    return (await this.client.get('/agent/run-queue')).data;
  }

  async cancelQueuedRun(entryId: number): Promise<RunQueueEntry> {
    return (await this.client.delete(`/agent/run-queue/${entryId}`)).data;
  }

  async getRunQueueSettings(): Promise<RunQueueSettings> {
    return (await this.client.get('/agent/run-queue/settings')).data;
  }

  async updateRunQueueSettings(maxRunningRuns: number): Promise<RunQueueSettings> {
    return (await this.client.put('/agent/run-queue/settings', { max_running_runs: maxRunningRuns })).data;
  }

  // f4a: set or clear the category of several runs
  async batchSetRunCategory(sessionIds: string[], categoryId: number | null): Promise<{
    updated: string[]; refused: { session_id: string; reason: string }[]; category_id: number | null;
  }> {
    return (await this.client.post('/agent/conversations/batch-category', { session_ids: sessionIds, category_id: categoryId })).data;
  }

  async getRunArchiveSigningKey(): Promise<RunArchiveSigningKey> {
    return (await this.client.get('/agent/archives/signing-key')).data;
  }

  async getFindingGroups(by: 'run' | 'asset', params?: { status?: string; include_out_of_scope?: boolean }): Promise<{
    by: string; groups: FindingRunGroup[] | FindingAssetGroup[];
  }> {
    return (await this.client.get('/vulnerabilities/groups', { params: { by, ...(params || {}) } })).data;
  }

  async getAgentSessionChain(sessionId: string, includeAttackPaths = false) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/chain`, {
      params: includeAttackPaths ? { include_attack_paths: true } : undefined,
    });
    return response.data;
  }

  async getAgentAttackGraph(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/attack-graph`);
    return response.data;
  }

  /**
   * Build a WebSocket URL for the agent endpoint.
   * Same-origin through nginx in production; localhost:8000 only for `next dev`.
   */
  getAgentWebSocketUrl(sessionId: string): string {
    return `${browserWebSocketOrigin()}/api/v1/agent/ws/${sessionId}`;
  }

  async listAgentConfirmations(params?: { organization_id?: number; session_id?: string }) {
    const response = await this.client.get('/agent/confirmations', { params });
    return response.data;
  }

  async decideAgentConfirmation(
    token: string,
    approved: boolean,
    reason?: string,
  ) {
    const response = await this.client.post(`/agent/confirmations/${token}/decide`, {
      approved,
      reason,
    });
    return response.data;
  }

  /** Approve a pending call and add a narrow allow rule for calls like it. */
  async alwaysAllowAgentConfirmation(token: string, scope: 'session' | 'org' = 'session', reason?: string) {
    const response = await this.client.post(`/agent/confirmations/${token}/always-allow`, { scope, reason });
    return response.data;
  }

  async batchDecideAgentConfirmations(payload: {
    approved: boolean; tokens?: string[]; session_id?: string; reason?: string;
  }) {
    const response = await this.client.post('/agent/confirmations/batch-decide', payload);
    return response.data;
  }

  async getAgentConfirmationHistory(params?: { session_id?: string; kind?: string; limit?: number }) {
    const response = await this.client.get('/agent/confirmations/history', { params });
    return response.data;
  }

  async getAgentTurbo(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/turbo`);
    return response.data as { enabled: boolean; history: Array<Record<string, unknown>>; never_auto: string };
  }

  async setAgentTurbo(sessionId: string, enabled: boolean) {
    const response = await this.client.put(`/agent/sessions/${sessionId}/turbo`, { enabled });
    return response.data as { enabled: boolean; history: Array<Record<string, unknown>>; never_auto: string };
  }

  async getAgentInterceptionRules() {
    const response = await this.client.get('/agent/interception/rules');
    return response.data as { rules: AgentInterceptionRule[] };
  }

  async setAgentInterceptionRules(rules: AgentInterceptionRule[]) {
    const response = await this.client.put('/agent/interception/rules', { rules });
    return response.data as { rules: AgentInterceptionRule[] };
  }

  async testAgentInterceptionRule(toolName: string, toolArgs: Record<string, unknown>) {
    const response = await this.client.post('/agent/interception/test', {
      tool_name: toolName, tool_args: toolArgs,
    });
    return response.data as {
      rule: AgentInterceptionRule | null;
      action: string | null;
      risk: ApprovalRisk;
      rendered_request?: Record<string, unknown> | null;
      untrusted?: UntrustedCodeSummary | null;
    };
  }

  async getBuiltinInterceptionRules() {
    const response = await this.client.get('/agent/interception/builtin-rules');
    return response.data as { rules: BuiltinInterceptionRule[]; note: string };
  }

  async setBuiltinInterceptionRule(ruleId: string, enabled: boolean, reason = '') {
    const response = await this.client.put(
      `/agent/interception/builtin-rules/${encodeURIComponent(ruleId)}`, { enabled, reason });
    return response.data as { rule: BuiltinInterceptionRule };
  }

  async getInterceptJudge() {
    const response = await this.client.get('/agent/interception/judge');
    return response.data as InterceptJudgeConfig;
  }

  async setInterceptJudge(config: Pick<InterceptJudgeConfig, 'mode' | 'policy_text' | 'timeout_s'>) {
    const response = await this.client.put('/agent/interception/judge', config);
    return response.data as InterceptJudgeConfig;
  }

  async getInterceptJudgeUsage(days = 30) {
    const response = await this.client.get('/agent/interception/judge/usage', { params: { days } });
    return response.data as { days: InterceptJudgeUsageDay[]; totals: InterceptJudgeUsageDay };
  }

  async getBaselineExemptions() {
    const response = await this.client.get('/agent/interception/baseline-exemptions');
    return response.data as { exemptions: string[]; invalid_stored_list: boolean; gate_enabled: boolean };
  }

  async setBaselineExemptions(exemptions: string[]) {
    const response = await this.client.put('/agent/interception/baseline-exemptions', { exemptions });
    return response.data as { exemptions: string[] };
  }

  async getRoePresets(organizationId: number) {
    const response = await this.client.get(`/roe/${organizationId}/presets`);
    return response.data as { presets: RoeScopePreset[]; roe_enabled: boolean };
  }

  async applyRoePreset(organizationId: number, presetId: string, applied: boolean) {
    const response = await this.client.post(
      `/roe/${organizationId}/presets/${encodeURIComponent(presetId)}`, { applied });
    return response.data as { presets: RoeScopePreset[]; changed: string[]; scope_out: string[]; roe_enabled: boolean };
  }

  async getAgentTrustedSources() {
    const response = await this.client.get('/agent/interception/trusted-sources');
    return response.data as TrustedSources;
  }

  async setAgentTrustedSources(sources: Pick<TrustedSources, 'remotes' | 'registries' | 'images'>) {
    const response = await this.client.put('/agent/interception/trusted-sources', sources);
    return response.data as TrustedSources;
  }

  // ---------------------------------------------------------------------------
  // Engine memory: exploration graph, facts, capabilities, waits, traces, coverage
  // ---------------------------------------------------------------------------

  async getAgentEngineGraph(sessionId: string, params?: { kind?: string; asset_id?: number; status?: string; limit?: number }) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/graph`, { params });
    return response.data as AgentEngineGraph;
  }

  async getAgentEngineGraphNode(sessionId: string, node: string | number) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/graph/nodes/${encodeURIComponent(String(node))}`);
    return response.data as AgentGraphNodeDetail;
  }

  async getAgentEngineFacts(sessionId: string, params?: { outcome?: string; origin?: string; q?: string; limit?: number }) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/facts`, { params });
    return response.data as { facts: AgentEngineFact[] };
  }

  async getAgentCapabilities(sessionId: string, status?: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/capabilities`, { params: status ? { status } : undefined });
    return response.data as { capabilities: AgentCapabilityEntry[]; strict: boolean };
  }

  async getAgentPlanningWaits(sessionId: string, q?: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/planning-waits`, { params: q ? { q } : undefined });
    return response.data as { waits: AgentPlanningWait[] };
  }

  async getAgentSpecialistRuns(sessionId: string, specialist?: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/specialist-traces`, { params: specialist ? { specialist } : undefined });
    return response.data as { runs: AgentSpecialistRun[] };
  }

  async searchAgentSpecialistTraces(sessionId: string, q: string, specialist?: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/specialist-traces/search`, { params: { q, specialist: specialist || undefined } });
    return response.data as { hits: AgentSpecialistTrace[] };
  }

  async getAgentSpecialistTrace(sessionId: string, traceId: number, offset = 0) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/specialist-traces/${traceId}`, { params: { offset } });
    return response.data as AgentSpecialistTrace;
  }

  async getAgentCoverageFrontier(sessionId: string, scope?: string[]) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/frontier`, { params: scope?.length ? { scope: scope.join(',') } : undefined });
    return response.data as AgentCoverageFrontier;
  }

  async getAgentRunAssets(sessionId: string, includeDetached = true) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/run-assets`, { params: { include_detached: includeDetached } });
    return response.data as { enabled: boolean; active: number; assets: AgentRunAsset[] };
  }

  async attachAgentRunAsset(sessionId: string, body: { value?: string; asset_id?: number; summary?: string }) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/run-assets`, body);
    return response.data as AgentRunAsset;
  }

  async detachAgentRunAsset(sessionId: string, runAssetId: number) {
    const response = await this.client.delete(`/agent/sessions/${sessionId}/run-assets/${runAssetId}`);
    return response.data as AgentRunAsset;
  }

  async getAgentCoverageWaivers(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/coverage-waivers`);
    return response.data as { waivers: AgentCoverageWaiver[] };
  }

  async addAgentCoverageWaiver(sessionId: string, assetId: number, reason: string, organizationWide = false) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/coverage-waivers`, {
      asset_id: assetId, reason, organization_wide: organizationWide,
    });
    return response.data as AgentCoverageWaiver;
  }

  async revokeAgentCoverageWaiver(sessionId: string, waiverId: number) {
    const response = await this.client.delete(`/agent/sessions/${sessionId}/coverage-waivers/${waiverId}`);
    return response.data as AgentCoverageWaiver;
  }

  async getAgentDreamer(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/dreamer`);
    return response.data as AgentDreamerState;
  }

  async setAgentDreamer(sessionId: string, enabled: boolean) {
    const response = await this.client.put(`/agent/sessions/${sessionId}/dreamer`, { enabled });
    return response.data as AgentDreamerState;
  }

  async getAgentLessonUsage(sessionId?: string) {
    const response = await this.client.get('/agent/lessons/usage', { params: sessionId ? { session_id: sessionId } : undefined });
    return response.data as AgentLessonUsageSummary;
  }

  // ---------------------------------------------------------------------------
  // Run control: constraints, specialists, deepen, side questions, credentials
  // ---------------------------------------------------------------------------

  // Shared browser (P10): live view, take-over, hand-back
  getAgentBrowserStreamUrl(sessionId: string): string {
    return `${browserWebSocketOrigin()}/api/v1/agent/ws/browser/${sessionId}`;
  }

  async getAgentSharedBrowser(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/browser`);
    return response.data as AgentSharedBrowserState;
  }

  async takeOverAgentBrowser(sessionId: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/browser/takeover`);
    return response.data as AgentSharedBrowserState;
  }

  async handBackAgentBrowser(sessionId: string, note = '', force = false) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/browser/handback`, { note, force });
    return response.data as AgentSharedBrowserState;
  }

  async navigateAgentBrowser(sessionId: string, url: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/browser/navigate`, { url });
    return response.data as AgentSharedBrowserState;
  }

  async sendAgentBrowserInput(sessionId: string, event: AgentBrowserInputEvent) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/browser/input`, { event });
    return response.data as { ok: boolean; sent: number };
  }

  async getAgentRunControl(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/run-control`);
    return response.data as AgentRunControlView;
  }

  async addAgentConstraint(sessionId: string, kind: AgentOperatorConstraint['kind'], text: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/constraints`, { kind, text });
    return response.data as AgentOperatorConstraint;
  }

  async updateAgentConstraint(
    sessionId: string, id: number,
    patch: { kind?: AgentOperatorConstraint['kind']; text?: string; active?: boolean },
  ) {
    const response = await this.client.patch(`/agent/sessions/${sessionId}/constraints/${id}`, patch);
    return response.data as AgentOperatorConstraint;
  }

  async deleteAgentConstraint(sessionId: string, id: number) {
    await this.client.delete(`/agent/sessions/${sessionId}/constraints/${id}`);
  }

  async steerAgentSpecialist(sessionId: string, specialistId: string, message: string) {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/specialists/${specialistId}/steer`, { message });
    return response.data as { delivered: 'answer' | 'queued' };
  }

  async killAgentSpecialist(sessionId: string, specialistId: string, reason = '') {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/specialists/${specialistId}/kill`, { reason });
    return response.data as { killed: boolean; tool_inflight: boolean };
  }

  async listOrchestratorChatTools() {
    const response = await this.client.get('/agent/orchestrator-chat/tools');
    return response.data as { tools: { name: string; description: string; role: string }[] };
  }

  async listOrchestratorChats() {
    const response = await this.client.get('/agent/orchestrator-chat');
    return response.data as { id: number; title: string; updated_at: string | null }[];
  }

  async getOrchestratorChat(chatId: number) {
    const response = await this.client.get(`/agent/orchestrator-chat/${chatId}`);
    return response.data as { id: number; title: string; messages: OrchestratorChatMessage[] };
  }

  async sendOrchestratorChat(message: string, chatId?: number | null) {
    const response = await this.client.post('/agent/orchestrator-chat', { message, chat_id: chatId ?? null });
    return response.data as { chat_id: number; reply: string; messages: OrchestratorChatMessage[] };
  }

  async getAgentRunWork(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/work`);
    return response.data as AgentRunWorkView;
  }

  async rerunAgentWorkItem(sessionId: string, itemId: string,
    body: { acknowledge_reconciliation?: boolean; allowance?: number; revive?: boolean } = {}) {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/work/${encodeURIComponent(itemId)}/rerun`, body);
    return response.data as { ok: boolean; applied: 'next_turn' | 'snapshot'; revived?: boolean };
  }

  async rerunBlockedAgentWork(sessionId: string,
    body: { acknowledge_reconciliation?: boolean; revive?: boolean } = {}) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/work/rerun-blocked`, body);
    return response.data as { ok: boolean; count: number; skipped: { id: string; reason: string }[];
      applied?: string; revived?: boolean };
  }

  async scheduleAgentWorkItem(sessionId: string, itemId: string, notBefore: string | number | null) {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/work/${encodeURIComponent(itemId)}/schedule`, { not_before: notBefore });
    return response.data as { ok: boolean; not_before: string; applied: string };
  }

  async extendAgentRun(sessionId: string, seconds: number) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/extend`, { seconds });
    return response.data as AgentRunDeadline & { ok: boolean; added_seconds: number };
  }

  /** h1/n3: remove a live run's time limit (analyst). Idempotent for an unbounded run. */
  async removeAgentRunDeadline(sessionId: string) {
    const response = await this.client.delete(`/agent/sessions/${sessionId}/deadline`);
    return response.data as { ok: boolean; removed: boolean; deadline: null;
      previous?: { base_seconds: number; extended_seconds: number }; hard_limit_seconds?: number };
  }

  async answerAgentSpecialist(sessionId: string, specialistId: string, questionId: string, answer: string) {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/specialists/${specialistId}/answer`, { question_id: questionId, answer });
    return response.data as { delivered: boolean };
  }

  async getAgentDeepenableFindings(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/findings/deepenable`);
    return response.data as { findings: AgentDeepenableFinding[] };
  }

  async deepenAgentFinding(sessionId: string, body: {
    title: string; vuln_type?: string; target?: string; evidence?: string; note?: string; finding_ref?: string;
  }) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/findings/deepen`, body);
    return response.data as AgentDeepenRequest & { run_in_progress: boolean };
  }

  async getAgentSideQuestions(sessionId: string, before?: number) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/side-questions`, {
      params: before ? { before } : undefined,
    });
    return response.data as AgentSideQuestionPage;
  }

  /** f4b: submit (202) and follow the answer with streamAgentSideQuestion. */
  async askAgentSideQuestion(sessionId: string, question: string,
    opts: { specialist?: string; client_request_id?: string } = {}) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/side-questions`, {
      question, ...opts,
    });
    return response.data as AgentSideQuestion;
  }

  async cancelAgentSideQuestion(sessionId: string, requestId: string) {
    const response = await this.client.post(
      `/agent/sessions/${sessionId}/side-questions/${requestId}/cancel`);
    return response.data as AgentSideQuestion;
  }

  async clearAgentSideQuestions(sessionId: string) {
    const response = await this.client.delete(`/agent/sessions/${sessionId}/side-questions`);
    return response.data as { cleared: number };
  }

  /**
   * f4b: the cumulative answer over server-sent events (fetch, so the bearer
   * token is sent). Resolves at a terminal state, a clear, or on abort.
   */
  async streamAgentSideQuestion(sessionId: string, requestId: string,
    onSnapshot: (row: AgentSideQuestion | null) => void, signal: AbortSignal) {
    const token = await this.ensureFreshToken();
    const base = typeof window !== 'undefined' ? '/api/v1' : `${API_URL}/api/v1`;
    const response = await fetch(
      `${base}/agent/sessions/${sessionId}/side-questions/${requestId}/events`, {
        headers: { Accept: 'text/event-stream', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        signal,
      });
    if (!response.ok || !response.body) throw new Error(`Answer stream failed (${response.status})`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let split = buffer.indexOf('\n\n');
      while (split >= 0) {
        const block = buffer.slice(0, split);
        buffer = buffer.slice(split + 2);
        if (block.includes('event: cleared')) onSnapshot(null);
        if (block.includes('event: snapshot')) {
          const data = block.split('\n').find((line) => line.startsWith('data: '));
          if (data) {
            try {
              onSnapshot(JSON.parse(data.slice(6)) as AgentSideQuestion);
            } catch {
              // ignore a malformed event
            }
          }
        }
        split = buffer.indexOf('\n\n');
      }
    }
  }

  async getAgentRunPause(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/pause`);
    return response.data as AgentRunPauseView;
  }

  async pauseAgentRun(sessionId: string, reason = '') {
    const response = await this.client.post(`/agent/sessions/${sessionId}/pause`, { reason });
    return response.data as AgentRunPauseView & { ok: boolean };
  }

  async resumeAgentRun(sessionId: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/resume`);
    return response.data as { ok: boolean; state: string; resume_mode: 'live' | 'rebuilt'; revived?: boolean };
  }

  async getAgentSessionCredentials(sessionId: string) {
    const response = await this.client.get(`/agent/sessions/${sessionId}/credentials`);
    return response.data as { credentials: AgentSessionCredential[] };
  }

  async addAgentSessionCredential(sessionId: string, body: AgentCredentialSecret & {
    name: string; target: string; role?: string; tenant?: string;
  }) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/credentials`, body);
    return response.data as AgentSessionCredential;
  }

  async rotateAgentSessionCredential(sessionId: string, id: string, secret: AgentCredentialSecret) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/credentials/${id}/rotate`, secret);
    return response.data as AgentSessionCredential;
  }

  async approveAgentSessionCredential(sessionId: string, id: string) {
    const response = await this.client.post(`/agent/sessions/${sessionId}/credentials/${id}/approve`);
    return response.data as AgentSessionCredential;
  }

  async deleteAgentSessionCredential(sessionId: string, id: string) {
    await this.client.delete(`/agent/sessions/${sessionId}/credentials/${id}`);
  }

  // ---------------------------------------------------------------------------
  // Reports (PDF/HTML report generation)
  // ---------------------------------------------------------------------------

  async generateAssetReport(
    assetId: number,
    options?: { format?: 'pdf' | 'html' | 'docx'; include_info?: boolean }
  ): Promise<ArrayBuffer> {
    const params: any = {};
    if (options?.format) params.format = options.format;
    if (options?.include_info !== undefined) params.include_info = options.include_info;
    
    const response = await this.client.get(`/reports/assets/${assetId}/report`, {
      params,
      responseType: 'arraybuffer',
    });
    return response.data;
  }

  async generateFindingsReport(
    findingIds: number[],
    options?: { format?: 'pdf' | 'html' | 'docx'; report_title?: string; organization_name?: string }
  ): Promise<ArrayBuffer> {
    const response = await this.client.post(
      '/reports/findings/report',
      {
        finding_ids: findingIds,
        report_title: options?.report_title,
        organization_name: options?.organization_name,
      },
      {
        params: { format: options?.format || 'pdf' },
        responseType: 'arraybuffer',
      }
    );
    return response.data;
  }

  async getAssetFindingsCount(assetId: number) {
    const response = await this.client.get(`/reports/assets/${assetId}/findings/count`);
    return response.data;
  }

  // ── Aegis Oracle ────────────────────────────────────────────────────
  // All Oracle calls go through the ASM backend proxy at /api/v1/oracle/
  // which forwards to the aegis-oracle service on :8742.

  async oracleChat(question: string, history: Array<{ role: 'user' | 'assistant'; content: string }> = []): Promise<{
    answer: string;
    finding?: any;
    iterations?: number;
    trace?: Array<{
      iteration: number;
      thought: string;
      tool_name: string;
      tool_args: Record<string, any>;
      observation: string;
      elapsed_ms: number;
    }>;
  }> {
    const response = await this.client.post('/oracle/chat', { question, history });
    return response.data;
  }

  async oracleAnalyze(cveId: string, assetId: string): Promise<any> {
    const response = await this.client.post('/oracle/analyze', { cve_id: cveId, asset_id: assetId });
    return response.data;
  }

  async oracleGetFindings(cveId?: string, assetId?: string): Promise<{ findings: any[]; count: number }> {
    const params: Record<string, string> = {};
    if (cveId) params.cve_id = cveId;
    if (assetId) params.asset_id = assetId;
    const response = await this.client.get('/oracle/findings', { params });
    return response.data;
  }

  async oracleHealth(): Promise<{ status: string }> {
    const response = await this.client.get('/oracle/health');
    return response.data;
  }

  // CVE-only Phase-A lookup — no asset required. Returns the canonical CVE
  // record, intrinsic analysis (analyst brief, attack path, preconditions,
  // CVSS reconciliation), and observed exploitation evidence.
  async oracleCveLookup(cveId: string): Promise<{
    cve: any;
    analysis: any;
    exploitation: any;
  }> {
    // First-time lookups can trigger upstream CVE ingest (vulnx/NVD) + a
    // fresh Phase A LLM call. Allow 3 minutes; cached subsequent calls
    // return in <1s.
    const response = await this.client.get(`/oracle/cve/${encodeURIComponent(cveId)}`, {
      timeout: 180000,
    });
    return response.data;
  }

  // Trigger Oracle enrichment for a single ASM vulnerability. Picks the
  // strongest path automatically (full /analyze when the vulnerability
  // has an asset, /cve/{id} intrinsic otherwise).
  async oracleEnrichVulnerability(vulnId: number, force = false): Promise<{
    vulnerability_id: number;
    cve_id?: string;
    mode: string;
    enriched_at?: string;
    opes_score?: number;
    opes_category?: string;
    opes_label?: string;
    attack_path_class?: string;
    opes_confidence?: string;
    contextual_assessment?: any;
    exploitation_evidence?: any;
    recommendation_text?: string;
    analyst_brief?: any;
    analysis_status?: string;
    analysis_error?: string;
  }> {
    const response = await this.client.post(
      `/oracle/enrich/${vulnId}`,
      null,
      { params: { force }, timeout: 180000 },
    );
    return response.data;
  }

  // Kick off a bulk-enrich pass over open vulnerabilities. Returns counts
  // synchronously for small batches; queues a background task for large ones.
  async oracleEnrichBatch(limit = 200, force = false, organizationId?: number): Promise<{
    queued: boolean;
    selected: number;
    enriched?: number;
    enriched_generic?: number;
    skipped_cached?: number;
    errors?: number;
    message?: string;
  }> {
    // Synchronous batches can take a while; backend caps the sync size and
    // hands larger batches to a background task. 5 minutes is plenty.
    const response = await this.client.post('/oracle/enrich/batch', {
      limit,
      force,
      organization_id: organizationId,
    }, { timeout: 300000 });
    return response.data;
  }

  // ── Jira Integration ─────────────────────────────────────────────────────

  // ── Jira Integration ─────────────────────────────────────────────────────

  async getJiraIntegration(orgId?: number): Promise<JiraIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get('/integrations/jira', { params });
    return response.data;
  }

  async createJiraIntegration(payload: Partial<JiraIntegration> & { api_token: string; hostname: string; email: string }, orgId?: number): Promise<JiraIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post('/integrations/jira', payload, { params });
    return response.data;
  }

  async updateJiraIntegration(payload: Partial<JiraIntegration> & { api_token?: string }, orgId?: number): Promise<JiraIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.put('/integrations/jira', payload, { params });
    return response.data;
  }

  async deleteJiraIntegration(orgId?: number): Promise<void> {
    const params = orgId ? { org_id: orgId } : {};
    await this.client.delete('/integrations/jira', { params });
  }

  async testJiraConnection(orgId?: number): Promise<{ ok: boolean; message: string; display_name?: string }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post('/integrations/jira/test', undefined, { params });
    return response.data;
  }

  async getJiraProjects(orgId?: number, query?: string): Promise<{ projects: JiraProject[] }> {
    const params: Record<string, string | number> = {};
    if (orgId) params.org_id = orgId;
    if (query && query.trim()) params.query = query.trim();
    const response = await this.client.get('/integrations/jira/projects', { params });
    return response.data;
  }

  async getJiraIssueTypes(projectKey: string, orgId?: number): Promise<{ issue_types: { id: string; name: string; description?: string }[] }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get(`/integrations/jira/projects/${projectKey}/issue-types`, { params });
    return response.data;
  }

  async getJiraIssueTransitions(issueKey: string, orgId?: number): Promise<{ transitions: JiraTransition[] }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get(`/integrations/jira/issues/${issueKey}/transitions`, { params });
    return response.data;
  }

  async createJiraTicket(vulnerabilityId: number, payload: {
    project_key: string;
    issue_type: string;
    include_description?: boolean;
    include_evidence?: boolean;
    include_remediation?: boolean;
    include_references?: boolean;
    include_enrichment?: boolean;
    assignee_account_id?: string;
    extra_labels?: string[];
  }, orgId?: number): Promise<JiraTicket> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(`/integrations/jira/vulnerabilities/${vulnerabilityId}/ticket`, payload, { params });
    return response.data;
  }

  async associateJiraTicket(vulnerabilityId: number, issueKey: string, projectKey?: string, orgId?: number): Promise<JiraTicket> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(`/integrations/jira/vulnerabilities/${vulnerabilityId}/associate`, {
      issue_key: issueKey,
      project_key: projectKey,
    }, { params });
    return response.data;
  }

  async getJiraTicketsForVulnerability(vulnerabilityId: number, orgId?: number): Promise<JiraTicket[]> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get(`/integrations/jira/vulnerabilities/${vulnerabilityId}/tickets`, { params });
    return response.data;
  }

  async disconnectJiraTicket(ticketId: number, orgId?: number): Promise<{ ok: boolean; message: string }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.delete(`/integrations/jira/tickets/${ticketId}`, { params });
    return response.data;
  }

  async refreshJiraTicketStatus(ticketId: number, orgId?: number): Promise<JiraTicket> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(`/integrations/jira/tickets/${ticketId}/refresh`, undefined, { params });
    return response.data;
  }

  async syncJiraVulnerabilityStatus(vulnerabilityId: number, orgId?: number): Promise<{
    ok: boolean; message: string; transitions_executed: string[]; comment_added: boolean;
  }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(`/integrations/jira/vulnerabilities/${vulnerabilityId}/sync`, undefined, { params });
    return response.data;
  }

  // ── ServiceNow Integration ─────────────────────────────────────────────────

  async getServiceNowIntegration(orgId?: number): Promise<ServiceNowIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get('/integrations/servicenow', { params });
    return response.data;
  }

  async createServiceNowIntegration(payload: {
    webhook_url: string;
    username?: string;
    password?: string;
    auto_create_enabled?: boolean;
    auto_create_min_severity?: string;
    sync_enabled?: boolean;
    table_name?: string;
    close_state?: string;
    reopen_state?: string;
    remote_closed_states?: string[];
    validate_on_remote_close?: boolean;
    accept_close_as?: string;
  }, orgId?: number): Promise<ServiceNowIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post('/integrations/servicenow', payload, { params });
    return response.data;
  }

  async updateServiceNowIntegration(payload: {
    webhook_url?: string;
    username?: string;
    password?: string;
    is_active?: boolean;
    auto_create_enabled?: boolean;
    auto_create_min_severity?: string;
    sync_enabled?: boolean;
    table_name?: string;
    close_state?: string;
    reopen_state?: string;
    remote_closed_states?: string[];
    validate_on_remote_close?: boolean;
    accept_close_as?: string;
  }, orgId?: number): Promise<ServiceNowIntegration> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.put('/integrations/servicenow', payload, { params });
    return response.data;
  }

  async deleteServiceNowIntegration(orgId?: number): Promise<void> {
    const params = orgId ? { org_id: orgId } : {};
    await this.client.delete('/integrations/servicenow', { params });
  }

  async testServiceNowConnection(orgId?: number): Promise<{
    ok: boolean;
    message: string;
    http_status?: number;
    table_api_ok?: boolean;
  }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post('/integrations/servicenow/test', undefined, { params });
    return response.data;
  }

  async pushServiceNowVulnerability(vulnerabilityId: number, payload: {
    include_description?: boolean;
    include_evidence?: boolean;
    include_remediation?: boolean;
    include_references?: boolean;
    include_enrichment?: boolean;
  } = {}, orgId?: number): Promise<ServiceNowDelivery> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(
      `/integrations/servicenow/vulnerabilities/${vulnerabilityId}/push`,
      payload,
      { params },
    );
    return response.data;
  }

  async getServiceNowDeliveriesForVulnerability(vulnerabilityId: number, orgId?: number): Promise<ServiceNowDelivery[]> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.get(
      `/integrations/servicenow/vulnerabilities/${vulnerabilityId}/deliveries`,
      { params },
    );
    return response.data;
  }

  async disconnectServiceNowDelivery(deliveryId: number, orgId?: number): Promise<{ ok: boolean; message: string }> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.delete(`/integrations/servicenow/deliveries/${deliveryId}`, { params });
    return response.data;
  }

  async associateServiceNowDelivery(
    vulnerabilityId: number,
    payload: { sys_id?: string; number?: string },
    orgId?: number,
  ): Promise<ServiceNowDelivery> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(
      `/integrations/servicenow/vulnerabilities/${vulnerabilityId}/associate`,
      payload,
      { params },
    );
    return response.data;
  }

  async refreshServiceNowDelivery(deliveryId: number, orgId?: number): Promise<ServiceNowSyncResult> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(
      `/integrations/servicenow/deliveries/${deliveryId}/refresh`,
      undefined,
      { params },
    );
    return response.data;
  }

  async syncServiceNowVulnerability(vulnerabilityId: number, orgId?: number): Promise<ServiceNowSyncResult> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post(
      `/integrations/servicenow/vulnerabilities/${vulnerabilityId}/sync`,
      undefined,
      { params },
    );
    return response.data;
  }

  async pullServiceNowDeliveries(orgId?: number): Promise<ServiceNowSyncResult> {
    const params = orgId ? { org_id: orgId } : {};
    const response = await this.client.post('/integrations/servicenow/pull', undefined, { params });
    return response.data;
  }

  // ── Censys ASM Integration ─────────────────────────────────────────────────

  async getCensysIntegrations(): Promise<CensysIntegration[]> {
    const response = await this.client.get('/integrations/censys');
    return response.data;
  }

  async createCensysIntegration(payload: {
    workspace_name: string;
    api_key: string;
    import_vulnerabilities: boolean;
    import_assets: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<CensysIntegration> {
    const response = await this.client.post('/integrations/censys', payload);
    return response.data;
  }

  async updateCensysIntegration(id: number, payload: {
    workspace_name?: string;
    api_key?: string;
    import_vulnerabilities?: boolean;
    import_assets?: boolean;
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<CensysIntegration> {
    const response = await this.client.put(`/integrations/censys/${id}`, payload);
    return response.data;
  }

  async deleteCensysIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/censys/${id}`);
  }

  async testCensysConnection(id: number): Promise<{ ok: boolean; message: string; workspace_id?: string }> {
    const response = await this.client.post(`/integrations/censys/${id}/test`);
    return response.data;
  }

  async syncCensysIntegration(id: number): Promise<CensysSyncResult> {
    const response = await this.client.post(`/integrations/censys/${id}/sync`);
    return response.data;
  }

  // ── Wiz Integration ────────────────────────────────────────────────────────

  async getWizIntegrations(): Promise<WizIntegration[]> {
    const response = await this.client.get('/integrations/wiz');
    return response.data;
  }

  async createWizIntegration(payload: {
    connection_name: string;
    api_endpoint: string;
    auth_url?: string;
    audience?: string;
    client_id: string;
    client_secret: string;
    import_assets: boolean;
    import_vulnerabilities: boolean;
    internet_exposed_only: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<WizIntegration> {
    const response = await this.client.post('/integrations/wiz', payload);
    return response.data;
  }

  async updateWizIntegration(id: number, payload: Partial<{
    connection_name: string;
    api_endpoint: string;
    auth_url: string;
    audience: string;
    client_id: string;
    client_secret: string;
    import_assets: boolean;
    import_vulnerabilities: boolean;
    internet_exposed_only: boolean;
    is_active: boolean;
    continuous_sync_enabled: boolean;
    sync_interval_minutes: number;
  }>): Promise<WizIntegration> {
    const response = await this.client.put(`/integrations/wiz/${id}`, payload);
    return response.data;
  }

  async deleteWizIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/wiz/${id}`);
  }

  async testWizConnection(id: number): Promise<{ ok: boolean; message: string; findings_accessible: boolean }> {
    const response = await this.client.post(`/integrations/wiz/${id}/test`);
    return response.data;
  }

  async syncWizIntegration(id: number): Promise<WizSyncResult> {
    const response = await this.client.post(`/integrations/wiz/${id}/sync`);
    return response.data;
  }

  async getWizApplicationEndpoints(
    id: number,
    params: { limit?: number; offset?: number; ai_only?: boolean; exposure_level?: string } = {},
  ): Promise<WizApplicationEndpointPage> {
    const response = await this.client.get(`/integrations/wiz/${id}/endpoints`, { params });
    return response.data;
  }

  // ── Tenable VM Integration ─────────────────────────────────────────────────

  async getTenableIntegrations(): Promise<TenableIntegration[]> {
    const response = await this.client.get('/integrations/tenable');
    return response.data;
  }

  async createTenableIntegration(payload: {
    connection_name: string;
    base_url: string;
    access_key: string;
    secret_key: string;
    import_assets: boolean;
    import_vulnerabilities: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<TenableIntegration> {
    const response = await this.client.post('/integrations/tenable', payload);
    return response.data;
  }

  async updateTenableIntegration(id: number, payload: Partial<{
    connection_name: string;
    base_url: string;
    access_key: string;
    secret_key: string;
    import_assets: boolean;
    import_vulnerabilities: boolean;
    is_active: boolean;
    continuous_sync_enabled: boolean;
    sync_interval_minutes: number;
  }>): Promise<TenableIntegration> {
    const response = await this.client.put(`/integrations/tenable/${id}`, payload);
    return response.data;
  }

  async deleteTenableIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/tenable/${id}`);
  }

  async testTenableConnection(id: number): Promise<{ ok: boolean; message: string; assets_export_ok: boolean; vulns_export_ok: boolean }> {
    const response = await this.client.post(`/integrations/tenable/${id}/test`);
    return response.data;
  }

  async syncTenableIntegration(id: number): Promise<TenableSyncResult> {
    const response = await this.client.post(`/integrations/tenable/${id}/sync`);
    return response.data;
  }

  // ── CrowdStrike Falcon Exposure Management ───────────────────────────────

  async getCrowdStrikeIntegrations(): Promise<CrowdStrikeIntegration[]> {
    const response = await this.client.get('/integrations/crowdstrike');
    return response.data;
  }

  async createCrowdStrikeIntegration(payload: {
    connection_name: string;
    cloud_region: CrowdStrikeIntegration['cloud_region'];
    client_id: string;
    client_secret: string;
    import_external_assets: boolean;
    import_hosts: boolean;
    import_spotlight: boolean;
    continuous_sync_enabled: boolean;
    sync_interval_minutes: number;
  }): Promise<CrowdStrikeIntegration> {
    const response = await this.client.post('/integrations/crowdstrike', payload);
    return response.data;
  }

  async updateCrowdStrikeIntegration(id: number, payload: Partial<{
    connection_name: string;
    cloud_region: CrowdStrikeIntegration['cloud_region'];
    client_id: string;
    client_secret: string;
    import_external_assets: boolean;
    import_hosts: boolean;
    import_spotlight: boolean;
    is_active: boolean;
    continuous_sync_enabled: boolean;
    sync_interval_minutes: number;
  }>): Promise<CrowdStrikeIntegration> {
    const response = await this.client.put(`/integrations/crowdstrike/${id}`, payload);
    return response.data;
  }

  async deleteCrowdStrikeIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/crowdstrike/${id}`);
  }

  async testCrowdStrikeIntegration(id: number): Promise<{ ok: boolean; message: string }> {
    const response = await this.client.post(`/integrations/crowdstrike/${id}/test`);
    return response.data;
  }

  async syncCrowdStrikeIntegration(id: number): Promise<CrowdStrikeSyncResult> {
    const response = await this.client.post(`/integrations/crowdstrike/${id}/sync`);
    return response.data;
  }

  // ── HackerOne Integration ──────────────────────────────────────────────────

  async getHackerOneIntegrations(orgId?: number): Promise<HackerOneIntegration[]> {
    const params = orgId ? { org_id: orgId } : undefined;
    const response = await this.client.get('/integrations/hackerone', { params });
    return response.data;
  }

  async createHackerOneIntegration(payload: {
    connection_name: string;
    api_identifier: string;
    api_token: string;
    import_vulnerabilities: boolean;
    import_scopes: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<HackerOneIntegration> {
    const response = await this.client.post('/integrations/hackerone', payload);
    return response.data;
  }

  async updateHackerOneIntegration(id: number, payload: {
    connection_name?: string;
    api_identifier?: string;
    api_token?: string;
    import_vulnerabilities?: boolean;
    import_scopes?: boolean;
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<HackerOneIntegration> {
    const response = await this.client.put(`/integrations/hackerone/${id}`, payload);
    return response.data;
  }

  async deleteHackerOneIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/hackerone/${id}`);
  }

  async testHackerOneConnection(id: number): Promise<{ ok: boolean; message: string; program_count?: number }> {
    const response = await this.client.post(`/integrations/hackerone/${id}/test`);
    return response.data;
  }

  async syncHackerOneIntegration(id: number): Promise<HackerOneSyncResult> {
    const response = await this.client.post(`/integrations/hackerone/${id}/sync`);
    return response.data;
  }

  async associateHackerOneReport(
    vulnerabilityId: number,
    reportIdOrUrl: string,
    orgId?: number,
    integrationId?: number,
  ): Promise<HackerOneReportLink> {
    const params = orgId ? { org_id: orgId } : undefined;
    const response = await this.client.post(
      `/integrations/hackerone/vulnerabilities/${vulnerabilityId}/associate`,
      {
        report_id_or_url: reportIdOrUrl,
        ...(integrationId ? { integration_id: integrationId } : {}),
      },
      { params },
    );
    return response.data;
  }

  async getHackerOneReportsForVulnerability(
    vulnerabilityId: number,
    orgId?: number,
  ): Promise<HackerOneReportLink[]> {
    const params = orgId ? { org_id: orgId } : undefined;
    const response = await this.client.get(
      `/integrations/hackerone/vulnerabilities/${vulnerabilityId}/reports`,
      { params },
    );
    return response.data;
  }

  async disconnectHackerOneReport(linkId: number, orgId?: number): Promise<{ ok: boolean; message: string }> {
    const params = orgId ? { org_id: orgId } : undefined;
    const response = await this.client.delete(`/integrations/hackerone/reports/${linkId}`, { params });
    return response.data;
  }

  async refreshHackerOneReport(linkId: number, orgId?: number): Promise<HackerOneReportLink> {
    const params = orgId ? { org_id: orgId } : undefined;
    const response = await this.client.post(
      `/integrations/hackerone/reports/${linkId}/refresh`,
      undefined,
      { params },
    );
    return response.data;
  }

  // ── Akamai WAF Integration ─────────────────────────────────────────────────

  async getAkamaiIntegrations(): Promise<AkamaiIntegration[]> {
    const response = await this.client.get('/integrations/akamai');
    return response.data;
  }

  async createAkamaiIntegration(payload: {
    connection_name: string;
    api_host: string;
    client_token: string;
    client_secret: string;
    access_token: string;
    import_configurations: boolean;
    import_hostnames: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<AkamaiIntegration> {
    const response = await this.client.post('/integrations/akamai', payload);
    return response.data;
  }

  async updateAkamaiIntegration(id: number, payload: {
    connection_name?: string;
    api_host?: string;
    client_token?: string;
    client_secret?: string;
    access_token?: string;
    import_configurations?: boolean;
    import_hostnames?: boolean;
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<AkamaiIntegration> {
    const response = await this.client.put(`/integrations/akamai/${id}`, payload);
    return response.data;
  }

  async deleteAkamaiIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/akamai/${id}`);
  }

  async testAkamaiConnection(id: number): Promise<{ ok: boolean; message: string; configs_found?: number }> {
    const response = await this.client.post(`/integrations/akamai/${id}/test`);
    return response.data;
  }

  async syncAkamaiIntegration(id: number): Promise<AkamaiSyncResult> {
    const response = await this.client.post(`/integrations/akamai/${id}/sync`);
    return response.data;
  }

  // ── Palo Alto Panorama Integration ─────────────────────────────────────────

  async getPanoramaIntegrations(): Promise<PanoramaIntegration[]> {
    const response = await this.client.get('/integrations/panorama');
    return response.data;
  }

  async createPanoramaIntegration(payload: {
    name: string;
    connection_mode?: PanoramaConnectionMode;
    panorama_host?: string | null;
    api_key?: string | null;
    device_group?: string | null;
    api_version?: string;
    verify_ssl?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<PanoramaIntegration> {
    const response = await this.client.post('/integrations/panorama', payload);
    return response.data;
  }

  async updatePanoramaIntegration(id: number, payload: {
    name?: string;
    connection_mode?: PanoramaConnectionMode;
    panorama_host?: string | null;
    api_key?: string;
    device_group?: string | null;
    api_version?: string;
    verify_ssl?: boolean;
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<PanoramaIntegration> {
    const response = await this.client.put(`/integrations/panorama/${id}`, payload);
    return response.data;
  }

  async deletePanoramaIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/panorama/${id}`);
  }

  async testPanoramaConnection(id: number): Promise<{ ok: boolean; message: string; address_count?: number }> {
    const response = await this.client.post(`/integrations/panorama/${id}/test`);
    return response.data;
  }

  async uploadPanoramaConfigExport(id: number, file: File, sync = true): Promise<PanoramaUploadResult> {
    const form = new FormData();
    form.append('file', file);
    const response = await this.client.post(`/integrations/panorama/${id}/upload`, form, {
      params: { sync },
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  }

  async syncPanoramaIntegration(id: number): Promise<PanoramaSyncResult> {
    const response = await this.client.post(`/integrations/panorama/${id}/sync`);
    return response.data;
  }

  // ── F5 BIG-IP Reachability Integration ─────────────────────────────────────

  async getF5Integrations(): Promise<F5Integration[]> {
    const response = await this.client.get('/integrations/f5');
    return response.data;
  }

  async createF5Integration(payload: {
    name: string;
    bigip_host: string;
    username: string;
    password: string;
    partition?: string | null;
    verify_ssl?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<F5Integration> {
    const response = await this.client.post('/integrations/f5', payload);
    return response.data;
  }

  async updateF5Integration(id: number, payload: {
    name?: string;
    bigip_host?: string;
    username?: string;
    password?: string;
    partition?: string | null;
    verify_ssl?: boolean;
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<F5Integration> {
    const response = await this.client.put(`/integrations/f5/${id}`, payload);
    return response.data;
  }

  async deleteF5Integration(id: number): Promise<void> {
    await this.client.delete(`/integrations/f5/${id}`);
  }

  async testF5Connection(id: number): Promise<{ ok: boolean; message: string; virtual_count?: number }> {
    const response = await this.client.post(`/integrations/f5/${id}/test`);
    return response.data;
  }

  async syncF5Integration(id: number): Promise<F5SyncResult> {
    const response = await this.client.post(`/integrations/f5/${id}/sync`);
    return response.data;
  }

  // ── NetBrain Configuration Evidence Integration ───────────────────────────

  async getNetBrainIntegrations(): Promise<NetBrainIntegration[]> {
    const response = await this.client.get('/integrations/netbrain');
    return response.data;
  }

  async createNetBrainIntegration(payload: {
    name: string;
    base_url: string;
    username: string;
    password: string;
    authentication_id?: string | null;
    tenant_id: string;
    domain_id: string;
    verify_ssl?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
    max_config_age_hours?: number;
    auto_mitigate_enabled?: boolean;
  }): Promise<NetBrainIntegration> {
    const response = await this.client.post('/integrations/netbrain', payload);
    return response.data;
  }

  async updateNetBrainIntegration(id: number, payload: Partial<{
    name: string;
    base_url: string;
    username: string;
    password: string;
    authentication_id: string | null;
    tenant_id: string;
    domain_id: string;
    verify_ssl: boolean;
    is_active: boolean;
    continuous_sync_enabled: boolean;
    sync_interval_minutes: number;
    max_config_age_hours: number;
    auto_mitigate_enabled: boolean;
  }>): Promise<NetBrainIntegration> {
    const response = await this.client.put(`/integrations/netbrain/${id}`, payload);
    return response.data;
  }

  async deleteNetBrainIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/netbrain/${id}`);
  }

  async testNetBrainConnection(id: number): Promise<{ ok: boolean; message: string; device_count?: number }> {
    const response = await this.client.post(`/integrations/netbrain/${id}/test`);
    return response.data;
  }

  async assessNetBrainFindings(id: number): Promise<NetBrainAssessmentResult> {
    const response = await this.client.post(`/integrations/netbrain/${id}/assess`);
    return response.data;
  }

  // ── Cloudflare WAF Integration ─────────────────────────────────────────────

  async getCloudflareIntegrations(): Promise<CloudflareIntegration[]> {
    const response = await this.client.get('/integrations/cloudflare');
    return response.data;
  }

  async createCloudflareIntegration(payload: {
    connection_name: string;
    api_token: string;
    zones?: string[];
    scanner_ips?: string[];
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<CloudflareIntegration> {
    const response = await this.client.post('/integrations/cloudflare', payload);
    return response.data;
  }

  async updateCloudflareIntegration(id: number, payload: {
    connection_name?: string;
    api_token?: string;
    zones?: string[];
    scanner_ips?: string[];
    is_active?: boolean;
    continuous_sync_enabled?: boolean;
    sync_interval_minutes?: number;
  }): Promise<CloudflareIntegration> {
    const response = await this.client.put(`/integrations/cloudflare/${id}`, payload);
    return response.data;
  }

  async deleteCloudflareIntegration(id: number): Promise<void> {
    await this.client.delete(`/integrations/cloudflare/${id}`);
  }

  async testCloudflareConnection(id: number): Promise<{ ok: boolean; message: string; zones_found?: number }> {
    const response = await this.client.post(`/integrations/cloudflare/${id}/test`);
    return response.data;
  }

  async syncCloudflareIntegration(id: number): Promise<CloudflareSyncResult> {
    const response = await this.client.post(`/integrations/cloudflare/${id}/sync`);
    return response.data;
  }

  // ---------------------------------------------------------------------------
  // Judah Loom — DAG workflow builder
  // ---------------------------------------------------------------------------

  async getWorkflowTools() {
    const response = await this.client.get('/workflow-tools');
    return response.data;
  }

  async getWorkflows(params?: { organization_id?: number; kind?: string; seed_library?: boolean }) {
    const response = await this.client.get('/workflows', { params });
    return response.data;
  }

  async getWorkflow(id: number) {
    const response = await this.client.get(`/workflows/${id}`);
    return response.data;
  }

  async createWorkflow(data: {
    name: string;
    description?: string;
    kind?: string;
    organization_id: number;
    graph?: { nodes: any[]; edges: any[]; viewport?: any };
    input_ports?: any[];
    output_ports?: any[];
  }) {
    const response = await this.client.post('/workflows', data);
    return response.data;
  }

  /** Agent drafts a step plan for a goal. Nothing is saved. */
  async draftWorkflowPlan(goal: string, organizationId?: number) {
    const response = await this.client.post(
      '/workflows/plan',
      { goal, organization_id: organizationId },
      { timeout: 150000 }
    );
    return response.data as { plan: any; warnings: string[]; organization_id: number };
  }

  /** Keep a plan card in the agent chat so it survives a reload. */
  async saveWorkflowPlanMessage(
    sessionId: string,
    planId: string,
    data: { goal: string; organization_id: number; plan: any; warnings: string[]; saved_workflow_id?: number }
  ) {
    await this.client.put(
      `/agent/conversations/${encodeURIComponent(sessionId)}/workflow-plans/${encodeURIComponent(planId)}`,
      data
    );
  }

  /** Save an agent plan as a workflow in the builder. */
  async createWorkflowFromPlan(organizationId: number, plan: any, name?: string) {
    const response = await this.client.post('/workflows/from-plan', {
      organization_id: organizationId,
      plan,
      name,
    });
    return response.data as { workflow: { id: number; name: string }; warnings: string[] };
  }

  async updateWorkflow(id: number, data: { name?: string; description?: string }) {
    const response = await this.client.patch(`/workflows/${id}`, data);
    return response.data;
  }

  async deleteWorkflow(id: number) {
    await this.client.delete(`/workflows/${id}`);
  }

  async saveWorkflowVersion(
    workflowId: number,
    data: { graph: { nodes: any[]; edges: any[]; viewport?: any }; input_ports?: any[]; output_ports?: any[] }
  ) {
    const response = await this.client.post(`/workflows/${workflowId}/versions`, data);
    return response.data;
  }

  async seedWorkflowLibrary(organizationId?: number) {
    const response = await this.client.post('/workflows/seed-library', null, {
      params: organizationId ? { organization_id: organizationId } : {},
    });
    return response.data;
  }

  async runWorkflow(
    workflowId: number,
    data?: { inputs?: Record<string, any>; continue_on_error?: boolean; version_id?: number }
  ) {
    const response = await this.client.post(`/workflows/${workflowId}/run`, data || {});
    return response.data;
  }

  async getWorkflowRuns(params?: { organization_id?: number; workflow_id?: number; limit?: number }) {
    const response = await this.client.get('/workflow-runs', { params });
    return response.data;
  }

  async getWorkflowRun(runId: number) {
    const response = await this.client.get(`/workflow-runs/${runId}`);
    return response.data;
  }

  async cancelWorkflowRun(runId: number) {
    const response = await this.client.post(`/workflow-runs/${runId}/cancel`);
    return response.data;
  }

  async getWorkflowScripts(organizationId?: number) {
    const response = await this.client.get('/workflow-scripts', {
      params: organizationId ? { organization_id: organizationId } : {},
    });
    return response.data;
  }

  async createWorkflowScript(data: {
    name: string;
    description?: string;
    language?: string;
    source?: string;
    organization_id: number;
    input_ports?: any[];
    output_ports?: any[];
    params_schema?: Record<string, any>;
  }) {
    const response = await this.client.post('/workflow-scripts', data);
    return response.data;
  }

  async updateWorkflowScript(id: number, data: Record<string, any>) {
    const response = await this.client.patch(`/workflow-scripts/${id}`, data);
    return response.data;
  }

  async deleteWorkflowScript(id: number) {
    await this.client.delete(`/workflow-scripts/${id}`);
  }

  getWorkflowArtifactContentUrl(artifactId: number) {
    return `${this.client.defaults.baseURL}/workflow-artifacts/${artifactId}/content`;
  }
}

export const api = new ApiClient();
export default api;
