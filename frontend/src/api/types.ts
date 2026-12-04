export type Role = 'ADMIN' | 'REVIEWER' | 'OPERATOR' | 'VIEWER';

export type CallStatus = 'PENDING' | 'PROCESSING' | 'COMPLETED' | 'FAILED';

export type Speaker = 'CUSTOMER' | 'AI_AGENT' | 'HUMAN_AGENT' | 'SYSTEM';

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ReviewStatus = 'CONFIRMED' | 'FALSE_POSITIVE' | 'NEEDS_INVESTIGATION';

export type WorkflowState = 'OPEN' | 'IN_REVIEW' | 'RESOLVED';

export type DetectorSource = 'DETERMINISTIC' | 'LLM' | string;

export interface UserInfo {
  id: string;
  username: string;
  role: Role;
  is_active: boolean;
}

export interface UserResponse extends UserInfo {
  created_at: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserInfo;
}

export interface TranscriptTurnInput {
  speaker: Speaker;
  content: string;
  timestamp?: string | null;
}

export interface CallCreateRequest {
  turns: TranscriptTurnInput[];
  audio_metadata?: Record<string, unknown> | null;
}

export interface CallResponse {
  id: string;
  status: CallStatus;
  idempotency_key: string;
  event_published: boolean;
  duplicate: boolean;
}

export interface CallListResponse {
  items: CallResponse[];
  total: number;
}

export interface CallDetailResponse extends CallResponse {
  created_at: string;
  turns: TranscriptTurnInput[];
  audio_metadata: Record<string, unknown> | null;
}

export interface AuditListItem {
  audit_job_id: string;
  call_id: string;
  call_status: CallStatus;
  job_status: string;
  risk_score: number | null;
  violation_count: number;
  critical_count: number;
  invariants_passed: boolean;
  created_at: string;
}

export interface AuditListResponse {
  items: AuditListItem[];
  total: number;
}

export interface AuditTurnDetail {
  id: string;
  sequence_number: number;
  speaker: Speaker;
  occurred_at: string | null;
  original_content: string;
  normalized_content: string;
}

export interface AuditJobSummary {
  id: string;
  status: string;
  attempt_count: number;
  created_at: string;
}

export interface PolicySnapshotEntry {
  policy_id?: string;
  policy_version_id?: string;
  version?: number;
  enabled?: boolean;
}

export interface LLMSummary {
  provider?: string;
  model?: string;
  fallback_used?: boolean;
  summary?: string;
  rationale?: string;
  contextual_notes?: string[];
  blocked_suppression_attempts?: unknown[];
  [key: string]: unknown;
}

export interface AuditResultDetail {
  id: string;
  risk_score: number | null;
  policy_snapshot: Record<string, PolicySnapshotEntry>;
  deterministic_summary: Record<string, unknown>;
  llm_summary: LLMSummary | null;
}

export interface HumanReviewSummary {
  id: string;
  status: ReviewStatus;
  workflow_state: WorkflowState | string;
  reviewer_id: string;
  assigned_to: string | null;
  comments: string | null;
  reviewed_at: string | null;
  updated_at: string;
}

export interface ViolationOffset {
  turn_sequence: number;
  start: number;
  end: number;
  excerpt: string;
}

export interface ViolationEvidenceMetadata {
  turn_ids?: string[];
  turn_sequences?: number[];
  speaker?: string | null;
  matched_excerpts?: string[];
  offsets?: ViolationOffset[];
  policy_key?: string;
  policy_version?: number;
  [key: string]: unknown;
}

export interface ViolationDetail {
  id: string;
  audit_result_id: string;
  policy_version_id: string | null;
  policy_key: string | null;
  policy_version: number | null;
  rule_key: string | null;
  detector_source: DetectorSource;
  severity: Severity;
  turn_id: string | null;
  turn_sequence: number | null;
  evidence: string;
  evidence_metadata: ViolationEvidenceMetadata;
  explanation: string;
  suppressed: boolean;
  created_at: string;
  human_review: HumanReviewSummary | null;
}

export interface InvariantCheckDetail {
  id: string;
  invariant_key: string;
  passed: boolean;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  event_type: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface CallAuditDetailResponse {
  call: CallDetailResponse;
  turns: AuditTurnDetail[];
  audit_job: AuditJobSummary | null;
  audit_result: AuditResultDetail | null;
  violations: ViolationDetail[];
  invariant_checks: InvariantCheckDetail[];
  audit_logs: AuditLogEntry[];
}

export interface PolicyConfiguration {
  rule_type: string;
  severity: Severity;
  description: string;
  target_speakers: Speaker[];
  patterns?: Array<Record<string, unknown>>;
  exclusion_patterns?: string[];
  trigger_patterns?: string[];
  required_patterns?: string[];
  consent_patterns?: string[];
  parameters?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface PolicySummary {
  id: string;
  policy_key: string;
  name: string;
  enabled: boolean;
  latest_version: number;
  latest_version_id: string;
  configuration: PolicyConfiguration;
  version_count: number;
  updated_at: string;
}

export interface PolicyListResponse {
  items: PolicySummary[];
  total: number;
}

export interface PolicyVersionItem {
  id: string;
  version: number;
  configuration: PolicyConfiguration;
  created_at: string;
}

export interface PolicyDetail extends PolicySummary {
  versions: PolicyVersionItem[];
}

export interface PolicyUpdateRequest {
  name?: string;
  enabled?: boolean;
}

export interface PolicyVersionCreateRequest {
  configuration: PolicyConfiguration;
}

export interface ReviewItemResponse {
  violation: ViolationDetail;
  call_id: string;
  audit_job_id: string;
  review: HumanReviewSummary | null;
}

export interface ReviewListResponse {
  items: ReviewItemResponse[];
  total: number;
}

export interface ReviewDecisionRequest {
  status: ReviewStatus;
  comments?: string | null;
}

export interface MetricsSummaryResponse {
  total_calls: number;
  calls_by_status: Record<string, number>;
  total_audits: number;
  average_risk_score: number;
  total_violations: number;
  violations_by_severity: Record<string, number>;
  violations_by_policy: Record<string, number>;
  invariant_checks_total: number;
  invariant_failures_total: number;
  invariant_pass_rate: number;
  reviews_pending: number;
  reviews_by_status: Record<string, number>;
  outbox_pending_count: number;
  outbox_published_count: number;
}

export interface MetricTimeseriesPoint {
  id: string;
  metric_name: string;
  value: number;
  recorded_at: string;
}

export interface MetricsTimeseriesResponse {
  items: MetricTimeseriesPoint[];
  total: number;
}
