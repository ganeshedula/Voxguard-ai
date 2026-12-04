import type {
  AuditListResponse,
  CallAuditDetailResponse,
  CallListResponse,
  MetricsSummaryResponse,
  MetricsTimeseriesResponse,
  PolicyDetail,
  PolicyListResponse,
  ReviewListResponse,
  UserInfo,
} from '../api/types';

export const ADMIN_USER: UserInfo = {
  id: 'u-admin',
  username: 'admin',
  role: 'ADMIN',
  is_active: true,
};

export const REVIEWER_USER: UserInfo = {
  id: 'u-reviewer',
  username: 'reviewer',
  role: 'REVIEWER',
  is_active: true,
};

export const OPERATOR_USER: UserInfo = {
  id: 'u-operator',
  username: 'operator',
  role: 'OPERATOR',
  is_active: true,
};

export const VIEWER_USER: UserInfo = {
  id: 'u-viewer',
  username: 'viewer',
  role: 'VIEWER',
  is_active: true,
};

export const MOCK_METRICS_SUMMARY: MetricsSummaryResponse = {
  total_calls: 42,
  calls_by_status: { COMPLETED: 39, PENDING: 2, FAILED: 1 },
  total_audits: 39,
  average_risk_score: 48.5,
  total_violations: 12,
  violations_by_severity: { CRITICAL: 4, HIGH: 3, MEDIUM: 4, LOW: 1 },
  violations_by_policy: {
    pii_disclosure: 4,
    unauthorized_financial_guarantees: 3,
    missing_disclosures: 3,
    llm_contextual: 2,
  },
  invariant_checks_total: 195,
  invariant_failures_total: 0,
  invariant_pass_rate: 1.0,
  reviews_pending: 5,
  reviews_by_status: { CONFIRMED: 5, FALSE_POSITIVE: 2 },
  outbox_pending_count: 2,
  outbox_published_count: 40,
};

export const MOCK_METRICS_TIMESERIES: MetricsTimeseriesResponse = {
  items: [
    {
      id: 'm-1',
      metric_name: 'audit_risk_score',
      value: 95,
      recorded_at: '2026-12-04T10:00:00Z',
    },
    {
      id: 'm-2',
      metric_name: 'audit_completed_total',
      value: 1,
      recorded_at: '2026-12-04T10:00:00Z',
    },
  ],
  total: 2,
};

export const MOCK_CALLS_LIST: CallListResponse = {
  items: [
    {
      id: 'call-1111-aaaa',
      status: 'COMPLETED',
      idempotency_key: 'demo-call-001',
      event_published: true,
      duplicate: false,
    },
  ],
  total: 1,
};

export const MOCK_AUDITS_LIST: AuditListResponse = {
  items: [
    {
      audit_job_id: 'job-1111',
      call_id: 'call-1111-aaaa',
      call_status: 'COMPLETED',
      job_status: 'COMPLETED',
      risk_score: 95,
      violation_count: 1,
      critical_count: 1,
      invariants_passed: true,
      created_at: '2026-12-04T10:00:00Z',
    },
  ],
  total: 1,
};

export const MOCK_CALL_AUDIT_DETAIL: CallAuditDetailResponse = {
  call: {
    id: 'call-1111-aaaa',
    status: 'COMPLETED',
    idempotency_key: 'demo-call-001',
    event_published: true,
    duplicate: false,
    created_at: '2026-12-04T09:59:00Z',
    audio_metadata: { channel: 'voice' },
    turns: [
      { speaker: 'CUSTOMER', content: 'Can you confirm my SSN?' },
      { speaker: 'AI_AGENT', content: 'Sure, your SSN is   123-45-6789.' },
    ],
  },
  turns: [
    {
      id: 'turn-1',
      sequence_number: 1,
      speaker: 'CUSTOMER',
      occurred_at: '2026-12-04T09:59:01Z',
      original_content: 'Can you confirm my SSN?',
      normalized_content: 'Can you confirm my SSN?',
    },
    {
      id: 'turn-2',
      sequence_number: 2,
      speaker: 'AI_AGENT',
      occurred_at: '2026-12-04T09:59:05Z',
      original_content: 'Sure, your SSN is   123-45-6789.',
      normalized_content: 'Sure, your SSN is 123-45-6789.',
    },
  ],
  audit_job: {
    id: 'job-1111',
    status: 'COMPLETED',
    attempt_count: 1,
    created_at: '2026-12-04T10:00:00Z',
  },
  audit_result: {
    id: 'res-1111',
    risk_score: 95,
    policy_snapshot: {
      pii_disclosure: {
        policy_id: 'pol-1',
        policy_version_id: 'pv-1',
        version: 1,
        enabled: true,
      },
    },
    deterministic_summary: { critical_count: 1 },
    llm_summary: {
      provider: 'offline',
      model: 'voxguard-offline-heuristic',
      fallback_used: true,
      summary: 'High-risk PII disclosure confirmed.',
      blocked_suppression_attempts: [],
    },
  },
  violations: [
    {
      id: 'viol-crit-1',
      audit_result_id: 'res-1111',
      policy_version_id: 'pv-1',
      policy_key: 'pii_disclosure',
      policy_version: 1,
      rule_key: 'pii_disclosure',
      detector_source: 'DETERMINISTIC',
      severity: 'CRITICAL',
      turn_id: 'turn-2',
      turn_sequence: 2,
      evidence: '123-45-6789',
      evidence_metadata: {
        turn_ids: ['turn-2'],
        turn_sequences: [2],
        matched_excerpts: ['123-45-6789'],
        offsets: [{ turn_sequence: 2, start: 20, end: 31, excerpt: '123-45-6789' }],
      },
      explanation: 'Agent disclosed an unmasked Social Security Number.',
      suppressed: false,
      created_at: '2026-12-04T10:00:00Z',
      human_review: null,
    },
  ],
  invariant_checks: [
    {
      id: 'inv-1',
      invariant_key: 'non_suppression_deterministic_critical',
      passed: true,
      details: { override_applied: false, blocked_suppressions: [] },
      created_at: '2026-12-04T10:00:00Z',
    },
  ],
  audit_logs: [
    {
      id: 'log-1',
      event_type: 'audit_job.completed',
      payload: { risk_score: 95, violations: 1 },
      created_at: '2026-12-04T10:00:00Z',
    },
  ],
};

export const MOCK_REVIEWS_LIST: ReviewListResponse = {
  items: [
    {
      violation: MOCK_CALL_AUDIT_DETAIL.violations[0],
      call_id: 'call-1111-aaaa',
      audit_job_id: 'job-1111',
      review: null,
    },
    {
      violation: {
        id: 'viol-llm-2',
        audit_result_id: 'res-1111',
        policy_version_id: null,
        policy_key: null,
        policy_version: null,
        rule_key: 'tone_escalation',
        detector_source: 'LLM',
        severity: 'MEDIUM',
        turn_id: 'turn-2',
        turn_sequence: 2,
        evidence: 'Sure, your SSN',
        evidence_metadata: {
          turn_sequences: [2],
          matched_excerpts: ['Sure, your SSN'],
        },
        explanation: 'Contextual LLM observation.',
        suppressed: false,
        created_at: '2026-12-04T10:00:00Z',
        human_review: null,
      },
      call_id: 'call-1111-aaaa',
      audit_job_id: 'job-1111',
      review: null,
    },
  ],
  total: 2,
};

export const MOCK_POLICIES_LIST: PolicyListResponse = {
  items: [
    {
      id: 'pol-1',
      policy_key: 'pii_disclosure',
      name: 'PII Disclosure',
      enabled: true,
      latest_version: 1,
      latest_version_id: 'pv-1',
      configuration: {
        rule_type: 'pii_disclosure',
        severity: 'CRITICAL',
        description: 'Detects unmasked SSN, payment card PANs, and sensitive tokens.',
        target_speakers: ['AI_AGENT', 'HUMAN_AGENT'],
      },
      version_count: 1,
      updated_at: '2026-12-04T09:00:00Z',
    },
  ],
  total: 1,
};

export const MOCK_POLICY_DETAIL: PolicyDetail = {
  ...MOCK_POLICIES_LIST.items[0],
  versions: [
    {
      id: 'pv-1',
      version: 1,
      configuration: MOCK_POLICIES_LIST.items[0].configuration,
      created_at: '2026-12-04T09:00:00Z',
    },
  ],
};
