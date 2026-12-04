import type {
  AuditListResponse,
  CallAuditDetailResponse,
  CallCreateRequest,
  CallDetailResponse,
  CallListResponse,
  CallResponse,
  LoginRequest,
  LoginResponse,
  MetricsSummaryResponse,
  MetricsTimeseriesResponse,
  PolicyDetail,
  PolicyListResponse,
  PolicyUpdateRequest,
  PolicyVersionCreateRequest,
  ReviewDecisionRequest,
  ReviewItemResponse,
  ReviewListResponse,
  UserInfo,
} from './types';

const TOKEN_STORAGE_KEY = 'voxguard_jwt_token';
const USER_STORAGE_KEY = 'voxguard_current_user';

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

type UnauthorizedHandler = () => void;

let onUnauthorizedCallback: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  onUnauthorizedCallback = handler;
}

export function getStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function getStoredUser(): UserInfo | null {
  try {
    const raw = window.sessionStorage.getItem(USER_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as UserInfo;
  } catch {
    return null;
  }
}

export function setStoredSession(token: string, user: UserInfo): void {
  window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function clearStoredSession(): void {
  window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  window.sessionStorage.removeItem(USER_STORAGE_KEY);
}

interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  skipAuthRedirect?: boolean;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { body, headers: customHeaders, skipAuthRedirect = false, ...rest } = options;

  const headers = new Headers(customHeaders);
  if (body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const token = getStoredToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(path, {
    ...rest,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (!response.ok) {
    let detail = `Request failed with status ${response.status}`;
    try {
      const data = (await response.json()) as { detail?: unknown };
      if (typeof data.detail === 'string') {
        detail = data.detail;
      } else if (Array.isArray(data.detail)) {
        detail = data.detail
          .map((entry) =>
            typeof entry === 'object' && entry !== null && 'msg' in entry
              ? String((entry as { msg: unknown }).msg)
              : JSON.stringify(entry),
          )
          .join('; ');
      }
    } catch {
      // Ignore non-JSON error body
    }

    if (response.status === 401 && !skipAuthRedirect) {
      clearStoredSession();
      onUnauthorizedCallback?.();
    }

    throw new ApiError(response.status, detail);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value));
    }
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

export const apiClient = {
  async login(payload: LoginRequest): Promise<LoginResponse> {
    const res = await request<LoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: payload,
      skipAuthRedirect: true,
    });
    setStoredSession(res.access_token, res.user);
    return res;
  },

  getMe(): Promise<UserInfo> {
    return request<UserInfo>('/api/v1/auth/me');
  },

  listCalls(limit = 50, offset = 0): Promise<CallListResponse> {
    return request<CallListResponse>(`/api/v1/calls${buildQuery({ limit, offset })}`);
  },

  getCall(callId: string): Promise<CallDetailResponse> {
    return request<CallDetailResponse>(`/api/v1/calls/${encodeURIComponent(callId)}`);
  },

  createCall(payload: CallCreateRequest, idempotencyKey: string): Promise<CallResponse> {
    return request<CallResponse>('/api/v1/calls', {
      method: 'POST',
      headers: {
        'Idempotency-Key': idempotencyKey,
      },
      body: payload,
    });
  },

  listAudits(params: {
    limit?: number;
    offset?: number;
    status?: string;
    has_violations?: boolean | '';
    min_risk_score?: number | '';
  } = {}): Promise<AuditListResponse> {
    return request<AuditListResponse>(
      `/api/v1/audits${buildQuery({
        limit: params.limit ?? 50,
        offset: params.offset ?? 0,
        status: params.status,
        has_violations: params.has_violations === '' ? undefined : params.has_violations,
        min_risk_score: params.min_risk_score === '' ? undefined : params.min_risk_score,
      })}`,
    );
  },

  getCallAudit(callId: string): Promise<CallAuditDetailResponse> {
    return request<CallAuditDetailResponse>(
      `/api/v1/audits/calls/${encodeURIComponent(callId)}`,
    );
  },

  listPolicies(): Promise<PolicyListResponse> {
    return request<PolicyListResponse>('/api/v1/policies');
  },

  getPolicy(policyKey: string): Promise<PolicyDetail> {
    return request<PolicyDetail>(`/api/v1/policies/${encodeURIComponent(policyKey)}`);
  },

  updatePolicy(policyKey: string, payload: PolicyUpdateRequest): Promise<PolicyDetail> {
    return request<PolicyDetail>(`/api/v1/policies/${encodeURIComponent(policyKey)}`, {
      method: 'PATCH',
      body: payload,
    });
  },

  createPolicyVersion(
    policyKey: string,
    payload: PolicyVersionCreateRequest,
  ): Promise<PolicyDetail> {
    return request<PolicyDetail>(
      `/api/v1/policies/${encodeURIComponent(policyKey)}/versions`,
      {
        method: 'POST',
        body: payload,
      },
    );
  },

  listReviews(params: {
    limit?: number;
    offset?: number;
    review_status?: string;
    severity?: string;
    detector_source?: string;
  } = {}): Promise<ReviewListResponse> {
    return request<ReviewListResponse>(
      `/api/v1/reviews${buildQuery({
        limit: params.limit ?? 50,
        offset: params.offset ?? 0,
        review_status: params.review_status,
        severity: params.severity,
        detector_source: params.detector_source,
      })}`,
    );
  },

  getReview(violationId: string): Promise<ReviewItemResponse> {
    return request<ReviewItemResponse>(
      `/api/v1/reviews/${encodeURIComponent(violationId)}`,
    );
  },

  claimReview(violationId: string): Promise<ReviewItemResponse> {
    return request<ReviewItemResponse>(
      `/api/v1/reviews/${encodeURIComponent(violationId)}/claim`,
      {
        method: 'POST',
      },
    );
  },

  submitReviewDecision(
    violationId: string,
    payload: ReviewDecisionRequest,
  ): Promise<ReviewItemResponse> {
    return request<ReviewItemResponse>(
      `/api/v1/reviews/${encodeURIComponent(violationId)}/decision`,
      {
        method: 'POST',
        body: payload,
      },
    );
  },

  getMetricsSummary(): Promise<MetricsSummaryResponse> {
    return request<MetricsSummaryResponse>('/api/v1/metrics/summary');
  },

  getMetricsTimeseries(params: {
    metric_name?: string;
    limit?: number;
  } = {}): Promise<MetricsTimeseriesResponse> {
    return request<MetricsTimeseriesResponse>(
      `/api/v1/metrics/timeseries${buildQuery({
        metric_name: params.metric_name,
        limit: params.limit ?? 100,
      })}`,
    );
  },
};
