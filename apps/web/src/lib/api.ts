import type {
  DpdpCatalogueResponse,
  FindingResponse,
  GitHubOAuthStartResponse,
  GitHubOAuthStatusResponse,
  GitHubStatusListResponse,
  HealthResponse,
  OrganizationResponse,
  PaginatedResponse,
  RemediationAttemptResponse,
  RemediationReviewDecision,
  RepositoryResponse,
  ScanRunResponse,
} from "./types";

const DEFAULT_TIMEOUT_MS = 12_000;

function createRequestSignal(externalSignal?: AbortSignal): {
  signal: AbortSignal;
  cleanup: () => void;
  didTimeout: () => boolean;
} {
  const controller = new AbortController();
  let timedOut = false;
  const timeoutId = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, DEFAULT_TIMEOUT_MS);

  const onExternalAbort = () => {
    controller.abort();
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      clearTimeout(timeoutId);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    },
  };
}

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function getDefaultApiUrl(): string {
  const fromEnv = process.env.NEXT_PUBLIC_PRIVWARD_API_URL;
  return typeof fromEnv === "string" ? fromEnv.trim() : "";
}

/**
 * Enforce https:// for remote API hosts; allow http:// only for local loopback dev.
 */
export function validateApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("API URL is empty.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Enter a valid URL (for example http://localhost:8000).");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(
      "API URL must not include embedded credentials, query parameters, or fragments.",
    );
  }
  const isHttps = parsed.protocol === "https:";
  const isLocalHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
  if (!isHttps && !isLocalHttp) {
    throw new Error(
      "API URL must use https:// (http:// is permitted only for localhost / 127.0.0.1).",
    );
  }
  const pathname = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

export interface ApiClientOptions {
  baseUrl: string;
  sessionToken?: string;
  signal?: AbortSignal;
}

function buildQuery(
  params: Record<string, string | number | boolean | undefined | null>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function requestJson<T>(
  path: string,
  options: ApiClientOptions,
  requireAuth: boolean,
  init: { method?: "GET" | "POST"; body?: unknown } = {},
): Promise<T> {
  const safeBase = validateApiBaseUrl(options.baseUrl);
  const method = init.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (init.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const token = options.sessionToken?.trim();
  if (requireAuth) {
    if (!token) {
      throw new ApiError("A bearer session token is required for tenant endpoints.", 401);
    }
    headers.Authorization = `Bearer ${token}`;
  } else if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const requestControl = createRequestSignal(options.signal);
  let response: Response;
  try {
    response = await fetch(`${safeBase}${path}`, {
      method,
      headers,
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      cache: "no-store",
      signal: requestControl.signal,
    });
  } catch (err) {
    if (requestControl.didTimeout()) {
      throw new ApiError(
        "Request timed out reaching the PrivWard API. Check backend availability or switch to Offline Preview.",
        0,
      );
    }
    if (err instanceof Error && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(
      "Network or CORS error reaching the PrivWard API. Verify the server is running and PRIVWARD_CORS_ORIGINS allows this origin.",
      0,
    );
  } finally {
    requestControl.cleanup();
  }

  if (!response.ok) {
    let detail = `API request failed (${response.status}).`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string" && body.detail.trim()) {
        detail = body.detail;
      }
    } catch {
      // Keep sanitized status message only.
    }
    throw new ApiError(detail, response.status);
  }

  return (await response.json()) as T;
}

export function fetchHealth(options: ApiClientOptions): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", options, false);
}

export function fetchOrganizations(
  options: ApiClientOptions,
): Promise<OrganizationResponse[]> {
  return requestJson<OrganizationResponse[]>("/api/v1/organizations", options, true);
}

export function fetchRepositories(
  options: ApiClientOptions,
  params: { active?: boolean; limit?: number; offset?: number } = {},
): Promise<PaginatedResponse<RepositoryResponse>> {
  const query = buildQuery(params);
  return requestJson<PaginatedResponse<RepositoryResponse>>(
    `/api/v1/repositories${query}`,
    options,
    true,
  );
}

export function fetchScans(
  options: ApiClientOptions,
  params: {
    repository_id?: string;
    status?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<PaginatedResponse<ScanRunResponse>> {
  const query = buildQuery(params);
  return requestJson<PaginatedResponse<ScanRunResponse>>(
    `/api/v1/scans${query}`,
    options,
    true,
  );
}

export function fetchScan(
  options: ApiClientOptions,
  scanId: string,
): Promise<ScanRunResponse> {
  return requestJson<ScanRunResponse>(
    `/api/v1/scans/${encodeURIComponent(scanId)}`,
    options,
    true,
  );
}

export function fetchFindings(
  options: ApiClientOptions,
  params: {
    severity?: string;
    confidence?: string;
    rule_id?: string;
    repo_id?: string;
    status?: string;
    scan_run_id?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<PaginatedResponse<FindingResponse>> {
  const query = buildQuery(params);
  return requestJson<PaginatedResponse<FindingResponse>>(
    `/api/v1/findings${query}`,
    options,
    true,
  );
}

export function fetchFinding(
  options: ApiClientOptions,
  findingId: string,
): Promise<FindingResponse> {
  return requestJson<FindingResponse>(
    `/api/v1/findings/${encodeURIComponent(findingId)}`,
    options,
    true,
  );
}

/**
 * Public read-only DPDP engineering rule catalogue endpoint (no auth required).
 */
export function fetchRules(
  options: ApiClientOptions,
  params: { rule_id?: string; commencement_status?: string } = {},
): Promise<DpdpCatalogueResponse> {
  const query = buildQuery(params);
  return requestJson<DpdpCatalogueResponse>(
    `/api/v1/rules${query}`,
    options,
    false,
  );
}

export function fetchRemediations(
  options: ApiClientOptions,
  params: {
    finding_id?: string;
    validation_status?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<PaginatedResponse<RemediationAttemptResponse>> {
  const query = buildQuery(params);
  return requestJson<PaginatedResponse<RemediationAttemptResponse>>(
    `/api/v1/remediations${query}`,
    options,
    true,
  );
}

export function fetchRemediation(
  options: ApiClientOptions,
  attemptId: string,
): Promise<RemediationAttemptResponse> {
  return requestJson<RemediationAttemptResponse>(
    `/api/v1/remediations/${encodeURIComponent(attemptId)}`,
    options,
    true,
  );
}

export function reviewRemediation(
  options: ApiClientOptions,
  attemptId: string,
  decision: RemediationReviewDecision,
  note?: string,
): Promise<RemediationAttemptResponse> {
  const body: { decision: RemediationReviewDecision; note?: string } = {
    decision,
  };
  const trimmedNote = note?.trim();
  if (trimmedNote) {
    body.note = trimmedNote;
  }
  return requestJson<RemediationAttemptResponse>(
    `/api/v1/remediations/${encodeURIComponent(attemptId)}/review`,
    options,
    true,
    { method: "POST", body },
  );
}

export function fetchGitHubIntegrationStatus(
  options: ApiClientOptions,
): Promise<GitHubStatusListResponse> {
  return requestJson<GitHubStatusListResponse>(
    "/api/v1/integrations/github/status",
    options,
    true,
  );
}

/**
 * Public read-only check for GitHub OAuth configuration on the backend.
 * Fails closed (503 / error / configured=false) without faking sign-in.
 */
export function fetchGitHubOAuthStatus(
  options: ApiClientOptions,
): Promise<GitHubOAuthStatusResponse> {
  return requestJson<GitHubOAuthStatusResponse>(
    "/api/v1/auth/github/status",
    options,
    false,
  );
}

/**
 * Initiates GitHub OAuth CSRF-state issuance; fails closed with 503 when unconfigured.
 */
export function startGitHubOAuth(
  options: ApiClientOptions,
): Promise<GitHubOAuthStartResponse> {
  return requestJson<GitHubOAuthStartResponse>(
    "/api/v1/auth/github/start",
    options,
    false,
  );
}
