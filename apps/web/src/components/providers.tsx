"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import {
  ApiError,
  fetchFindings,
  fetchHealth,
  fetchOrganizations,
  fetchRepositories,
  fetchRules,
  fetchScans,
  getDefaultApiUrl,
  validateApiBaseUrl,
} from "@/lib/api";
import {
  SAMPLE_CATALOGUE,
  SAMPLE_FINDINGS,
  SAMPLE_ORGANIZATIONS,
  SAMPLE_REPOSITORIES,
  SAMPLE_SCANS,
} from "@/lib/sample-data";
import type {
  DataSourceMode,
  DpdpCatalogueResponse,
  FindingResponse,
  HealthResponse,
  OrganizationResponse,
  RepositoryResponse,
  ScanRunResponse,
} from "@/lib/types";

const SESSION_KEY_URL = "privward.api_url";
const SESSION_KEY_TOKEN = "privward.session_token";

interface DataContextValue {
  mode: DataSourceMode;
  loading: boolean;
  errorMessage: string | null;
  apiUrl: string;
  sessionToken: string;
  health: HealthResponse | null;
  rulesLive: boolean;
  rulesError: string | null;
  organizations: OrganizationResponse[];
  repositories: RepositoryResponse[];
  scans: ScanRunResponse[];
  findings: FindingResponse[];
  catalogue: DpdpCatalogueResponse;
  saveConnection: (nextUrl: string, nextToken: string) => void;
  clearConnection: () => void;
  retry: () => void;
  usePreviewFallback: () => void;
}

const DataContext = createContext<DataContextValue | null>(null);

function safeSessionGet(key: string): string {
  try {
    return window.sessionStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function safeSessionSet(key: string, value: string): void {
  try {
    if (value) {
      window.sessionStorage.setItem(key, value);
    } else {
      window.sessionStorage.removeItem(key);
    }
  } catch {
    // Ignore storage failures (e.g., restricted browsing contexts).
  }
}

export function PrivWardProvider({ children }: { children: ReactNode }) {
  const [hydrated, setHydrated] = useState(false);
  const [apiUrl, setApiUrl] = useState("");
  const [sessionToken, setSessionToken] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);
  const [forcePreview, setForcePreview] = useState(false);

  const [mode, setMode] = useState<DataSourceMode>("preview");
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [rulesLive, setRulesLive] = useState(false);
  const [rulesError, setRulesError] = useState<string | null>(null);

  const [organizations, setOrganizations] =
    useState<OrganizationResponse[]>(SAMPLE_ORGANIZATIONS);
  const [repositories, setRepositories] =
    useState<RepositoryResponse[]>(SAMPLE_REPOSITORIES);
  const [scans, setScans] = useState<ScanRunResponse[]>(SAMPLE_SCANS);
  const [findings, setFindings] = useState<FindingResponse[]>(SAMPLE_FINDINGS);
  const [catalogue, setCatalogue] =
    useState<DpdpCatalogueResponse>(SAMPLE_CATALOGUE);

  useEffect(() => {
    const storedUrl = safeSessionGet(SESSION_KEY_URL);
    const storedToken = safeSessionGet(SESSION_KEY_TOKEN);
    const defaultUrl = getDefaultApiUrl();
    queueMicrotask(() => {
      setApiUrl(storedUrl || defaultUrl);
      setSessionToken(storedToken);
      setHydrated(true);
    });
  }, []);

  useEffect(() => {
    if (!hydrated) return;

    const trimmedUrl = apiUrl.trim();
    const trimmedToken = sessionToken.trim();
    const controller = new AbortController();

    async function load() {
      if (!trimmedUrl || forcePreview) {
        setMode("preview");
        setLoading(false);
        setErrorMessage(null);
        setHealth(null);
        setRulesLive(false);
        setRulesError(null);
        setOrganizations(SAMPLE_ORGANIZATIONS);
        setRepositories(SAMPLE_REPOSITORIES);
        setScans(SAMPLE_SCANS);
        setFindings(SAMPLE_FINDINGS);
        setCatalogue(SAMPLE_CATALOGUE);
        return;
      }

      let safeUrl: string;
      try {
        safeUrl = validateApiBaseUrl(trimmedUrl);
      } catch (err) {
        setMode("error");
        setLoading(false);
        setHealth(null);
        setRulesLive(false);
        setErrorMessage(err instanceof Error ? err.message : "Invalid API URL.");
        return;
      }

      setLoading(true);
      setErrorMessage(null);
      setRulesError(null);

      // /api/v1/rules is public read-only, so fetch it even without a bearer token.
      const rulesPromise = fetchRules(
        { baseUrl: safeUrl, signal: controller.signal },
      )
        .then((cat) => {
          if (!controller.signal.aborted) {
            setCatalogue(cat);
            setRulesLive(true);
          }
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted) return;
          if (err instanceof Error && err.name === "AbortError") return;
          setCatalogue(SAMPLE_CATALOGUE);
          setRulesLive(false);
          setRulesError(
            err instanceof Error ? err.message : "Failed to load /api/v1/rules.",
          );
        });

      if (!trimmedToken) {
        await rulesPromise;
        if (!controller.signal.aborted) {
          setMode("preview");
          setHealth(null);
          setOrganizations(SAMPLE_ORGANIZATIONS);
          setRepositories(SAMPLE_REPOSITORIES);
          setScans(SAMPLE_SCANS);
          setFindings(SAMPLE_FINDINGS);
          setLoading(false);
        }
        return;
      }

      const opts = {
        baseUrl: safeUrl,
        sessionToken: trimmedToken,
        signal: controller.signal,
      };

      try {
        const [healthRes, orgsRes, reposRes, scansRes, findingsRes] =
          await Promise.all([
            fetchHealth(opts),
            fetchOrganizations(opts),
            fetchRepositories(opts, { limit: 200, offset: 0 }),
            fetchScans(opts, { limit: 200, offset: 0 }),
            fetchFindings(opts, { limit: 200, offset: 0 }),
            rulesPromise,
          ]);

        if (controller.signal.aborted) return;
        setHealth(healthRes);
        setOrganizations(orgsRes);
        setRepositories(reposRes.items);
        setScans(scansRes.items);
        setFindings(findingsRes.items);
        setMode("live");
        setErrorMessage(null);
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setHealth(null);
        setMode("error");
        setOrganizations(SAMPLE_ORGANIZATIONS);
        setRepositories(SAMPLE_REPOSITORIES);
        setScans(SAMPLE_SCANS);
        setFindings(SAMPLE_FINDINGS);
        if (err instanceof ApiError) {
          setErrorMessage(
            err.status > 0
              ? `Live API error (${err.status}): ${err.message}`
              : err.message,
          );
        } else {
          setErrorMessage(
            err instanceof Error ? err.message : "Unable to connect to PrivWard API.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void load();

    return () => {
      controller.abort();
    };
  }, [apiUrl, sessionToken, hydrated, refreshTick, forcePreview]);

  const saveConnection = useCallback((nextUrl: string, nextToken: string) => {
    const cleanUrl = nextUrl.trim();
    const cleanToken = nextToken.trim();
    safeSessionSet(SESSION_KEY_URL, cleanUrl);
    safeSessionSet(SESSION_KEY_TOKEN, cleanToken);
    setForcePreview(false);
    setApiUrl(cleanUrl);
    setSessionToken(cleanToken);
    setRefreshTick((t) => t + 1);
  }, []);

  const clearConnection = useCallback(() => {
    safeSessionSet(SESSION_KEY_URL, "");
    safeSessionSet(SESSION_KEY_TOKEN, "");
    setForcePreview(false);
    setApiUrl(getDefaultApiUrl());
    setSessionToken("");
    setRefreshTick((t) => t + 1);
  }, []);

  const retry = useCallback(() => {
    setForcePreview(false);
    setRefreshTick((t) => t + 1);
  }, []);

  const usePreviewFallback = useCallback(() => {
    setForcePreview(true);
  }, []);

  const value = useMemo<DataContextValue>(
    () => ({
      mode,
      loading,
      errorMessage,
      apiUrl,
      sessionToken,
      health,
      rulesLive,
      rulesError,
      organizations,
      repositories,
      scans,
      findings,
      catalogue,
      saveConnection,
      clearConnection,
      retry,
      usePreviewFallback,
    }),
    [
      mode,
      loading,
      errorMessage,
      apiUrl,
      sessionToken,
      health,
      rulesLive,
      rulesError,
      organizations,
      repositories,
      scans,
      findings,
      catalogue,
      saveConnection,
      clearConnection,
      retry,
      usePreviewFallback,
    ],
  );

  return <DataContext.Provider value={value}>{children}</DataContext.Provider>;
}

export function usePrivWardData(): DataContextValue {
  const ctx = useContext(DataContext);
  if (!ctx) {
    throw new Error("usePrivWardData must be used inside PrivWardProvider.");
  }
  return ctx;
}
