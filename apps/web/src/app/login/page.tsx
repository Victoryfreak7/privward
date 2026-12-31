"use client";

import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitBranch,
  KeyRound,
  RefreshCw,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { PrivWardLogo } from "@/components/logo";
import { usePrivWardData } from "@/components/providers";
import {
  ApiError,
  fetchGitHubOAuthStatus,
  startGitHubOAuth,
  validateApiBaseUrl,
} from "@/lib/api";

type OAuthProbeState =
  | { kind: "offline" }
  | { kind: "checking" }
  | { kind: "configured"; apiBase: string; modeLabel: string }
  | { kind: "unavailable"; reason: string };

const ALLOWED_GITHUB_OAUTH_ORIGIN = "https://github.com";
const ALLOWED_GITHUB_OAUTH_PATH = "/login/oauth/authorize";

function validateGitHubAuthorizeUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (
      parsed.origin !== ALLOWED_GITHUB_OAUTH_ORIGIN ||
      parsed.pathname !== ALLOWED_GITHUB_OAUTH_PATH
    ) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export default function LoginPage() {
  const { apiUrl, mode } = usePrivWardData();
  const [probeTick, setProbeTick] = useState(0);
  const [state, setState] = useState<OAuthProbeState>({ kind: "offline" });
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  useEffect(() => {
    const trimmed = apiUrl.trim();
    if (!trimmed) {
      queueMicrotask(() => setState({ kind: "offline" }));
      return;
    }

    let safeUrl: string;
    try {
      safeUrl = validateApiBaseUrl(trimmed);
    } catch (err) {
      const reason =
        err instanceof Error ? err.message : "Configured API URL is invalid.";
      queueMicrotask(() => setState({ kind: "unavailable", reason }));
      return;
    }

    const controller = new AbortController();
    async function probe() {
      setState({ kind: "checking" });
      setStartError(null);
      try {
        const res = await fetchGitHubOAuthStatus({
          baseUrl: safeUrl,
          signal: controller.signal,
        });
        if (controller.signal.aborted) return;
        if (res.configured !== true) {
          setState({
            kind: "unavailable",
            reason: `GitHub OAuth is not configured on the connected backend (mode: ${res.mode}).`,
          });
          return;
        }
        setState({
          kind: "configured",
          apiBase: safeUrl,
          modeLabel: res.mode,
        });
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof Error && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 503) {
          setState({
            kind: "unavailable",
            reason:
              "GitHub OAuth is disabled on the backend (503 Service Unavailable — OAuth client credentials are not configured).",
          });
        } else if (err instanceof ApiError && err.status === 404) {
          setState({
            kind: "unavailable",
            reason:
              "Connected backend does not expose GET /api/v1/auth/github/status yet (404).",
          });
        } else if (err instanceof ApiError) {
          setState({
            kind: "unavailable",
            reason:
              err.status > 0
                ? `Unable to verify GitHub OAuth status (${err.status}): ${err.message}`
                : err.message,
          });
        } else {
          setState({
            kind: "unavailable",
            reason: "Unable to reach the backend to check GitHub OAuth status.",
          });
        }
      }
    }

    void probe();
    return () => controller.abort();
  }, [apiUrl, probeTick]);

  async function handleGitHubSignIn() {
    if (state.kind !== "configured") return;
    setStarting(true);
    setStartError(null);
    try {
      const res = await startGitHubOAuth({ baseUrl: state.apiBase });
      const safeAuthorizeUrl = validateGitHubAuthorizeUrl(res.authorization_url);
      if (!safeAuthorizeUrl) {
        setStartError(
          "Refused redirect: backend did not return a valid https://github.com/login/oauth/authorize URL.",
        );
        return;
      }
      window.location.assign(safeAuthorizeUrl);
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        setStartError(
          "GitHub OAuth is disabled on the server (503 — credentials not configured).",
        );
      } else if (err instanceof ApiError) {
        setStartError(`Could not start GitHub OAuth (${err.status}): ${err.message}`);
      } else {
        setStartError("Could not start GitHub OAuth flow.");
      }
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col px-4 sm:px-6">
      <header className="px-0">
        <div className="mx-auto flex h-20 max-w-5xl items-center justify-between">
          <Link href="/" className="flex items-center gap-3 text-white">
            <PrivWardLogo className="h-9 w-9" />
            <span className="text-base font-semibold tracking-tight text-white">
              PrivWard
            </span>
          </Link>
          <Link
            href="/dashboard"
            className="rounded-full bg-[#1db954] px-4 py-2 text-xs font-semibold text-[#11131a] transition hover:bg-[#1ed760]"
          >
            Open Dashboard
          </Link>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-lg flex-1 flex-col justify-center py-12">
        <div className="inspiro-card-dark p-7 sm:p-9">
          <div className="flex items-center gap-3">
            <PrivWardLogo className="h-10 w-10 text-[#1db954]" />
            <div>
              <h1 className="inspiro-heading text-2xl text-white">
                Sign in to PrivWard
              </h1>
              <p className="mt-0.5 text-xs text-[#989aa6]">
                Connect a live SaaS backend or explore offline synthetic fixtures
              </p>
            </div>
          </div>

          {/* GitHub OAuth section */}
          <div className="mt-6 rounded-[20px] border border-[#4f4f4f] bg-[#181b25] p-5">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-xs font-semibold text-white">
                <GitBranch className="h-4 w-4 text-[#1db954]" />
                GitHub OAuth
              </span>
              {apiUrl.trim() ? (
                <button
                  type="button"
                  onClick={() => setProbeTick((t) => t + 1)}
                  className="inline-flex items-center gap-1 rounded-full border border-[#4f4f4f] px-2.5 py-0.5 text-[11px] text-white hover:border-[#1db954]"
                >
                  <RefreshCw className="h-3 w-3" />
                  Recheck
                </button>
              ) : null}
            </div>

            {state.kind === "configured" ? (
              <div className="mt-3 space-y-3">
                <p className="flex items-start gap-2 text-xs text-[#1db954]">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    Backend reports GitHub OAuth is configured ({state.modeLabel}).
                    Token exchange completes only when enabled server-side.
                  </span>
                </p>
                <button
                  type="button"
                  disabled={starting}
                  onClick={() => void handleGitHubSignIn()}
                  className="flex w-full items-center justify-center gap-2 rounded-full bg-[#1db954] px-4 py-2.5 text-xs font-semibold text-[#11131a] hover:bg-[#1ed760] disabled:opacity-60"
                >
                  <GitBranch className="h-4 w-4" />
                  {starting ? "Starting GitHub OAuth…" : "Sign in with GitHub"}
                </button>
                {startError ? (
                  <p className="text-[11px] leading-relaxed text-rose-300">
                    {startError}
                  </p>
                ) : null}
              </div>
            ) : (
              <div className="mt-3 space-y-3">
                <button
                  type="button"
                  disabled
                  className="flex w-full cursor-not-allowed items-center justify-center gap-2 rounded-full border border-[#4f4f4f] bg-[#11131a] px-4 py-2.5 text-xs font-semibold text-[#8d909e]"
                >
                  <GitBranch className="h-4 w-4" />
                  Sign in with GitHub (Unavailable)
                </button>
                <div className="flex items-start gap-2 rounded-xl border border-[#4f4f4f] bg-[#11131a] px-3 py-2.5 text-[11px] leading-relaxed text-[#c4c6d0]">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#1db954]" />
                  <span>
                    {state.kind === "checking"
                      ? "Checking GET /api/v1/auth/github/status on the configured API…"
                      : state.kind === "offline"
                        ? "No live API URL is configured (Offline Preview mode). GitHub OAuth is disabled — PrivWard never fakes sign-in."
                        : state.reason}
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Alternative paths */}
          <div className="mt-5 space-y-2.5">
            <Link
              href="/dashboard"
              className="flex w-full items-center justify-between rounded-full bg-[#1db954] px-5 py-3 text-xs font-semibold text-[#11131a] transition hover:bg-[#1ed760]"
            >
              <span>Continue with Sample Fixture Preview</span>
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/settings"
              className="flex w-full items-center justify-between rounded-full border border-[#4f4f4f] px-5 py-3 text-xs font-medium text-white transition hover:border-[#1db954] hover:text-[#1db954]"
            >
              <span className="flex items-center gap-2">
                <KeyRound className="h-3.5 w-3.5" />
                Configure API URL &amp; session-only Bearer token
              </span>
              <ArrowRight className="h-4 w-4" />
            </Link>
          </div>

          <p className="mt-5 text-[11px] leading-relaxed text-[#989aa6]">
            Session tokens configured in{" "}
            <Link href="/settings" className="text-white underline underline-offset-2">
              Settings
            </Link>{" "}
            are kept <em>only</em> in React state and tab-scoped{" "}
            <code className="font-mono">sessionStorage</code> (never{" "}
            <code className="font-mono">localStorage</code>, never hardcoded).
            {mode === "live"
              ? " A live API bearer session is currently active in this tab."
              : " You are currently in Offline Preview mode."}
          </p>
        </div>

        <p className="mt-6 text-center text-[11px] text-white/75">
          Engineering tool only — NOT legal advice or DPDP compliance certification.
        </p>
      </main>
    </div>
  );
}
