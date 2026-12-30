"use client";

import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  GitBranch,
  KeyRound,
  RefreshCw,
  Shield,
  Trash2,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import {
  CertaintyBadge,
  CommencementBadge,
  RuleTag,
} from "@/components/badges";
import { usePrivWardData } from "@/components/providers";
import { fetchGitHubIntegrationStatus } from "@/lib/api";
import { formatTimestampUtc } from "@/lib/format";
import { RBAC_MATRIX } from "@/lib/sample-data";
import type { GitHubStatusListResponse } from "@/lib/types";

function isSafeHttpsUrl(raw: string | null): raw is string {
  if (!raw) return false;
  try {
    return new URL(raw).protocol === "https:";
  } catch {
    return false;
  }
}

export default function SettingsPage() {
  const {
    apiUrl,
    sessionToken,
    mode,
    health,
    errorMessage,
    rulesLive,
    rulesError,
    catalogue,
    saveConnection,
    clearConnection,
  } = usePrivWardData();

  const [urlInput, setUrlInput] = useState(apiUrl);
  const [tokenInput, setTokenInput] = useState(sessionToken);
  const [ruleFilter, setRuleFilter] = useState("all");
  const [commencementFilter, setCommencementFilter] = useState("all");
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const [ghStatus, setGhStatus] = useState<GitHubStatusListResponse | null>(null);
  const [ghLoading, setGhLoading] = useState(false);
  const [ghError, setGhError] = useState<string | null>(null);
  const [ghTick, setGhTick] = useState(0);

  useEffect(() => {
    queueMicrotask(() => {
      setUrlInput(apiUrl);
      setTokenInput(sessionToken);
    });
  }, [apiUrl, sessionToken]);

  useEffect(() => {
    if (mode !== "live" || !apiUrl || !sessionToken) {
      return;
    }
    const controller = new AbortController();
    async function loadGh() {
      setGhLoading(true);
      setGhError(null);
      try {
        const res = await fetchGitHubIntegrationStatus({
          baseUrl: apiUrl,
          sessionToken,
          signal: controller.signal,
        });
        if (!controller.signal.aborted) {
          setGhStatus(res);
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setGhStatus(null);
        setGhError(
          err instanceof Error
            ? err.message
            : "Failed to load /api/v1/integrations/github/status.",
        );
      } finally {
        if (!controller.signal.aborted) {
          setGhLoading(false);
        }
      }
    }
    void loadGh();
    return () => controller.abort();
  }, [mode, apiUrl, sessionToken, ghTick]);

  function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    saveConnection(urlInput, tokenInput);
    setSavedNotice("Connection settings applied for this browser tab session.");
    window.setTimeout(() => setSavedNotice(null), 2600);
  }

  function handleClear() {
    clearConnection();
    setUrlInput("");
    setTokenInput("");
    setSavedNotice("Cleared API URL and session token from sessionStorage.");
    window.setTimeout(() => setSavedNotice(null), 2600);
  }

  const filteredRules = useMemo(() => {
    return catalogue.entries.filter((entry) => {
      if (ruleFilter !== "all" && !entry.rule_ids.includes(ruleFilter)) {
        return false;
      }
      if (
        commencementFilter !== "all" &&
        entry.commencement_status !== commencementFilter
      ) {
        return false;
      }
      return true;
    });
  }, [catalogue.entries, ruleFilter, commencementFilter]);

  return (
    <AppShell
      title="Settings & Integrations"
      subtitle="API connection, session token, GitHub App permissions, RBAC roles, and DPDP rule catalogue"
    >
      <div className="space-y-6">
        {/* API URL + session token config */}
        <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <KeyRound className="h-4 w-4 text-emerald-400" />
                Live FastAPI Connection
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                Optional runtime override for{" "}
                <code className="font-mono text-slate-300">
                  NEXT_PUBLIC_PRIVWARD_API_URL
                </code>
                . When unset, the dashboard uses clearly labeled offline fixture previews.
              </p>
            </div>
            {mode === "live" && health ? (
              <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                /health: {health.status} (db: {health.database})
              </span>
            ) : null}
          </div>

          <div className="mt-4 rounded-md border border-amber-500/30 bg-amber-950/25 px-3.5 py-2.5 text-xs text-amber-200">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <p>
                <strong>Session-only token warning:</strong> Your bearer token is stored{" "}
                <em>only</em> in React state and this tab&apos;s{" "}
                <code className="font-mono">sessionStorage</code> (never hardcoded, never{" "}
                <code className="font-mono">localStorage</code>). It is cleared when you
                close this tab or click Clear. Prefer a read-only{" "}
                <code className="font-mono">viewer</code> token for dashboard browsing.
              </p>
            </div>
          </div>

          <form onSubmit={handleSave} className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <label
                htmlFor="privward-api-url"
                className="block text-xs font-medium text-slate-300"
              >
                API Base URL
              </label>
              <input
                id="privward-api-url"
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="http://localhost:8000"
                autoComplete="off"
                className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Requires <code className="font-mono">https://</code> (or{" "}
                <code className="font-mono">http://localhost</code> for local dev). Ensure{" "}
                <code className="font-mono">PRIVWARD_CORS_ORIGINS</code> allows this origin.
              </p>
            </div>
            <div>
              <label
                htmlFor="privward-session-token"
                className="block text-xs font-medium text-slate-300"
              >
                Bearer Session Token (optional)
              </label>
              <input
                id="privward-session-token"
                type="password"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="<your-bearer-token>"
                autoComplete="off"
                className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#0b1120] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Sent via <code className="font-mono">Authorization: Bearer &lt;token&gt;</code>{" "}
                to tenant endpoints. Public <code className="font-mono">/api/v1/rules</code>{" "}
                loads without a token.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 md:col-span-2">
              <button
                type="submit"
                className="rounded-md bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                Save &amp; Connect
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Session Credentials
              </button>
              <Link
                href="/login"
                className="text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                Check GitHub OAuth status →
              </Link>
              {savedNotice ? (
                <span className="text-xs text-emerald-300">{savedNotice}</span>
              ) : null}
              {mode === "error" && errorMessage ? (
                <span className="text-xs text-rose-300">{errorMessage}</span>
              ) : null}
            </div>
          </form>
        </section>

        {/* GitHub App read-only docs + live status */}
        <section
          id="github-app"
          className="scroll-mt-20 rounded-lg border border-slate-800 bg-[#0e1526] p-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <GitBranch className="h-4 w-4 text-sky-400" />
              GitHub App Integration (Read-Only Default)
            </h2>
            {mode === "live" ? (
              <div className="flex items-center gap-2">
                {ghStatus ? (
                  <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
                    permission_mode: {ghStatus.permission_mode}
                  </span>
                ) : null}
                <button
                  type="button"
                  onClick={() => setGhTick((t) => t + 1)}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                >
                  <RefreshCw className="h-3 w-3" />
                  Refresh
                </button>
              </div>
            ) : (
              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                Offline Preview
              </span>
            )}
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            PrivWard separates scan execution from the control plane. For MVP and Phase 5
            early deployments, run the official GitHub Action inside your own runner and
            ingest normalized, redacted JSON metadata into{" "}
            <code className="font-mono text-slate-300">POST /api/v1/scans</code>. Hosted
            GitHub App webhook provisioning uses least-privilege read permissions by default:
          </p>
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { perm: "contents: read", note: "Read code inside runner only" },
              { perm: "metadata: read", note: "Identify repo & default branch" },
              { perm: "pull_requests: read", note: "Resolve PR number & commit SHA" },
              { perm: "security_events: write", note: "Upload SARIF 2.1.0 alerts" },
            ].map((item) => (
              <div
                key={item.perm}
                className="rounded-md border border-slate-800 bg-[#0b1120] p-3"
              >
                <p className="font-mono text-xs font-medium text-emerald-300">
                  {item.perm}
                </p>
                <p className="mt-1 text-[11px] text-slate-400">{item.note}</p>
              </div>
            ))}
          </div>

          {mode === "live" ? (
            <div className="mt-4 border-t border-slate-800/80 pt-4">
              <h3 className="text-xs font-semibold text-slate-200">
                Linked GitHub App Installations (
                <code className="font-mono text-slate-400">
                  GET /api/v1/integrations/github/status
                </code>
                )
              </h3>
              {ghLoading ? (
                <p className="mt-2 text-xs text-slate-400">
                  Loading installation status…
                </p>
              ) : ghError ? (
                <p className="mt-2 text-xs text-rose-300">{ghError}</p>
              ) : !ghStatus || ghStatus.items.length === 0 ? (
                <p className="mt-2 rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3 text-xs text-slate-400">
                  No GitHub App installations are linked to this organization yet.
                </p>
              ) : (
                <div className="mt-3 overflow-x-auto rounded-md border border-slate-800 bg-[#0b1120]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-slate-900/60 text-[11px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">Installation ID</th>
                        <th className="px-4 py-2.5 font-medium">Account</th>
                        <th className="px-4 py-2.5 font-medium">Status</th>
                        <th className="px-4 py-2.5 font-medium">Permissions</th>
                        <th className="px-4 py-2.5 font-medium">Last Webhook</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {ghStatus.items.map((inst) => {
                        const snap = inst.permissions_snapshot;
                        const account =
                          typeof snap.account_login === "string"
                            ? snap.account_login
                            : "—";
                        const statusLabel =
                          typeof snap.status === "string" ? snap.status : "linked";
                        const lastWebhook =
                          typeof snap.last_webhook_at === "string"
                            ? formatTimestampUtc(snap.last_webhook_at)
                            : formatTimestampUtc(inst.created_at);
                        const permsObj =
                          snap.permissions &&
                          typeof snap.permissions === "object" &&
                          !Array.isArray(snap.permissions)
                            ? (snap.permissions as Record<string, unknown>)
                            : null;
                        const permEntries = permsObj
                          ? Object.entries(permsObj).filter(
                              (pair): pair is [string, string] =>
                                typeof pair[1] === "string",
                            )
                          : [];

                        return (
                          <tr key={inst.id}>
                            <td className="px-4 py-3 font-mono text-slate-100 whitespace-nowrap">
                              {inst.installation_id}
                            </td>
                            <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">
                              {account}
                            </td>
                            <td className="px-4 py-3 whitespace-nowrap">
                              <span
                                className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-medium ${
                                  statusLabel === "active"
                                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                                    : statusLabel === "suspended" ||
                                        statusLabel === "deleted"
                                      ? "border-rose-500/35 bg-rose-500/10 text-rose-300"
                                      : "border-slate-700 bg-slate-800/70 text-slate-300"
                                }`}
                              >
                                {statusLabel}
                              </span>
                            </td>
                            <td className="px-4 py-3">
                              {permEntries.length === 0 ? (
                                <span className="text-slate-500">—</span>
                              ) : (
                                <div className="flex flex-wrap gap-1">
                                  {permEntries.map(([k, v]) => (
                                    <span
                                      key={`${inst.id}-${k}`}
                                      className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 whitespace-nowrap"
                                    >
                                      {k}: {v}
                                    </span>
                                  ))}
                                </div>
                              )}
                            </td>
                            <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                              {lastWebhook}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : null}

          <p className="mt-3 text-[11px] text-slate-500">
            No <code className="font-mono">contents: write</code> permission is requested
            by default — PrivWard never pushes directly to protected branches or
            auto-merges pull requests.
          </p>
        </section>

        {/* RBAC Roles */}
        <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Shield className="h-4 w-4 text-amber-400" />
            Organization Member Roles (RBAC)
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Every API request resolves tenant identity strictly from the hashed bearer
            token and verifies membership role (matching{" "}
            <code className="font-mono text-slate-300">apps/api/app/core/auth.py</code>).
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {RBAC_MATRIX.map((entry) => (
              <div
                key={entry.role}
                className="rounded-md border border-slate-800 bg-[#0b1120] p-4"
              >
                <span className="inline-flex rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs font-medium uppercase text-slate-100">
                  {entry.role}
                </span>
                <p className="mt-2.5 text-xs leading-relaxed text-slate-400">
                  {entry.description}
                </p>
                <ul className="mt-3 space-y-1.5 text-[11px] text-slate-300">
                  {entry.permissions.map((perm) => (
                    <li key={perm} className="flex gap-1.5">
                      <span className="text-emerald-400">•</span>
                      <span>{perm}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </section>

        {/* Active DPDP Rule Catalogue viewer */}
        <section
          id="catalogue"
          className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]"
        >
          <div className="border-b border-slate-800 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Active DPDP Engineering Rule Catalogue
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  Version{" "}
                  <span className="font-mono text-slate-200">
                    v{catalogue.catalogue_version}
                  </span>{" "}
                  · Last updated{" "}
                  <span className="font-mono text-slate-200">
                    {catalogue.last_updated}
                  </span>{" "}
                  · {filteredRules.length} of {catalogue.total} entries shown
                </p>
              </div>
              {rulesLive ? (
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                  Live from /api/v1/rules
                </span>
              ) : (
                <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-300">
                  Offline Preview Snapshot
                </span>
              )}
            </div>
            {rulesError ? (
              <p className="mt-2 text-xs text-rose-300">
                Could not fetch live /api/v1/rules ({rulesError}); showing bundled
                catalogue snapshot.
              </p>
            ) : null}
            <p className="mt-2 text-[11px] text-amber-200/90">{catalogue.disclaimer}</p>
            <div className="mt-4 flex flex-wrap gap-3">
              <select
                aria-label="Filter catalogue by scanner rule ID"
                value={ruleFilter}
                onChange={(e) => setRuleFilter(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
              >
                <option value="all">Scanner Rule: All</option>
                <option value="PW001">PW001</option>
                <option value="PW002">PW002</option>
                <option value="PW003">PW003</option>
                <option value="PW004">PW004</option>
                <option value="PW005">PW005</option>
                <option value="PW006">PW006</option>
              </select>
              <select
                aria-label="Filter catalogue by commencement status"
                value={commencementFilter}
                onChange={(e) => setCommencementFilter(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
              >
                <option value="all">Commencement: All</option>
                <option value="enacted_not_yet_commenced">
                  Enacted (not yet commenced)
                </option>
                <option value="in_force">In force</option>
                <option value="not_applicable">Not applicable</option>
              </select>
            </div>
          </div>

          <div className="divide-y divide-slate-800/80">
            {filteredRules.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No catalogue entries match the selected filters.
              </div>
            ) : (
              filteredRules.map((entry) => (
                <div key={entry.dpdp_rule_id} className="p-5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-sky-300">
                      {entry.dpdp_rule_id}
                    </span>
                    {entry.rule_ids.map((rid) => (
                      <RuleTag key={`${entry.dpdp_rule_id}-${rid}`} ruleId={rid} />
                    ))}
                    <CommencementBadge status={entry.commencement_status} />
                    <CertaintyBadge level={entry.legal_certainty_level} />
                    <span className="ml-auto font-mono text-[11px] text-slate-500">
                      Effective: {entry.effective_date ?? "N/A"}
                    </span>
                  </div>
                  <h3 className="mt-2.5 text-sm font-semibold text-slate-100">
                    {entry.rule_name}
                  </h3>
                  <p className="mt-1 leading-relaxed text-slate-300">
                    {entry.description}
                  </p>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span>
                      {entry.dpdp_act_section ?? "General Security"}
                      {entry.dpdp_rule ? ` · ${entry.dpdp_rule}` : ""} · Counsel review:{" "}
                      <span className="font-mono text-amber-300">
                        {entry.last_legal_review_date ?? "pending"}
                      </span>
                    </span>
                    {isSafeHttpsUrl(entry.official_url) ? (
                      <a
                        href={entry.official_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                      >
                        Official source
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    ) : null}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </AppShell>
  );
}
