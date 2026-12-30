"use client";

import { GitBranch, Search } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { usePrivWardData } from "@/components/providers";
import { formatTimestampUtc, shortSha } from "@/lib/format";

export default function RepositoriesPage() {
  const { mode, repositories, scans, findings } = usePrivWardData();
  const [query, setQuery] = useState("");

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return repositories
      .filter(
        (repo) =>
          !q ||
          repo.full_name.toLowerCase().includes(q) ||
          repo.default_branch.toLowerCase().includes(q),
      )
      .map((repo) => {
        const repoScans = scans
          .filter((s) => s.repository_id === repo.id)
          .sort((a, b) => b.started_at.localeCompare(a.started_at));
        const latest = repoScans[0] ?? null;
        const repoFindings = findings.filter((f) => f.repository_id === repo.id);
        const openCount = repoFindings.filter(
          (f) => f.remediation_status === "open" || f.remediation_status === "in_progress",
        ).length;
        const critHigh = repoFindings.filter(
          (f) => f.severity === "critical" || f.severity === "high",
        ).length;

        return {
          repo,
          scanCount: repoScans.length,
          latest,
          openCount,
          critHigh,
        };
      });
  }, [repositories, scans, findings, query]);

  return (
    <AppShell
      title="Repositories"
      subtitle="Connected repositories scoped to your authenticated organization"
    >
      <div className="mb-5 rounded-lg border border-slate-800 bg-[#0e1526] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-sky-500/30 bg-sky-500/10 text-sky-300">
              <GitBranch className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-xs font-semibold text-slate-100">
                Connect Repository (GitHub App — Read-Only Default)
              </h2>
              <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                {mode === "live"
                  ? "Review linked GitHub App installations or register repositories through the API. No contents:write permission is requested by default."
                  : "Offline Preview mode: automated GitHub App onboarding is not active here. Configure a live API or run the GitHub Action inside your own runner to ingest redacted scan reports."}
              </p>
            </div>
          </div>
          <Link
            href="/settings#github-app"
            className="shrink-0 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/50 hover:text-sky-300"
          >
            View GitHub App Status
          </Link>
        </div>
      </div>

      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full max-w-sm">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by owner/repo or branch…"
            className="w-full rounded-md border border-slate-700 bg-[#0e1526] py-2 pr-3 pl-9 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
          />
        </div>
        <p className="text-xs text-slate-400">
          Showing <span className="font-mono text-slate-200">{rows.length}</span> of{" "}
          <span className="font-mono text-slate-200">{repositories.length}</span>{" "}
          repositories
        </p>
      </div>

      <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]">
        {rows.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No repositories match your filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Repository</th>
                  <th className="px-4 py-3 font-medium">Branch</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Scans</th>
                  <th className="px-4 py-3 font-medium">Open Findings</th>
                  <th className="px-4 py-3 font-medium">Crit / High</th>
                  <th className="px-4 py-3 font-medium">.privward.yaml</th>
                  <th className="px-4 py-3 font-medium">Latest Scan</th>
                  <th className="px-4 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {rows.map(({ repo, scanCount, latest, openCount, critHigh }) => (
                  <tr key={repo.id} className="hover:bg-slate-800/35">
                    <td className="px-4 py-3.5 font-mono font-medium text-slate-100 whitespace-nowrap">
                      {repo.full_name}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-slate-400 whitespace-nowrap">
                      {repo.default_branch}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      {repo.active ? (
                        <span className="inline-flex rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                          active
                        </span>
                      ) : (
                        <span className="inline-flex rounded border border-slate-700 bg-slate-800/70 px-2 py-0.5 text-[11px] font-medium text-slate-400">
                          paused
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 font-mono tabular-nums text-slate-200">
                      {scanCount}
                    </td>
                    <td className="px-4 py-3.5 font-mono tabular-nums text-slate-100">
                      {openCount}
                    </td>
                    <td className="px-4 py-3.5 font-mono tabular-nums">
                      <span className={critHigh > 0 ? "text-rose-300" : "text-slate-500"}>
                        {critHigh}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      {latest ? (
                        latest.privacy_config_found ? (
                          <span className="inline-flex rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                            present
                          </span>
                        ) : (
                          <span className="inline-flex rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                            missing
                          </span>
                        )
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-slate-400">
                      {latest ? (
                        <div>
                          <div className="font-mono text-slate-300">
                            {shortSha(latest.commit_sha)} · {latest.status}
                          </div>
                          <div className="text-[11px] text-slate-500">
                            {formatTimestampUtc(latest.started_at)}
                          </div>
                        </div>
                      ) : (
                        "Never scanned"
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-right whitespace-nowrap">
                      <Link
                        href={`/findings?repo=${encodeURIComponent(repo.id)}`}
                        className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300"
                      >
                        Findings
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  );
}
