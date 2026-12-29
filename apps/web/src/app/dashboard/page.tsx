"use client";

import Link from "next/link";
import { useMemo } from "react";

import { AppShell } from "@/components/app-shell";
import { RuleTag, SeverityBadge, VerificationBadge } from "@/components/badges";
import { usePrivWardData } from "@/components/providers";
import { formatDurationMs, formatTimestampUtc, shortSha } from "@/lib/format";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
const SEVERITY_BAR_COLORS: Record<string, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-slate-500",
};

const REMEDIATION_ORDER = [
  "open",
  "in_progress",
  "resolved",
  "accepted_risk",
  "false_positive",
] as const;

export default function DashboardPage() {
  const { repositories, scans, findings, catalogue } = usePrivWardData();

  const repoById = useMemo(() => {
    const map = new Map<string, string>();
    for (const repo of repositories) {
      map.set(repo.id, repo.full_name);
    }
    return map;
  }, [repositories]);

  const stats = useMemo(() => {
    const bySeverity: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    const byRemediation: Record<string, number> = {
      open: 0,
      in_progress: 0,
      resolved: 0,
      accepted_risk: 0,
      false_positive: 0,
    };
    const byRule: Record<string, number> = {
      PW001: 0,
      PW002: 0,
      PW003: 0,
      PW004: 0,
      PW005: 0,
      PW006: 0,
    };

    for (const f of findings) {
      const sev = f.severity.toLowerCase();
      bySeverity[sev] = (bySeverity[sev] ?? 0) + 1;
      const rem = f.remediation_status.toLowerCase();
      byRemediation[rem] = (byRemediation[rem] ?? 0) + 1;
      byRule[f.rule_id] = (byRule[f.rule_id] ?? 0) + 1;
    }

    const openFindings = findings.filter(
      (f) => f.remediation_status === "open" || f.remediation_status === "in_progress",
    ).length;
    const criticalHigh = (bySeverity.critical ?? 0) + (bySeverity.high ?? 0);
    const activeRepos = repositories.filter((r) => r.active).length;

    return {
      bySeverity,
      byRemediation,
      byRule,
      openFindings,
      criticalHigh,
      activeRepos,
      totalFindings: findings.length,
    };
  }, [findings, repositories]);

  const latestScans = useMemo(
    () =>
      [...scans]
        .sort((a, b) => b.started_at.localeCompare(a.started_at))
        .slice(0, 6),
    [scans],
  );

  const mappedRuleCoverage = useMemo(() => {
    const technicalIds = ["PW001", "PW002", "PW003", "PW004", "PW005", "PW006"];
    return technicalIds.map((ruleId) => {
      const catalogueCount = catalogue.entries.filter((entry) =>
        entry.rule_ids.includes(ruleId),
      ).length;
      return {
        ruleId,
        findingsCount: stats.byRule[ruleId] ?? 0,
        catalogueCount,
      };
    });
  }, [catalogue.entries, stats.byRule]);

  return (
    <AppShell
      title="Overview Dashboard"
      subtitle="Aggregated posture across connected repositories, latest scans, and DPDP rule coverage"
    >
      {/* KPI cards */}
      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <p className="text-xs font-medium text-slate-400">Connected Repositories</p>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-50">
            {repositories.length}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {stats.activeRepos} active
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <p className="text-xs font-medium text-slate-400">Recorded Scans</p>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-50">
            {scans.length}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Catalogue v{catalogue.catalogue_version}
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <p className="text-xs font-medium text-slate-400">Open Findings</p>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-50">
            {stats.openFindings}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            of {stats.totalFindings} total findings
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
          <p className="text-xs font-medium text-slate-400">Critical / High</p>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-rose-300">
            {stats.criticalHigh}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Prioritize before May 13, 2027
          </p>
        </div>
      </section>

      {/* Severity distribution + remediation status */}
      <section className="mt-6 grid gap-5 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">
              Severity Distribution
            </h2>
            <Link
              href="/findings"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              Inspect findings →
            </Link>
          </div>
          <div className="mt-4 flex h-4 w-full overflow-hidden rounded bg-slate-900">
            {stats.totalFindings === 0 ? (
              <div className="flex h-full w-full items-center justify-center text-[10px] text-slate-500">
                No findings recorded
              </div>
            ) : (
              SEVERITY_ORDER.map((sev) => {
                const count = stats.bySeverity[sev] ?? 0;
                if (count === 0) return null;
                const widthPct = (count / stats.totalFindings) * 100;
                return (
                  <div
                    key={sev}
                    className={SEVERITY_BAR_COLORS[sev]}
                    style={{ width: `${widthPct}%` }}
                    title={`${sev.toUpperCase()}: ${count}`}
                  />
                );
              })
            )}
          </div>
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
            {SEVERITY_ORDER.map((sev) => (
              <div
                key={sev}
                className="rounded border border-slate-800/80 bg-[#0b1120] px-3 py-2.5"
              >
                <div className="flex items-center gap-1.5">
                  <span
                    className={`h-2 w-2 rounded-full ${SEVERITY_BAR_COLORS[sev]}`}
                  />
                  <span className="text-[11px] uppercase tracking-wide text-slate-400">
                    {sev}
                  </span>
                </div>
                <p className="mt-1 text-lg font-semibold tabular-nums text-slate-100">
                  {stats.bySeverity[sev] ?? 0}
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">
              Remediation Status
            </h2>
            <Link
              href="/remediations"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              View patches →
            </Link>
          </div>
          <div className="mt-4 space-y-2.5">
            {REMEDIATION_ORDER.map((status) => {
              const count = stats.byRemediation[status] ?? 0;
              const pct =
                stats.totalFindings > 0
                  ? Math.round((count / stats.totalFindings) * 100)
                  : 0;
              return (
                <div key={status} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="capitalize text-slate-300">
                      {status.replaceAll("_", " ")}
                    </span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded bg-slate-900">
                    <div
                      className={`h-full rounded ${
                        status === "resolved"
                          ? "bg-emerald-500"
                          : status === "in_progress"
                            ? "bg-amber-400"
                            : status === "open"
                              ? "bg-rose-400/80"
                              : "bg-slate-600"
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Rule coverage + latest scans */}
      <section className="mt-6 grid gap-5 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5 lg:col-span-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Rule Coverage</h2>
            <Link
              href="/settings#catalogue"
              className="text-xs font-medium text-sky-400 hover:text-sky-300"
            >
              Catalogue →
            </Link>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            {catalogue.total} DPDP / security reference entries loaded
          </p>
          <div className="mt-4 divide-y divide-slate-800/80">
            {mappedRuleCoverage.map((row) => (
              <div
                key={row.ruleId}
                className="flex items-center justify-between py-2.5 text-xs"
              >
                <div className="flex items-center gap-2.5">
                  <RuleTag ruleId={row.ruleId} />
                  <span className="text-slate-400">
                    {row.catalogueCount} ref{row.catalogueCount === 1 ? "" : "s"}
                  </span>
                </div>
                <span className="font-mono tabular-nums text-slate-200">
                  {row.findingsCount} hit{row.findingsCount === 1 ? "" : "s"}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526] lg:col-span-8">
          <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-100">Latest Scans</h2>
            <Link
              href="/repositories"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              Repositories →
            </Link>
          </div>
          {latestScans.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No scan runs ingested yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900/60 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Repository</th>
                    <th className="px-4 py-2.5 font-medium">Commit / PR</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 font-medium">Files</th>
                    <th className="px-4 py-2.5 font-medium">Duration</th>
                    <th className="px-4 py-2.5 font-medium">Hits</th>
                    <th className="px-4 py-2.5 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {latestScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-800/35">
                      <td className="px-4 py-3 font-medium text-slate-100 whitespace-nowrap">
                        {repoById.get(scan.repository_id) ?? scan.repository_id}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">
                        {shortSha(scan.commit_sha)}
                        {scan.pr_number ? ` · #${scan.pr_number}` : ""}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className="inline-flex rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                          {scan.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-300">
                        {scan.files_scanned}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                        {formatDurationMs(scan.duration_ms)}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-100">
                        {scan.summary_counts.total ?? 0}
                      </td>
                      <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                        {formatTimestampUtc(scan.started_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* High-priority sample slice */}
      <section className="mt-6 overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-100">
            Top Priority Findings
          </h2>
          <Link
            href="/findings"
            className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
          >
            View all →
          </Link>
        </div>
        <div className="divide-y divide-slate-800/80">
          {findings.slice(0, 5).map((f) => (
            <Link
              key={f.id}
              href={`/findings/${encodeURIComponent(f.id)}`}
              className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs transition hover:bg-slate-800/40"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <RuleTag ruleId={f.rule_id} />
                  <span className="truncate font-medium text-slate-100">{f.title}</span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  {f.location.file_path}:{f.location.start_line}
                </p>
              </div>
              <VerificationBadge status={f.verification_status} />
            </Link>
          ))}
        </div>
      </section>
    </AppShell>
  );
}
