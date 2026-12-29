"use client";

import { RotateCcw, Search } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";

import { AppShell } from "@/components/app-shell";
import {
  ConfidenceBadge,
  RuleTag,
  SeverityBadge,
  VerificationBadge,
} from "@/components/badges";
import { usePrivWardData } from "@/components/providers";
import { humanizeEnum } from "@/lib/format";

function FindingsTableContent() {
  const { findings, repositories } = usePrivWardData();
  const searchParams = useSearchParams();
  const initialRepo = searchParams.get("repo") ?? "all";

  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [confidence, setConfidence] = useState("all");
  const [ruleId, setRuleId] = useState("all");
  const [status, setStatus] = useState("all");
  const [repoId, setRepoId] = useState(initialRepo);

  const repoNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of repositories) {
      map.set(r.id, r.full_name);
    }
    return map;
  }, [repositories]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (severity !== "all" && f.severity.toLowerCase() !== severity) return false;
      if (confidence !== "all" && f.confidence.toLowerCase() !== confidence)
        return false;
      if (ruleId !== "all" && f.rule_id !== ruleId) return false;
      if (status !== "all" && f.remediation_status.toLowerCase() !== status)
        return false;
      if (repoId !== "all" && f.repository_id !== repoId) return false;

      if (!q) return true;
      const dpdpIds = f.legal_mappings_snapshot
        .map((m) => `${m.dpdp_rule_id} ${m.dpdp_rule ?? ""} ${m.act_section ?? ""}`)
        .join(" ")
        .toLowerCase();
      return (
        f.title.toLowerCase().includes(q) ||
        f.location.file_path.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        f.sub_rule_id.toLowerCase().includes(q) ||
        f.engine_rule_id.toLowerCase().includes(q) ||
        dpdpIds.includes(q)
      );
    });
  }, [findings, query, severity, confidence, ruleId, status, repoId]);

  function resetFilters() {
    setQuery("");
    setSeverity("all");
    setConfidence("all");
    setRuleId("all");
    setStatus("all");
    setRepoId("all");
  }

  return (
    <div className="space-y-4">
      {/* Filter bar */}
      <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-4">
        <div className="grid gap-3 md:grid-cols-12">
          <div className="relative md:col-span-4">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search title, file path, PW###, or DPDP rule ID…"
              className="w-full rounded-md border border-slate-700 bg-[#0b1120] py-2 pr-3 pl-9 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none md:col-span-2"
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            aria-label="Filter by confidence"
            value={confidence}
            onChange={(e) => setConfidence(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none md:col-span-2"
          >
            <option value="all">Confidence: All</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            aria-label="Filter by rule ID"
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none md:col-span-2"
          >
            <option value="all">Rule: All</option>
            <option value="PW001">PW001 (Logs)</option>
            <option value="PW002">PW002 (Storage)</option>
            <option value="PW003">PW003 (Analytics)</option>
            <option value="PW004">PW004 (IaC)</option>
            <option value="PW005">PW005 (Secrets)</option>
            <option value="PW006">PW006 (Config)</option>
          </select>
          <select
            aria-label="Filter by remediation status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-2 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none md:col-span-2"
          >
            <option value="all">Status: All</option>
            <option value="open">Open</option>
            <option value="in_progress">In progress</option>
            <option value="resolved">Resolved</option>
            <option value="accepted_risk">Accepted risk</option>
            <option value="false_positive">False positive</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Filter by repository"
              value={repoId}
              onChange={(e) => setRepoId(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
            >
              <option value="all">Repository: All</option>
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.full_name}
                </option>
              ))}
            </select>
            <span>
              <span className="font-mono text-slate-200">{filtered.length}</span> of{" "}
              <span className="font-mono text-slate-200">{findings.length}</span>{" "}
              findings
            </span>
          </div>
          <button
            type="button"
            onClick={resetFilters}
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RotateCcw className="h-3 w-3" />
            Reset filters
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]">
        {filtered.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No findings match the active filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Finding &amp; Location</th>
                  <th className="px-4 py-3 font-medium">Rule / DPDP IDs</th>
                  <th className="px-4 py-3 font-medium">Confidence</th>
                  <th className="px-4 py-3 font-medium">Verification</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filtered.map((finding) => (
                  <tr key={finding.id} className="group hover:bg-slate-800/40">
                    <td className="px-4 py-3.5 align-top whitespace-nowrap">
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td className="px-4 py-3.5 align-top">
                      <Link
                        href={`/findings/${encodeURIComponent(finding.id)}`}
                        className="block font-medium text-slate-100 group-hover:text-emerald-300"
                      >
                        {finding.title}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-slate-400">
                        <span>
                          {finding.location.file_path}:{finding.location.start_line}
                        </span>
                        <span className="text-slate-600">·</span>
                        <span className="text-slate-500">
                          {repoNameById.get(finding.repository_id) ??
                            finding.repository_id}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3.5 align-top">
                      <div className="flex flex-wrap gap-1.5">
                        <RuleTag ruleId={finding.rule_id} />
                        {finding.legal_mappings_snapshot.map((m) => (
                          <span
                            key={`${finding.id}-${m.dpdp_rule_id}`}
                            className="inline-flex items-center rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-300 whitespace-nowrap"
                          >
                            {m.dpdp_rule_id}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 align-top whitespace-nowrap">
                      <ConfidenceBadge confidence={finding.confidence} />
                    </td>
                    <td className="px-4 py-3.5 align-top whitespace-nowrap">
                      <VerificationBadge status={finding.verification_status} />
                    </td>
                    <td className="px-4 py-3.5 align-top whitespace-nowrap text-slate-300 capitalize">
                      {humanizeEnum(finding.remediation_status)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default function FindingsPage() {
  return (
    <AppShell
      title="Findings"
      subtitle="Search and triage normalized privacy, security, IaC, and inventory findings"
    >
      <Suspense
        fallback={
          <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-8 text-center text-xs text-slate-400">
            Loading findings…
          </div>
        }
      >
        <FindingsTableContent />
      </Suspense>
    </AppShell>
  );
}
