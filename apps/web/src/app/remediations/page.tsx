"use client";

import { ArrowRight, ShieldCheck } from "lucide-react";
import Link from "next/link";

import { AppShell } from "@/components/app-shell";
import { RuleTag, VerificationBadge } from "@/components/badges";
import { DiffViewer } from "@/components/diff-viewer";
import { usePrivWardData } from "@/components/providers";
import { formatTimestampUtc } from "@/lib/format";
import { SAMPLE_REMEDIATIONS } from "@/lib/sample-data";

export default function RemediationsPage() {
  const { mode } = usePrivWardData();

  return (
    <AppShell
      title="Remediations & Patch Validation"
      subtitle="Proposed unified diffs with isolated rescan verification status"
    >
      {/* Mandatory human-in-the-loop notice */}
      <div className="mb-5 rounded-lg border border-emerald-500/30 bg-emerald-950/25 p-4 text-xs text-emerald-100">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <div>
            <p className="font-semibold text-emerald-200">
              Never auto-merges — Human review and approval always required
            </p>
            <p className="mt-1 leading-relaxed text-emerald-100/80">
              PrivWard marks a proposal{" "}
              <code className="font-mono text-emerald-300">verified_resolved</code>{" "}
              only when the unified diff applies cleanly, syntax checks pass, tests
              run (or are explicitly labeled{" "}
              <code className="font-mono text-amber-300">skipped_none_found</code>),
              the target fingerprint disappears on rescan, and zero regressions appear.
            </p>
          </div>
        </div>
      </div>

      {mode === "live" ? (
        <div className="mb-5 rounded-lg border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-xs text-amber-200">
          Backend draft-remediation record endpoints (
          <code className="font-mono">/api/v1/remediations</code>) are available in{" "}
          <code className="font-mono">apps/api</code>; this UI tab currently displays{" "}
          <strong>local CLI validation preview examples</strong> grounded in{" "}
          <code className="font-mono">scripts/run_demo.sh</code> rather than live
          database records.
        </div>
      ) : null}

      <div className="space-y-6">
        {SAMPLE_REMEDIATIONS.map((rem) => {
          const delta = rem.after_count - rem.before_count;
          const deltaLabel = delta > 0 ? `+${delta}` : `${delta}`;
          const deltaClass =
            delta < 0
              ? "text-emerald-300"
              : delta > 0
                ? "text-rose-300"
                : "text-slate-300";

          return (
            <article
              key={rem.id}
              className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]"
            >
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <RuleTag ruleId={rem.rule_id} />
                      <VerificationBadge status={rem.validation_state} />
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium ${
                          rem.tests_status === "passed"
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                            : rem.tests_status === "failed"
                              ? "border-rose-500/35 bg-rose-500/10 text-rose-300"
                              : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                        }`}
                      >
                        tests_status: {rem.tests_status}
                      </span>
                    </div>
                    <h2 className="mt-2.5 text-base font-semibold text-slate-100">
                      {rem.title}
                    </h2>
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      {rem.repository_full_name} · {rem.file_path}:{rem.line}
                    </p>
                  </div>
                  <div className="text-right text-[11px] text-slate-500">
                    <div>{rem.source_label}</div>
                    <div className="mt-0.5">{formatTimestampUtc(rem.created_at)}</div>
                  </div>
                </div>

                {/* Before / after counts */}
                <div className="mt-4 grid gap-3 sm:grid-cols-3">
                  <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                    <p className="text-[11px] text-slate-500">Findings Before → After</p>
                    <div className="mt-1 flex items-center gap-2 font-mono text-lg font-semibold tabular-nums">
                      <span className="text-slate-200">{rem.before_count}</span>
                      <ArrowRight className="h-4 w-4 text-slate-600" />
                      <span className={deltaClass}>{rem.after_count}</span>
                      <span className={`ml-1 text-xs font-medium ${deltaClass}`}>
                        ({deltaLabel})
                      </span>
                    </div>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                    <p className="text-[11px] text-slate-500">New Regressions</p>
                    <p
                      className={`mt-1 font-mono text-lg font-semibold tabular-nums ${
                        rem.new_regressions > 0 ? "text-rose-300" : "text-emerald-300"
                      }`}
                    >
                      {rem.new_regressions}
                    </p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                    <p className="text-[11px] text-slate-500">Proposal Source</p>
                    <p className="mt-1 text-xs text-slate-300">{rem.provider_label}</p>
                  </div>
                </div>
              </div>

              <div className="space-y-4 p-5">
                <p className="text-xs leading-relaxed text-slate-300">
                  {rem.explanation}
                </p>
                <DiffViewer diff={rem.unified_diff} />
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-800/80 bg-[#0b1120] px-4 py-3 text-xs">
                  <p className="text-slate-400">
                    <span className="font-medium text-slate-300">Validation log:</span>{" "}
                    {rem.test_notes}
                  </p>
                  <Link
                    href={`/findings/${encodeURIComponent(rem.finding_id)}`}
                    className="shrink-0 font-medium text-emerald-400 hover:text-emerald-300"
                  >
                    Inspect finding →
                  </Link>
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </AppShell>
  );
}
