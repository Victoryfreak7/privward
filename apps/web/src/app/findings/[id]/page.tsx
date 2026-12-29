"use client";

import {
  ArrowLeft,
  ExternalLink,
  GitCompareArrows,
  Lock,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import {
  CertaintyBadge,
  CommencementBadge,
  ConfidenceBadge,
  RuleTag,
  SeverityBadge,
  VerificationBadge,
} from "@/components/badges";
import { DiffViewer } from "@/components/diff-viewer";
import { usePrivWardData } from "@/components/providers";
import { fetchFinding } from "@/lib/api";
import { humanizeEnum } from "@/lib/format";
import { SAMPLE_REMEDIATIONS } from "@/lib/sample-data";
import type { FindingResponse } from "@/lib/types";

function isSafeHttpsUrl(raw: string | null): raw is string {
  if (!raw) return false;
  try {
    return new URL(raw).protocol === "https:";
  } catch {
    return false;
  }
}

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const findingId = typeof params.id === "string" ? decodeURIComponent(params.id) : "";
  const { findings, repositories, mode, apiUrl, sessionToken } = usePrivWardData();

  const cachedFinding = findings.find((f) => f.id === findingId) ?? null;
  const [remoteFinding, setRemoteFinding] = useState<FindingResponse | null>(null);
  const [remoteError, setRemoteError] = useState<string | null>(null);
  const [remoteLoading, setRemoteLoading] = useState(false);

  useEffect(() => {
    if (cachedFinding || mode !== "live" || !findingId || !apiUrl || !sessionToken) {
      return;
    }
    const controller = new AbortController();
    async function lookup() {
      setRemoteLoading(true);
      setRemoteError(null);
      try {
        const res = await fetchFinding(
          { baseUrl: apiUrl, sessionToken, signal: controller.signal },
          findingId,
        );
        if (!controller.signal.aborted) {
          setRemoteFinding(res);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setRemoteError(
            err instanceof Error ? err.message : "Finding could not be loaded.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setRemoteLoading(false);
        }
      }
    }
    void lookup();
    return () => controller.abort();
  }, [cachedFinding, mode, findingId, apiUrl, sessionToken]);

  const finding = cachedFinding ?? remoteFinding;
  const repoName = finding
    ? (repositories.find((r) => r.id === finding.repository_id)?.full_name ??
      finding.repository_id)
    : "";
  const matchingPreview = finding
    ? SAMPLE_REMEDIATIONS.find((r) => r.finding_id === finding.id) ?? null
    : null;

  return (
    <AppShell
      title={finding ? finding.title : "Finding Detail"}
      subtitle={finding ? `${finding.location.file_path}:${finding.location.start_line}` : undefined}
    >
      <div className="mb-4">
        <Link
          href="/findings"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to findings
        </Link>
      </div>

      {remoteLoading ? (
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-10 text-center text-sm text-slate-400">
          Loading finding from API…
        </div>
      ) : !finding ? (
        <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-10 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-slate-500" />
          <p className="mt-3 text-sm font-medium text-slate-200">
            Finding not found
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {remoteError ??
              `No finding with ID "${findingId}" exists in the current workspace.`}
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Summary header */}
          <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <ConfidenceBadge confidence={finding.confidence} />
              <RuleTag ruleId={finding.rule_id} />
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                {finding.sub_rule_id}
              </span>
              <VerificationBadge status={finding.verification_status} />
            </div>
            <h2 className="mt-3 text-lg font-semibold text-slate-50">
              {finding.title}
            </h2>
            <dl className="mt-4 grid gap-3 border-t border-slate-800/80 pt-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-slate-500">Location</dt>
                <dd className="mt-1 font-mono text-slate-200 break-all">
                  {finding.location.file_path}:{finding.location.start_line}
                  {finding.location.end_line > finding.location.start_line
                    ? `–${finding.location.end_line}`
                    : ""}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Repository</dt>
                <dd className="mt-1 font-mono text-slate-200 break-all">
                  {repoName}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Engine / Rule</dt>
                <dd className="mt-1 font-mono text-slate-200">
                  {finding.source_engine} · {finding.engine_rule_id}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Remediation Status</dt>
                <dd className="mt-1 capitalize text-slate-200">
                  {humanizeEnum(finding.remediation_status)}
                </dd>
              </div>
            </dl>
            <p className="mt-3 font-mono text-[11px] text-slate-500 break-all">
              Fingerprint: {finding.fingerprint}
            </p>
          </section>

          {/* Redacted evidence */}
          <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Redacted Evidence
              </h3>
              <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                <Lock className="h-3 w-3" />
                {finding.evidence_redacted ? "Redacted by scanner" : "Review before sharing"}
              </span>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border border-slate-800 bg-[#070b14] p-4 font-mono text-xs leading-6 text-slate-200">
              <code>{finding.redacted_evidence}</code>
            </pre>
            {finding.location.symbol_context ? (
              <p className="mt-2 text-xs text-slate-400">
                Symbol context:{" "}
                <code className="font-mono text-slate-200">
                  {finding.location.symbol_context}
                </code>
              </p>
            ) : null}
          </section>

          {/* Explanation & impact */}
          <section className="grid gap-5 md:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
              <h3 className="text-sm font-semibold text-slate-100">Description</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">
                {finding.explanation}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
              <h3 className="text-sm font-semibold text-slate-100">Potential Impact</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">
                {finding.potential_impact}
              </p>
            </div>
          </section>

          {/* DPDP Mapping */}
          <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                DPDP Engineering Reference Mapping
              </h3>
              <span className="text-[11px] text-amber-300">
                Informational only — not legal advice
              </span>
            </div>
            {finding.legal_mappings_snapshot.length === 0 ? (
              <p className="mt-3 text-xs text-slate-400">
                No statutory mapping attached to this finding.
              </p>
            ) : (
              <div className="mt-4 space-y-3">
                {finding.legal_mappings_snapshot.map((mapping) => (
                  <div
                    key={mapping.dpdp_rule_id}
                    className="rounded-md border border-slate-800 bg-[#0b1120] p-4"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-sky-300">
                        {mapping.dpdp_rule_id}
                      </span>
                      <CommencementBadge status={mapping.commencement_status} />
                      <CertaintyBadge level={mapping.legal_certainty} />
                      <span className="ml-auto font-mono text-[11px] text-slate-500">
                        catalogue v{mapping.catalogue_version}
                      </span>
                    </div>
                    <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-3">
                      <div>
                        <dt className="text-slate-500">Act Section / Rule</dt>
                        <dd className="mt-0.5 text-slate-200">
                          {mapping.act_section ?? "Not DPDP-specific"}
                          {mapping.dpdp_rule ? ` · ${mapping.dpdp_rule}` : ""}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Effective Date</dt>
                        <dd className="mt-0.5 font-mono text-slate-200">
                          {mapping.effective_date ?? "N/A"}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Applicability</dt>
                        <dd className="mt-0.5 capitalize text-slate-200">
                          {humanizeEnum(mapping.applicability_status)}
                        </dd>
                      </div>
                    </dl>
                    <p className="mt-2.5 text-xs leading-relaxed text-slate-300">
                      {mapping.relevance_note}
                    </p>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                      <span>{mapping.official_reference}</span>
                      {isSafeHttpsUrl(mapping.official_url) ? (
                        <a
                          href={mapping.official_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                        >
                          Official portal
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Remediation Hint + AI fix preview */}
          <section className="rounded-lg border border-slate-800 bg-[#0e1526] p-5">
            <h3 className="text-sm font-semibold text-slate-100">
              Suggested Remediation Hint
            </h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              {finding.suggested_remediation}
            </p>

            <div className="mt-5 rounded-md border border-amber-500/30 bg-amber-950/25 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                  <Sparkles className="h-4 w-4 text-amber-400" />
                  AI Explanation &amp; Fix Preview — Human Approval Required
                </div>
                <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                  Never auto-merges
                </span>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-amber-100/85">
                Live AI remediation proposals run opt-in via the CLI (
                <code className="font-mono">privward remediate --confirm-send</code>
                ) using minimal redacted context and your own BYO API key. Every patch
                is validated in a disposable temp workspace before a human reviews and
                decides whether to apply it.
              </p>

              {matchingPreview ? (
                <div className="mt-4 space-y-3 border-t border-amber-500/20 pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <VerificationBadge status={matchingPreview.validation_state} />
                      <span className="text-[11px] text-slate-400">
                        {matchingPreview.source_label}
                      </span>
                    </div>
                    <Link
                      href="/remediations"
                      className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                    >
                      <GitCompareArrows className="h-3.5 w-3.5" />
                      Open full diff comparison
                    </Link>
                  </div>
                  <p className="text-xs text-slate-300">{matchingPreview.explanation}</p>
                  <DiffViewer diff={matchingPreview.unified_diff} />
                </div>
              ) : (
                <p className="mt-3 border-t border-amber-500/20 pt-3 text-xs text-slate-400">
                  No offline patch preview is bundled for this finding. Generate and
                  validate a patch locally with{" "}
                  <code className="font-mono text-slate-300">
                    privward remediate &lt;report.json&gt; {finding.id} --patch-file &lt;fix.diff&gt;
                  </code>
                  .
                </p>
              )}
            </div>
          </section>
        </div>
      )}
    </AppShell>
  );
}
