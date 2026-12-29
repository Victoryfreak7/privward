"use client";

import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { RuleTag, VerificationBadge } from "@/components/badges";
import { DiffViewer } from "@/components/diff-viewer";
import { usePrivWardData } from "@/components/providers";
import { ApiError, fetchRemediations, reviewRemediation } from "@/lib/api";
import { formatTimestampUtc } from "@/lib/format";
import { SAMPLE_REMEDIATIONS } from "@/lib/sample-data";
import type {
  RemediationAttemptResponse,
  RemediationReviewDecision,
} from "@/lib/types";

interface ParsedValidationSummary {
  beforeCount: number | null;
  afterCount: number | null;
  newRegressions: number | null;
  testsStatus: string | null;
  reviewDecision: string | null;
  reviewNote: string | null;
  reviewedAt: string | null;
}

function parseValidationReport(report: Record<string, unknown>): ParsedValidationSummary {
  const beforeCount = typeof report.before_count === "number" ? report.before_count : null;
  const afterCount = typeof report.after_count === "number" ? report.after_count : null;
  const newRegressions =
    typeof report.new_regressions === "number" ? report.new_regressions : null;
  const testsStatus =
    typeof report.tests_status === "string" ? report.tests_status : null;

  const reviewRaw =
    report.review && typeof report.review === "object" && !Array.isArray(report.review)
      ? (report.review as Record<string, unknown>)
      : null;

  return {
    beforeCount,
    afterCount,
    newRegressions,
    testsStatus,
    reviewDecision:
      reviewRaw && typeof reviewRaw.decision === "string" ? reviewRaw.decision : null,
    reviewNote:
      reviewRaw && typeof reviewRaw.note === "string" ? reviewRaw.note : null,
    reviewedAt:
      reviewRaw && typeof reviewRaw.reviewed_at === "string"
        ? reviewRaw.reviewed_at
        : null,
  };
}

export default function RemediationsPage() {
  const { mode, apiUrl, sessionToken, findings } = usePrivWardData();

  const [liveItems, setLiveItems] = useState<RemediationAttemptResponse[]>([]);
  const [liveLoading, setLiveLoading] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  const [noteById, setNoteById] = useState<Record<string, string>>({});
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<
    Record<string, { tone: "ok" | "error"; message: string }>
  >({});

  useEffect(() => {
    if (mode !== "live" || !apiUrl || !sessionToken) {
      return;
    }
    const controller = new AbortController();
    async function loadLive() {
      setLiveLoading(true);
      setLiveError(null);
      try {
        const res = await fetchRemediations(
          { baseUrl: apiUrl, sessionToken, signal: controller.signal },
          { limit: 200, offset: 0 },
        );
        if (!controller.signal.aborted) {
          setLiveItems(res.items);
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setLiveItems([]);
        setLiveError(
          err instanceof Error
            ? err.message
            : "Failed to load /api/v1/remediations.",
        );
      } finally {
        if (!controller.signal.aborted) {
          setLiveLoading(false);
        }
      }
    }
    void loadLive();
    return () => controller.abort();
  }, [mode, apiUrl, sessionToken, reloadTick]);

  async function handleReview(
    attemptId: string,
    decision: RemediationReviewDecision,
  ) {
    if (!apiUrl || !sessionToken) return;
    setSubmittingId(attemptId);
    setActionFeedback((prev) => {
      const next = { ...prev };
      delete next[attemptId];
      return next;
    });
    try {
      const updated = await reviewRemediation(
        { baseUrl: apiUrl, sessionToken },
        attemptId,
        decision,
        noteById[attemptId],
      );
      setLiveItems((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item)),
      );
      setNoteById((prev) => ({ ...prev, [attemptId]: "" }));
      setActionFeedback((prev) => ({
        ...prev,
        [attemptId]: {
          tone: "ok",
          message:
            decision === "approved_for_manual_pr"
              ? "Recorded approval for manual PR. PrivWard never auto-merges."
              : "Recorded rejection for this remediation proposal.",
        },
      }));
    } catch (err) {
      let message = "Failed to record review decision.";
      if (err instanceof ApiError && err.status === 403) {
        message =
          "Insufficient role (403): only organization owners and admins can approve or reject remediation proposals. Developer and viewer tokens cannot review.";
      } else if (err instanceof ApiError) {
        message = `API error (${err.status}): ${err.message}`;
      } else if (err instanceof Error) {
        message = err.message;
      }
      setActionFeedback((prev) => ({
        ...prev,
        [attemptId]: { tone: "error", message },
      }));
    } finally {
      setSubmittingId(null);
    }
  }

  return (
    <AppShell
      title="Remediations & Patch Validation"
      subtitle="Proposed unified diffs with human review controls — never auto-merges"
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
              Approvals record intent for a <strong>manual pull request</strong> only.
            </p>
          </div>
        </div>
      </div>

      {mode === "live" ? (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-400">
              Showing organization-scoped records from{" "}
              <code className="font-mono text-slate-200">
                GET /api/v1/remediations
              </code>{" "}
              (<span className="font-mono text-slate-200">{liveItems.length}</span>{" "}
              attempt{liveItems.length === 1 ? "" : "s"})
            </p>
            <button
              type="button"
              onClick={() => setReloadTick((t) => t + 1)}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>

          {liveLoading ? (
            <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-8 text-center text-xs text-slate-400">
              Loading remediation attempts from live API…
            </div>
          ) : liveError ? (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/30 p-5 text-xs text-rose-200">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>{liveError}</span>
                </p>
                <button
                  type="button"
                  onClick={() => setReloadTick((t) => t + 1)}
                  className="rounded border border-rose-400/40 bg-rose-900/50 px-2.5 py-1 font-medium text-rose-100 hover:bg-rose-800/60"
                >
                  Retry
                </button>
              </div>
            </div>
          ) : liveItems.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-10 text-center">
              <p className="text-sm font-medium text-slate-200">
                No remediation attempts recorded yet
              </p>
              <p className="mt-1.5 text-xs text-slate-400">
                Submit draft diffs via{" "}
                <code className="font-mono text-slate-300">
                  POST /api/v1/remediations
                </code>{" "}
                to review them here (owner/admin approval required; never auto-merges).
              </p>
            </div>
          ) : (
            liveItems.map((attempt) => {
              const summary = parseValidationReport(attempt.validation_report);
              const linkedFinding = findings.find((f) => f.id === attempt.finding_id);
              const feedback = actionFeedback[attempt.id];
              const isSubmitting = submittingId === attempt.id;

              return (
                <article
                  key={attempt.id}
                  className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1526]"
                >
                  <div className="border-b border-slate-800 px-5 py-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          {linkedFinding ? (
                            <RuleTag ruleId={linkedFinding.rule_id} />
                          ) : null}
                          <VerificationBadge status={attempt.validation_status} />
                          {summary.testsStatus ? (
                            <span className="inline-flex items-center rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                              tests_status: {summary.testsStatus}
                            </span>
                          ) : null}
                          {!attempt.auto_merge_allowed ? (
                            <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                              manual PR only
                            </span>
                          ) : null}
                        </div>
                        <h2 className="mt-2.5 text-base font-semibold text-slate-100">
                          {linkedFinding
                            ? linkedFinding.title
                            : `Remediation attempt ${attempt.id}`}
                        </h2>
                        <p className="mt-1 font-mono text-[11px] text-slate-400">
                          {attempt.llm_provider} · {attempt.model_name} · finding{" "}
                          {attempt.finding_id}
                        </p>
                      </div>
                      <div className="text-right text-[11px] text-slate-500">
                        <div>Live API record</div>
                        <div className="mt-0.5">
                          {formatTimestampUtc(attempt.created_at)}
                        </div>
                      </div>
                    </div>

                    {summary.beforeCount !== null ||
                    summary.afterCount !== null ||
                    summary.newRegressions !== null ? (
                      <div className="mt-4 grid gap-3 sm:grid-cols-3">
                        <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                          <p className="text-[11px] text-slate-500">
                            Findings Before → After
                          </p>
                          <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-200">
                            {summary.beforeCount ?? "—"} → {summary.afterCount ?? "—"}
                          </p>
                        </div>
                        <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                          <p className="text-[11px] text-slate-500">New Regressions</p>
                          <p
                            className={`mt-1 font-mono text-lg font-semibold tabular-nums ${
                              (summary.newRegressions ?? 0) > 0
                                ? "text-rose-300"
                                : "text-emerald-300"
                            }`}
                          >
                            {summary.newRegressions ?? "—"}
                          </p>
                        </div>
                        <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                          <p className="text-[11px] text-slate-500">Reviewed By</p>
                          <p className="mt-1 truncate font-mono text-xs text-slate-300">
                            {attempt.reviewed_by_user_id ?? "Pending review"}
                          </p>
                        </div>
                      </div>
                    ) : null}
                  </div>

                  <div className="space-y-4 p-5">
                    <DiffViewer diff={attempt.proposed_diff} />

                    {summary.reviewDecision ? (
                      <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3 text-xs text-slate-300">
                        <span className="font-semibold text-slate-200">
                          Latest review decision:
                        </span>{" "}
                        <span className="font-mono">{summary.reviewDecision}</span>
                        {summary.reviewedAt
                          ? ` · ${formatTimestampUtc(summary.reviewedAt)}`
                          : ""}
                        {summary.reviewNote ? (
                          <p className="mt-1 text-slate-400">
                            Note: {summary.reviewNote}
                          </p>
                        ) : null}
                      </div>
                    ) : null}

                    {/* Human review controls (owner/admin enforced server-side) */}
                    <div className="rounded-md border border-slate-800 bg-[#0b1120] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-xs font-medium text-slate-200">
                          Human Review Decision (owner / admin role required)
                        </p>
                        <Link
                          href={`/findings/${encodeURIComponent(attempt.finding_id)}`}
                          className="text-xs font-medium text-sky-400 hover:text-sky-300"
                        >
                          Inspect finding →
                        </Link>
                      </div>
                      <textarea
                        value={noteById[attempt.id] ?? ""}
                        onChange={(e) =>
                          setNoteById((prev) => ({
                            ...prev,
                            [attempt.id]: e.target.value,
                          }))
                        }
                        maxLength={1000}
                        rows={2}
                        placeholder="Optional review note (max 1,000 chars)…"
                        className="mt-2.5 w-full rounded-md border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
                      />
                      <div className="mt-3 flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          disabled={isSubmitting}
                          onClick={() =>
                            void handleReview(attempt.id, "approved_for_manual_pr")
                          }
                          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-60"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {isSubmitting ? "Submitting…" : "Approve for manual PR"}
                        </button>
                        <button
                          type="button"
                          disabled={isSubmitting}
                          onClick={() => void handleReview(attempt.id, "rejected")}
                          className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-950/50 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-900/60 disabled:opacity-60"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          Reject
                        </button>
                      </div>
                      {feedback ? (
                        <p
                          className={`mt-2.5 text-xs ${
                            feedback.tone === "ok"
                              ? "text-emerald-300"
                              : "text-rose-300"
                          }`}
                        >
                          {feedback.message}
                        </p>
                      ) : null}
                    </div>
                  </div>
                </article>
              );
            })
          )}
        </div>
      ) : (
        <div className="space-y-6">
          <div className="rounded-lg border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-xs text-amber-200">
            <strong>Offline Preview — Local CLI Validation Examples:</strong> Connect
            a live FastAPI URL and bearer token in{" "}
            <Link
              href="/settings"
              className="underline decoration-amber-400/60 underline-offset-2 hover:text-white"
            >
              Settings
            </Link>{" "}
            to load org-scoped records from{" "}
            <code className="font-mono">GET /api/v1/remediations</code> and record
            owner/admin review decisions.
          </div>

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
                      <p className="text-[11px] text-slate-500">
                        Findings Before → After
                      </p>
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
                          rem.new_regressions > 0
                            ? "text-rose-300"
                            : "text-emerald-300"
                        }`}
                      >
                        {rem.new_regressions}
                      </p>
                    </div>
                    <div className="rounded-md border border-slate-800 bg-[#0b1120] px-4 py-3">
                      <p className="text-[11px] text-slate-500">Proposal Source</p>
                      <p className="mt-1 text-xs text-slate-300">
                        {rem.provider_label}
                      </p>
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
                      <span className="font-medium text-slate-300">
                        Validation log:
                      </span>{" "}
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
      )}
    </AppShell>
  );
}
