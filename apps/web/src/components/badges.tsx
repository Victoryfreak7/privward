import { humanizeEnum } from "@/lib/format";

function pillClass(tone: string): string {
  return `inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium tracking-wide whitespace-nowrap ${tone}`;
}

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  let tone = "border-slate-700 bg-slate-800/70 text-slate-300";
  if (key === "critical") {
    tone = "border-rose-500/40 bg-rose-500/15 text-rose-300";
  } else if (key === "high") {
    tone = "border-orange-500/40 bg-orange-500/15 text-orange-300";
  } else if (key === "medium") {
    tone = "border-amber-500/40 bg-amber-500/15 text-amber-300";
  } else if (key === "low") {
    tone = "border-sky-500/35 bg-sky-500/10 text-sky-300";
  } else if (key === "info") {
    tone = "border-slate-600/60 bg-slate-800/60 text-slate-300";
  }
  return <span className={pillClass(tone)}>{key.toUpperCase()}</span>;
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const key = confidence.toLowerCase();
  let tone = "border-slate-700 bg-slate-800/60 text-slate-300";
  if (key === "high") {
    tone = "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  } else if (key === "medium") {
    tone = "border-amber-500/30 bg-amber-500/10 text-amber-300";
  }
  return <span className={pillClass(tone)}>conf: {key}</span>;
}

export function VerificationBadge({ status }: { status: string }) {
  const key = status.toLowerCase();
  let tone = "border-slate-700 bg-slate-800/70 text-slate-300";
  if (
    key === "verified_resolved" ||
    key === "fix_verified_resolved" ||
    key === "approved_for_manual_pr"
  ) {
    tone = "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  } else if (
    key === "regression_detected" ||
    key === "fix_validation_failed" ||
    key === "tests_failed" ||
    key === "rejected"
  ) {
    tone = "border-rose-500/40 bg-rose-500/15 text-rose-300";
  } else if (
    key === "fix_proposed" ||
    key === "needs_runtime_check" ||
    key === "tests_skipped_none_found" ||
    key === "pending_review"
  ) {
    tone = "border-amber-500/40 bg-amber-500/15 text-amber-300";
  } else if (key === "pattern_confirmed") {
    tone = "border-sky-500/35 bg-sky-500/10 text-sky-300";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function CommencementBadge({ status }: { status: string }) {
  const key = status.toLowerCase();
  let tone = "border-slate-700 bg-slate-800/70 text-slate-300";
  if (key === "in_force") {
    tone = "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  } else if (key === "enacted_not_yet_commenced") {
    tone = "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function CertaintyBadge({ level }: { level: string }) {
  const key = level.toLowerCase();
  let tone = "border-slate-700 bg-slate-800/70 text-slate-300";
  if (key === "direct_statutory_text") {
    tone = "border-sky-500/35 bg-sky-500/10 text-sky-300";
  } else if (key === "engineering_mapping") {
    tone = "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  } else if (key === "requires_legal_interpretation") {
    tone = "border-amber-500/35 bg-amber-500/10 text-amber-300";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function RuleTag({ ruleId }: { ruleId: string }) {
  return (
    <span className="inline-flex items-center rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-200 whitespace-nowrap">
      {ruleId}
    </span>
  );
}
