import { humanizeEnum } from "@/lib/format";

function pillClass(tone: string): string {
  return `inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide whitespace-nowrap ${tone}`;
}

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  let tone = "border-[#4f4f4f] bg-[#1a1d26] text-neutral-200";
  if (key === "critical") {
    tone = "border-rose-400/50 bg-rose-500/15 text-rose-200";
  } else if (key === "high") {
    tone = "border-orange-400/50 bg-orange-500/15 text-orange-200";
  } else if (key === "medium") {
    tone = "border-amber-300/50 bg-amber-400/15 text-amber-200";
  } else if (key === "low") {
    tone = "border-sky-400/45 bg-sky-500/10 text-sky-200";
  } else if (key === "info") {
    tone = "border-[#4f4f4f] bg-[#1d202a] text-neutral-300";
  }
  return <span className={pillClass(tone)}>{key.toUpperCase()}</span>;
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const key = confidence.toLowerCase();
  let tone = "border-[#4f4f4f] bg-[#1a1d26] text-neutral-300";
  if (key === "high") {
    tone = "border-[#1db954]/45 bg-[#1db954]/10 text-[#1db954]";
  } else if (key === "medium") {
    tone = "border-amber-300/45 bg-amber-400/10 text-amber-200";
  }
  return <span className={pillClass(tone)}>conf: {key}</span>;
}

export function VerificationBadge({ status }: { status: string }) {
  const key = status.toLowerCase();
  let tone = "border-[#4f4f4f] bg-[#1a1d26] text-neutral-200";
  if (
    key === "verified_resolved" ||
    key === "fix_verified_resolved" ||
    key === "approved_for_manual_pr"
  ) {
    tone = "border-[#1db954]/50 bg-[#1db954]/12 text-[#1db954]";
  } else if (
    key === "regression_detected" ||
    key === "fix_validation_failed" ||
    key === "tests_failed" ||
    key === "rejected"
  ) {
    tone = "border-rose-400/50 bg-rose-500/15 text-rose-200";
  } else if (
    key === "fix_proposed" ||
    key === "needs_runtime_check" ||
    key === "tests_skipped_none_found" ||
    key === "pending_review"
  ) {
    tone = "border-amber-300/50 bg-amber-400/15 text-amber-200";
  } else if (key === "pattern_confirmed") {
    tone = "border-sky-400/45 bg-sky-500/10 text-sky-200";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function CommencementBadge({ status }: { status: string }) {
  const key = status.toLowerCase();
  let tone = "border-[#4f4f4f] bg-[#1a1d26] text-neutral-200";
  if (key === "in_force") {
    tone = "border-[#1db954]/50 bg-[#1db954]/12 text-[#1db954]";
  } else if (key === "enacted_not_yet_commenced") {
    tone = "border-amber-300/50 bg-amber-400/15 text-amber-200";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function CertaintyBadge({ level }: { level: string }) {
  const key = level.toLowerCase();
  let tone = "border-[#4f4f4f] bg-[#1a1d26] text-neutral-200";
  if (key === "direct_statutory_text") {
    tone = "border-sky-400/45 bg-sky-500/10 text-sky-200";
  } else if (key === "engineering_mapping") {
    tone = "border-[#1db954]/45 bg-[#1db954]/10 text-[#1db954]";
  } else if (key === "requires_legal_interpretation") {
    tone = "border-amber-300/50 bg-amber-400/15 text-amber-200";
  }
  return <span className={pillClass(tone)}>{humanizeEnum(key)}</span>;
}

export function RuleTag({ ruleId }: { ruleId: string }) {
  return (
    <span className="inline-flex items-center rounded-full border border-[#4f4f4f] bg-[#181b25] px-2.5 py-0.5 font-mono text-[11px] font-medium text-white whitespace-nowrap">
      {ruleId}
    </span>
  );
}
