import { ArrowDown, ArrowRight, Check } from "lucide-react";
import Link from "next/link";

import { CopyButton } from "@/components/copy-button";
import { PrivWardLogo } from "@/components/logo";
import { ScrollToTopButton } from "@/components/scroll-top";
import { EVALUATION_ROWS, GITHUB_ACTION_YAML } from "@/lib/sample-data";

const DPDP_MILESTONES = [
  {
    phase: "Phase 1",
    date: "2025 / 11 / 13",
    notification: "G.S.R. 843(E) – 845(E)",
    scope: "DPDP Act definitions, DPBI establishment & composition; Rules 1, 2, 17–21",
    status: "In force",
    active: true,
  },
  {
    phase: "Phase 2",
    date: "2026 / 11 / 13",
    notification: "G.S.R. 843(E) / 846(E)",
    scope: "Consent Manager registration & oversight (s.6(9), s.27(1)(d); Rule 4)",
    status: "In force",
    active: true,
  },
  {
    phase: "Phase 3",
    date: "2027 / 05 / 13",
    notification: "G.S.R. 843(E) / 846(E)",
    scope:
      "Core Data Fiduciary duties & rights: s.3–17 (incl. s.8 & s.12), penalties s.28–34; Rules 3, 5–16, 22–23",
    status: "~4.5 months away",
    active: false,
  },
] as const;

const GAP_ITEMS = [
  {
    title: "Generic SAST misses privacy context",
    body: "Standard scanners catch SQLi or XSS, not whether an auth handler logs a user's phone number, dumps profiles into localStorage, or forwards emails to analytics SDKs.",
  },
  {
    title: "GRC platforms leave devs with vague tickets",
    body: "Audit dashboards track PDFs and checkboxes, not the exact file:line violating least-privilege IAM or leaking fields into logs.",
  },
  {
    title: "Alert fatigue kills adoption",
    body: "Unverified warnings with high false-positive rates get muted in week one. PrivWard explicitly reports confidence, tuning deltas, and verification states.",
  },
  {
    title: "Source-code privacy anxiety",
    body: "Early-stage teams shouldn't have to upload private repos to a new vendor. Scans run locally or inside your own GitHub Actions runner by default.",
  },
] as const;

const STEPS = [
  {
    index: "01",
    title: "Local or runner scan",
    tag: "PW001–PW006 / OFFLINE",
    body: "Orchestrates Opengrep (PW001–PW003), Checkov (PW004), Gitleaks (PW005), and the .privward.yaml validator (PW006) with strict evidence redaction.",
  },
  {
    index: "02",
    title: "Versioned DPDP mapping",
    tag: "CATALOGUE / v2026.12.1",
    body: "Attaches separate version-controlled engineering references with official MeitY PDF SHA-256 digests, effective dates, commencement status, and certainty levels.",
  },
  {
    index: "03",
    title: "Verified fix preview",
    tag: "DIFF / RESCAN / NO AUTO-MERGE",
    body: "Applies proposed diffs in a disposable temp workspace, runs syntax checks/tests, and rescans. Marks verified_resolved only when the finding disappears with zero regressions.",
  },
] as const;

export default function LandingPage() {
  return (
    <div className="min-h-screen px-4 pb-12 sm:px-6 lg:px-[50px]">
      <div className="mx-auto max-w-[1340px]">
        {/* Header — atmospheric overlay style */}
        <header className="flex flex-wrap items-start justify-between gap-6 py-8 lg:py-10">
          <div className="flex flex-wrap items-center gap-x-10 gap-y-4">
            <Link
              href="/"
              className="flex h-[56px] w-[56px] shrink-0 items-center justify-center text-white transition-transform hover:scale-105 lg:h-[71px] lg:w-[71px]"
              aria-label="PrivWard home"
            >
              <PrivWardLogo className="h-full w-full" />
            </Link>
            <nav
              className="flex flex-wrap items-center gap-x-7 gap-y-3 text-[15px] font-medium text-white lg:gap-x-12 lg:text-[17px]"
              aria-label="Primary navigation"
            >
              <a href="#gap" className="inspiro-link">
                Why PrivWard
              </a>
              <a href="#how-it-works" className="inspiro-link">
                How it works
              </a>
              <a href="#dpdp-timeline" className="inspiro-link">
                DPDP 2027
              </a>
              <a href="#benchmarks" className="inspiro-link">
                Benchmarks
              </a>
              <a href="#pricing" className="inspiro-link">
                Pricing
              </a>
              <Link href="/login" className="inspiro-link text-[#1db954]">
                Sign in
              </Link>
            </nav>
          </div>

          <div
            className="inspiro-display hidden select-none text-right text-[64px] text-[#1db954] md:block lg:text-[108px]"
            aria-label="2027 DPDP enforcement year"
          >
            (20/
            <br />
            27)
          </div>
        </header>

        <main className="space-y-8 lg:space-y-12">
          {/* Hero — oversized neon lime headline + dark editorial column */}
          <section className="grid gap-10 pb-8 pt-6 lg:grid-cols-12 lg:items-end lg:pb-16 lg:pt-12">
            <div className="lg:col-span-8">
              <p className="mb-5 font-mono text-xs uppercase tracking-[0.18em] text-white/80">
                SAST / IaC / SECRETS / DPDP RULES 2025
              </p>
              <h1 className="inspiro-display text-[clamp(3.2rem,9.2vw,8.6rem)] uppercase text-[#1db954]">
                Privacy
                <br />
                Checks You
                <br />
                Can Fix.
              </h1>
            </div>

            <div className="lg:col-span-4 lg:pb-2">
              <div className="inspiro-card-dark p-6 sm:p-8">
                <h2 className="inspiro-heading text-xl text-white sm:text-2xl">
                  DPDP Phase 3 begins May 13, 2027.
                </h2>
                <div className="inspiro-divider-dark my-5 border-t" />
                <p className="text-[15px] leading-[1.6] text-[#a6a9b6]">
                  Scan Python/FastAPI, JS/TS/Next.js, Terraform AWS IaC, secrets,
                  and{" "}
                  <code className="font-mono text-xs text-white">
                    .privward.yaml
                  </code>{" "}
                  locally or inside your own GitHub runner. Review verified diffs
                  before merging.
                </p>
                <div className="mt-6 flex flex-wrap items-center gap-x-6 gap-y-3 text-sm font-semibold">
                  <Link
                    href="/dashboard"
                    className="inline-flex items-center gap-2 rounded-full bg-[#1db954] px-5 py-2.5 text-[#11131a] transition hover:bg-[#1ed760]"
                  >
                    Open Dashboard
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                  <a href="#github-action" className="inspiro-link text-white">
                    Scroll to Action
                    <ArrowDown className="h-3.5 w-3.5" />
                  </a>
                </div>
                <p className="mt-5 text-[11px] leading-relaxed text-[#989aa6]">
                  Engineering tool only — not legal advice or DPDP compliance
                  certification.
                </p>
              </div>
            </div>
          </section>

          {/* Section 1 — Dark card: The Gap */}
          <section id="gap" className="inspiro-card-dark px-6 py-12 sm:px-10 sm:py-16 lg:py-20">
            <div className="mb-10 flex flex-wrap items-end justify-between gap-4">
              <h2 className="inspiro-heading text-[clamp(2rem,4.8vw,4rem)] uppercase text-white">
                Built For The Gap
              </h2>
              <p className="font-mono text-xs uppercase tracking-[0.14em] text-[#989aa6]">
                5–50 Devs / Indian SaaS / Agencies
              </p>
            </div>
            <div>
              {GAP_ITEMS.map((item) => (
                <div
                  key={item.title}
                  className="inspiro-divider-dark grid gap-4 border-t py-8 sm:py-10 md:grid-cols-2 md:gap-8"
                >
                  <h3 className="inspiro-heading text-2xl text-[#1db954] sm:text-3xl">
                    {item.title}
                  </h3>
                  <p className="text-[15px] leading-[1.6] text-[#a6a9b6] sm:text-base">
                    {item.body}
                  </p>
                </div>
              ))}
            </div>
          </section>

          {/* Section 2 — Light card: How It Works */}
          <section
            id="how-it-works"
            className="inspiro-card-light px-6 py-12 sm:px-10 sm:py-16 lg:py-20"
          >
            <div className="grid gap-10 lg:grid-cols-12">
              <div className="lg:col-span-5">
                <p className="font-mono text-xs uppercase tracking-[0.16em] text-[#5c5f6a]">
                  WORKFLOW / 03 STEPS
                </p>
                <p className="mt-4 text-sm leading-relaxed text-[#5c5f6a]">
                  Every finding stays local or inside your runner unless you
                  explicitly opt into redacted metadata ingestion or BYO-key AI
                  remediation.
                </p>
                <Link
                  href="/findings"
                  className="inspiro-link mt-6 text-sm font-semibold text-[#11131a]"
                >
                  Inspect sample findings
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </div>
              <div className="lg:col-span-7">
                <h2 className="inspiro-heading text-[clamp(2rem,4vw,3.5rem)] text-[#11131a]">
                  Find real issues, map statutory context, verify every patch before review.
                </h2>
              </div>
            </div>

            <div className="mt-14">
              {STEPS.map((step) => (
                <div
                  key={step.index}
                  className="inspiro-divider-light grid gap-4 border-t py-8 sm:py-10 md:grid-cols-12 md:items-baseline"
                >
                  <span className="font-mono text-sm font-semibold text-[#5c5f6a] md:col-span-2">
                    ({step.index})
                  </span>
                  <div className="md:col-span-4">
                    <h3 className="inspiro-heading text-2xl text-[#11131a] sm:text-3xl">
                      {step.title}
                    </h3>
                    <p className="mt-1 font-mono text-[11px] uppercase tracking-wider text-[#5c5f6a]">
                      {step.tag}
                    </p>
                  </div>
                  <p className="text-[15px] leading-[1.6] text-[#454852] md:col-span-6">
                    {step.body}
                  </p>
                </div>
              ))}
            </div>
          </section>

          {/* Section 3 — Dark card: GitHub Action */}
          <section
            id="github-action"
            className="inspiro-card-dark px-6 py-12 sm:px-10 sm:py-16 lg:py-20"
          >
            <div className="grid gap-10 lg:grid-cols-12 lg:items-start">
              <div className="lg:col-span-5">
                <p className="font-mono text-xs uppercase tracking-[0.16em] text-[#1db954]">
                  CI / PULL REQUESTS / SARIF 2.1.0
                </p>
                <h2 className="inspiro-heading mt-4 text-[clamp(2rem,4.2vw,3.6rem)] uppercase text-white">
                  Drop Into PRs In 30 Lines
                </h2>
                <p className="mt-5 text-[15px] leading-[1.6] text-[#a6a9b6]">
                  Runs inside GitHub&apos;s runner with no external code upload.
                  Emits SARIF 2.1.0 directly to GitHub Code Scanning and fails
                  only when findings exceed your chosen{" "}
                  <code className="font-mono text-xs text-white">fail-on</code>{" "}
                  threshold.
                </p>
                <ul className="inspiro-divider-dark mt-8 divide-y border-y text-sm text-neutral-200">
                  <li className="py-3.5">
                    <span className="mr-2 text-[#1db954]">/</span>
                    Redacted snippets only in SARIF, JSON, and Markdown
                  </li>
                  <li className="py-3.5">
                    <span className="mr-2 text-[#1db954]">/</span>
                    No LLM API key required for deterministic scans
                  </li>
                  <li className="py-3.5">
                    <span className="mr-2 text-[#1db954]">/</span>
                    Hardened container smoke-tested with{" "}
                    <code className="font-mono text-xs text-white">
                      --network=none
                    </code>
                  </li>
                </ul>
              </div>
              <div className="overflow-hidden rounded-[20px] border border-[#2d303c] bg-[#0a0b10] lg:col-span-7">
                <div className="flex items-center justify-between border-b border-[#2d303c] px-5 py-3.5">
                  <span className="font-mono text-xs text-[#a6a9b6]">
                    .github/workflows/privward.yml
                  </span>
                  <CopyButton value={GITHUB_ACTION_YAML} label="Copy YAML" />
                </div>
                <pre className="overflow-x-auto p-5 font-mono text-xs leading-6 text-neutral-200">
                  <code>{GITHUB_ACTION_YAML}</code>
                </pre>
              </div>
            </div>
          </section>

          {/* Section 4 — Light card: DPDP Timeline */}
          <section
            id="dpdp-timeline"
            className="inspiro-card-light px-6 py-12 sm:px-10 sm:py-16 lg:py-20"
          >
            <div className="mb-10 flex flex-wrap items-end justify-between gap-4">
              <h2 className="inspiro-heading text-[clamp(2rem,4.5vw,3.8rem)] uppercase text-[#11131a]">
                DPDP Timeline
              </h2>
              <p className="max-w-md text-xs leading-relaxed text-[#5c5f6a]">
                Verified primary MeitY Gazette PDFs recorded in{" "}
                <code className="font-mono text-[#11131a]">
                  rules/dpdp/sources.yaml
                </code>
                . Qualified Indian counsel review remains pending before commercial claims.
              </p>
            </div>
            <div>
              {DPDP_MILESTONES.map((row) => (
                <div
                  key={row.phase}
                  className="inspiro-divider-light grid gap-4 border-t py-8 sm:py-10 md:grid-cols-12 md:items-start"
                >
                  <div className="md:col-span-4">
                    <h3 className="inspiro-heading text-3xl text-[#11131a] sm:text-4xl">
                      {row.phase}
                    </h3>
                    <p className="mt-1 font-mono text-xs text-[#5c5f6a]">
                      {row.notification}
                    </p>
                  </div>
                  <p className="text-[15px] leading-[1.6] text-[#454852] md:col-span-5">
                    {row.scope}
                  </p>
                  <div className="md:col-span-3 md:text-right">
                    <p className="font-mono text-sm font-semibold text-[#11131a]">
                      {row.date}
                    </p>
                    <span
                      className={`mt-2 inline-flex rounded-full px-3 py-1 text-[11px] font-semibold uppercase tracking-wide ${
                        row.active
                          ? "bg-[#11131a] text-[#1db954]"
                          : "bg-[#1db954] text-[#11131a]"
                      }`}
                    >
                      {row.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Section 5 — Dark card: Honest Benchmarks */}
          <section
            id="benchmarks"
            className="inspiro-card-dark px-6 py-12 sm:px-10 sm:py-16 lg:py-20"
          >
            <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
              <div>
                <p className="font-mono text-xs uppercase tracking-[0.16em] text-[#1db954]">
                  MEASURED / docs/EVALUATION.md
                </p>
                <h2 className="inspiro-heading mt-3 text-[clamp(2rem,4.2vw,3.6rem)] uppercase text-white">
                  Honest Benchmarks
                </h2>
              </div>
              <p className="max-w-md text-xs leading-relaxed text-[#a6a9b6]">
                Synthetic fixture accuracy is separated from small real-world OSS
                corpora. Unlabeled recall is never extrapolated.
              </p>
            </div>
            <div className="overflow-x-auto border-y border-[#4f4f4f]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#4f4f4f] text-[11px] uppercase tracking-wider text-[#989aa6]">
                  <tr>
                    <th className="py-4 pr-4 font-medium">Cohort</th>
                    <th className="px-4 py-4 font-medium">Scope</th>
                    <th className="px-4 py-4 font-medium">Wall Time</th>
                    <th className="px-4 py-4 font-medium">Findings</th>
                    <th className="px-4 py-4 font-medium">Precision</th>
                    <th className="py-4 pl-4 font-medium">Recall</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2f323d]">
                  {EVALUATION_ROWS.map((row) => (
                    <tr key={row.cohort} className="align-top">
                      <td className="whitespace-nowrap py-4 pr-4 font-semibold text-white">
                        {row.cohort}
                      </td>
                      <td className="px-4 py-4 text-[#a6a9b6]">
                        <div>{row.detail}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#8d909e]">
                          {row.files}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-4 font-mono text-neutral-200">
                        {row.duration}
                      </td>
                      <td className="whitespace-nowrap px-4 py-4 font-mono text-white">
                        {row.pw001_003}
                      </td>
                      <td className="whitespace-nowrap px-4 py-4 font-semibold text-[#1db954]">
                        {row.precision}
                      </td>
                      <td className="whitespace-nowrap py-4 pl-4 text-[#a6a9b6]">
                        {row.recallNote}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-5 text-xs leading-relaxed text-[#989aa6]">
              *Caution: <span className="font-mono text-white">2/2 (100.0%)</span>{" "}
              after fixing the 4 false positives found in the 8-repo cohort is an{" "}
              <strong className="text-white">in-sample</strong> result on a very
              small sample — not proof of 100% real-world precision. On the 5
              unseen out-of-sample repos, apps yielded 0{" "}
              <span className="font-mono">PW001–PW003</span> hits, and Terraform
              modules dropped from 286,997 ms to 87,091 ms (3.31× faster) after
              single-directory Checkov staging, with{" "}
              <span className="font-mono">PW004</span> dedup reducing 532 raw
              records to 51 unique locations.
            </p>
          </section>

          {/* Section 6 — Light card: Open-core vs SaaS */}
          <section
            id="pricing"
            className="inspiro-card-light px-6 py-12 sm:px-10 sm:py-16 lg:py-20"
          >
            <div className="mb-10 flex flex-wrap items-end justify-between gap-4">
              <h2 className="inspiro-heading text-[clamp(2rem,4.5vw,3.8rem)] uppercase text-[#11131a]">
                Open-Core / SaaS
              </h2>
              <span className="rounded-full bg-[#11131a] px-3.5 py-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#1db954]">
                Provisional sketch — not live billing
              </span>
            </div>
            <div className="grid gap-6 md:grid-cols-3">
              <div className="flex flex-col rounded-[22px] border border-[#e0e0e0] p-7">
                <p className="font-mono text-xs uppercase tracking-wider text-[#5c5f6a]">
                  01 / Community
                </p>
                <p className="inspiro-heading mt-4 text-4xl text-[#11131a]">
                  ₹0
                </p>
                <p className="mt-1 text-xs text-[#5c5f6a]">Apache-2.0 open source</p>
                <div className="inspiro-divider-light my-6 border-t" />
                <ul className="flex-1 space-y-3 text-sm text-[#353740]">
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    PW001–PW006 &amp; DPDP catalogue v2026.12.1
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    Terminal, JSON, SARIF 2.1.0 &amp; Markdown
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    BYO-key remediation &amp; offline validation
                  </li>
                </ul>
              </div>

              <div className="flex flex-col rounded-[22px] bg-[#1db954] p-7 text-[#11131a]">
                <p className="font-mono text-xs uppercase tracking-wider text-[#11131a]/75">
                  02 / Hosted Starter
                </p>
                <p className="inspiro-heading mt-4 text-4xl text-[#11131a]">
                  TBD
                </p>
                <p className="mt-1 text-xs text-[#11131a]/75">
                  Small startups (5–20 devs)
                </p>
                <div className="my-6 border-t border-[#11131a]/25" />
                <ul className="flex-1 space-y-3 text-sm text-[#11131a]">
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0" />
                    Multi-tenant FastAPI + PostgreSQL control plane
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0" />
                    Historical scan trends &amp; cross-repo filtering
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0" />
                    RBAC (owner / admin / dev / viewer) &amp; audit log
                  </li>
                </ul>
              </div>

              <div className="flex flex-col rounded-[22px] border border-[#e0e0e0] p-7">
                <p className="font-mono text-xs uppercase tracking-wider text-[#5c5f6a]">
                  03 / Hosted Team
                </p>
                <p className="inspiro-heading mt-4 text-4xl text-[#11131a]">
                  TBD
                </p>
                <p className="mt-1 text-xs text-[#5c5f6a]">
                  Multi-repo SaaS &amp; agencies
                </p>
                <div className="inspiro-divider-light my-6 border-t" />
                <ul className="flex-1 space-y-3 text-sm text-[#353740]">
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    GitHub App webhooks &amp; draft fix PRs (planned)
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    Managed ap-south-1 (Mumbai) AWS topology
                  </li>
                  <li className="flex gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#11131a]" />
                    Isolated sandbox validation &amp; alerts (planned)
                  </li>
                </ul>
              </div>
            </div>
          </section>

          {/* Footer — dark rounded CTA card */}
          <footer className="inspiro-card-dark px-6 py-12 sm:px-10 sm:py-16 lg:py-20">
            <h2 className="inspiro-display text-[clamp(2.4rem,6.5vw,5.8rem)] uppercase text-[#1db954]">
              Ready To Scan?
              <br />
              Ship Safely.
            </h2>

            <div className="mt-12 flex flex-wrap items-center justify-between gap-8">
              <div className="flex items-center gap-4">
                <PrivWardLogo className="h-12 w-12 text-white" />
                <div>
                  <p className="text-base font-semibold text-white">PrivWard</p>
                  <p className="text-xs text-[#989aa6]">
                    Open-core privacy engineering
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap gap-x-8 gap-y-3 text-sm font-medium text-white">
                <Link href="/dashboard" className="inspiro-link">
                  Dashboard
                </Link>
                <Link href="/repositories" className="inspiro-link">
                  Repositories
                </Link>
                <Link href="/findings" className="inspiro-link">
                  Findings
                </Link>
                <Link href="/remediations" className="inspiro-link">
                  Remediations
                </Link>
                <Link href="/login" className="inspiro-link text-[#1db954]">
                  Sign in
                </Link>
              </div>
            </div>

            <div className="inspiro-divider-dark my-10 border-t" />

            <div className="flex flex-col gap-2 text-xs text-[#989aa6] sm:flex-row sm:items-center sm:justify-between">
              <p>
                Privacy and security checks that developers can actually fix.
              </p>
              <p className="text-neutral-300">
                Engineering tool only — NOT legal advice or DPDP compliance certification.
              </p>
            </div>
          </footer>
        </main>
      </div>

      <ScrollToTopButton />
    </div>
  );
}
