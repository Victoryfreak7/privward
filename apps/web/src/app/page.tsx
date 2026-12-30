import {
  ArrowRight,
  Check,
  Code2,
  FileSearch,
  GitPullRequest,
  Scale,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import Link from "next/link";

import { CopyButton } from "@/components/copy-button";
import { PrivWardLogo } from "@/components/logo";
import { EVALUATION_ROWS, GITHUB_ACTION_YAML } from "@/lib/sample-data";

const DPDP_MILESTONES = [
  {
    phase: "Phase 1",
    date: "Nov 13, 2025",
    notification: "G.S.R. 843(E) – 845(E)",
    scope: "DPDP Act definitions, DPBI establishment & composition; Rules 1, 2, 17–21",
    status: "In force",
    tone: "text-emerald-300 border-emerald-500/35 bg-emerald-500/10",
  },
  {
    phase: "Phase 2",
    date: "Nov 13, 2026",
    notification: "G.S.R. 843(E) / 846(E)",
    scope: "Consent Manager registration & oversight (s.6(9), s.27(1)(d); Rule 4)",
    status: "In force",
    tone: "text-emerald-300 border-emerald-500/35 bg-emerald-500/10",
  },
  {
    phase: "Phase 3",
    date: "May 13, 2027",
    notification: "G.S.R. 843(E) / 846(E)",
    scope:
      "Core Data Fiduciary duties & rights: s.3–17 (incl. s.8 & s.12), penalties s.28–34; Rules 3, 5–16, 22–23",
    status: "~4.5 months away",
    tone: "text-amber-300 border-amber-500/35 bg-amber-500/10",
  },
] as const;

const PROBLEMS = [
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

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-[#080d18] text-slate-100">
      {/* Top nav */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#080d18]/90 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <Link href="/" className="flex items-center gap-2.5">
            <PrivWardLogo className="h-7 w-7" />
            <span className="text-base font-semibold tracking-tight text-slate-100">
              PrivWard
            </span>
          </Link>
          <nav className="hidden items-center gap-6 text-sm text-slate-400 md:flex">
            <a href="#how-it-works" className="hover:text-slate-100">
              How it works
            </a>
            <a href="#dpdp-timeline" className="hover:text-slate-100">
              May 2027 DPDP
            </a>
            <a href="#benchmarks" className="hover:text-slate-100">
              Benchmarks
            </a>
            <a href="#pricing" className="hover:text-slate-100">
              Pricing
            </a>
          </nav>
          <div className="flex items-center gap-2.5">
            <Link
              href="/login"
              className="hidden rounded-md border border-slate-800 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 sm:inline-flex"
            >
              Sign in
            </Link>
            <Link
              href="/findings"
              className="hidden rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 hover:bg-slate-800 sm:inline-flex"
            >
              Preview Findings
            </Link>
            <Link
              href="/dashboard"
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Open Dashboard
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="border-b border-slate-800/80 px-4 py-16 sm:px-6 sm:py-24">
          <div className="mx-auto max-w-6xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300">
              <Scale className="h-3.5 w-3.5" />
              DPDP Phase 3 obligations commence May 13, 2027
            </div>
            <h1 className="mt-6 max-w-3xl text-3xl font-semibold tracking-tight text-slate-50 sm:text-5xl sm:leading-[1.12]">
              Privacy and security checks that developers can actually fix.
            </h1>
            <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-400 sm:text-lg">
              Scan Python/FastAPI, JS/TS/Next.js, Terraform AWS IaC, secrets, and{" "}
              <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-sm text-slate-200">
                .privward.yaml
              </code>{" "}
              inside your own machine or GitHub runner. Map technical findings to
              versioned DPDP engineering references and review verified diffs before
              merging.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Link
                href="/dashboard"
                className="inline-flex items-center gap-2 rounded-md bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500"
              >
                Explore Offline Preview
                <ArrowRight className="h-4 w-4" />
              </Link>
              <a
                href="#github-action"
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-5 py-2.5 text-sm font-medium text-slate-200 hover:border-slate-500 hover:bg-slate-800"
              >
                <Terminal className="h-4 w-4 text-slate-400" />
                Add GitHub Action
              </a>
            </div>
            <p className="mt-6 max-w-2xl text-xs text-slate-500">
              Engineering tool only —{" "}
              <span className="text-slate-400">
                NOT legal advice or DPDP compliance certification.
              </span>{" "}
              Code stays in your environment by default; hosted SaaS control plane
              ingests only normalized, redacted findings metadata.
            </p>
          </div>
        </section>

        {/* Problem */}
        <section className="border-b border-slate-800/80 bg-[#0b1120] px-4 py-16 sm:px-6">
          <div className="mx-auto max-w-6xl">
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              Built for the gap between SAST and compliance checklists
            </h2>
            <p className="mt-2 max-w-2xl text-sm text-slate-400">
              Designed first for 5–50 developer Indian SaaS startups and software
              agencies preparing codebases ahead of May 2027.
            </p>
            <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {PROBLEMS.map((item) => (
                <div
                  key={item.title}
                  className="rounded-lg border border-slate-800 bg-[#0e1526] p-5"
                >
                  <h3 className="text-sm font-semibold text-slate-100">
                    {item.title}
                  </h3>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    {item.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* How it works */}
        <section id="how-it-works" className="border-b border-slate-800/80 px-4 py-16 sm:px-6">
          <div className="mx-auto max-w-6xl">
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              How it works
            </h2>
            <div className="mt-8 grid gap-5 md:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-6">
                <div className="flex h-9 w-9 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                  <Code2 className="h-4 w-4" />
                </div>
                <p className="mt-4 font-mono text-[11px] text-emerald-400">STEP 01</p>
                <h3 className="mt-1 text-base font-semibold text-slate-100">
                  Local or runner scan
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Orchestrates Opengrep (<span className="font-mono text-xs text-slate-300">PW001–PW003</span>),
                  Checkov (<span className="font-mono text-xs text-slate-300">PW004</span>),
                  Gitleaks (<span className="font-mono text-xs text-slate-300">PW005</span>),
                  and the <span className="font-mono text-xs text-slate-300">.privward.yaml</span>{" "}
                  validator (<span className="font-mono text-xs text-slate-300">PW006</span>)
                  with strict evidence redaction.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-6">
                <div className="flex h-9 w-9 items-center justify-center rounded-md border border-sky-500/30 bg-sky-500/10 text-sky-300">
                  <FileSearch className="h-4 w-4" />
                </div>
                <p className="mt-4 font-mono text-[11px] text-sky-400">STEP 02</p>
                <h3 className="mt-1 text-base font-semibold text-slate-100">
                  Versioned DPDP mapping
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Attaches separate version-controlled engineering references
                  (<span className="font-mono text-xs text-slate-300">v2026.12.1</span>)
                  with official Gazette citations, effective dates, commencement
                  status, and certainty levels.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#0e1526] p-6">
                <div className="flex h-9 w-9 items-center justify-center rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-300">
                  <GitPullRequest className="h-4 w-4" />
                </div>
                <p className="mt-4 font-mono text-[11px] text-amber-400">STEP 03</p>
                <h3 className="mt-1 text-base font-semibold text-slate-100">
                  Verified fix preview
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Applies proposed diffs in a disposable temp workspace, runs syntax
                  checks/tests, and rescans. Marks{" "}
                  <span className="font-mono text-xs text-emerald-300">
                    verified_resolved
                  </span>{" "}
                  only when the finding disappears with zero regressions. Never auto-merges.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* GitHub Action YAML */}
        <section
          id="github-action"
          className="border-b border-slate-800/80 bg-[#0b1120] px-4 py-16 sm:px-6"
        >
          <div className="mx-auto grid max-w-6xl gap-8 lg:grid-cols-12 lg:items-start">
            <div className="lg:col-span-5">
              <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
                Drop into pull requests in 30 lines
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-slate-400">
                Runs inside GitHub&apos;s runner with no external code upload. Emits
                SARIF 2.1.0 directly to GitHub Code Scanning plus a PR summary
                report, failing only when findings exceed your chosen{" "}
                <code className="rounded bg-slate-900 px-1 py-0.5 font-mono text-xs text-slate-200">
                  fail-on
                </code>{" "}
                threshold.
              </p>
              <ul className="mt-5 space-y-2.5 text-sm text-slate-300">
                <li className="flex items-start gap-2">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>Redacted snippets only in SARIF, JSON, and Markdown</span>
                </li>
                <li className="flex items-start gap-2">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>No LLM API key required for deterministic scans</span>
                </li>
                <li className="flex items-start gap-2">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>Hardened container smoke-tested with <code className="font-mono text-xs">--network=none</code></span>
                </li>
              </ul>
            </div>
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#070b14] lg:col-span-7">
              <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/60 px-4 py-2.5">
                <span className="font-mono text-xs text-slate-400">
                  .github/workflows/privward.yml
                </span>
                <CopyButton value={GITHUB_ACTION_YAML} label="Copy YAML" />
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-xs leading-6 text-slate-200">
                <code>{GITHUB_ACTION_YAML}</code>
              </pre>
            </div>
          </div>
        </section>

        {/* May 13, 2027 DPDP context */}
        <section id="dpdp-timeline" className="border-b border-slate-800/80 px-4 py-16 sm:px-6">
          <div className="mx-auto max-w-6xl">
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              India DPDP phased commencement timeline
            </h2>
            <p className="mt-2 max-w-2xl text-sm text-slate-400">
              Engineering readiness context as of December 29, 2026. Primary Gazette
              PDF hashes are tracked in{" "}
              <code className="rounded bg-slate-900 px-1 py-0.5 font-mono text-xs text-slate-300">
                rules/dpdp/sources.yaml
              </code>{" "}
              and counsel review remains pending before commercial compliance claims.
            </p>
            <div className="mt-6 overflow-x-auto rounded-lg border border-slate-800 bg-[#0e1526]">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Phase</th>
                    <th className="px-4 py-3 font-medium">Effective Date</th>
                    <th className="px-4 py-3 font-medium">Notification</th>
                    <th className="px-4 py-3 font-medium">Scope</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {DPDP_MILESTONES.map((row) => (
                    <tr key={row.phase}>
                      <td className="px-4 py-3 font-medium text-slate-100 whitespace-nowrap">
                        {row.phase}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200 whitespace-nowrap">
                        {row.date}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">
                        {row.notification}
                      </td>
                      <td className="px-4 py-3 text-slate-300">{row.scope}</td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-medium ${row.tone}`}
                        >
                          {row.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* Honest measured benchmarks */}
        <section
          id="benchmarks"
          className="border-b border-slate-800/80 bg-[#0b1120] px-4 py-16 sm:px-6"
        >
          <div className="mx-auto max-w-6xl">
            <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
              Honest measured benchmarks (docs/EVALUATION.md)
            </h2>
            <p className="mt-2 max-w-3xl text-sm text-slate-400">
              We separate synthetic fixture accuracy from small real-world OSS
              corpora and never extrapolate unlabeled recall. Scanned on 2026-12-29
              with Opengrep 2.2.0, Gitleaks 8.30.1, and Checkov 3.4.20.
            </p>
            <div className="mt-6 overflow-x-auto rounded-lg border border-slate-800 bg-[#0e1526]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Cohort</th>
                    <th className="px-4 py-3 font-medium">Scope</th>
                    <th className="px-4 py-3 font-medium">Wall Time</th>
                    <th className="px-4 py-3 font-medium">Findings</th>
                    <th className="px-4 py-3 font-medium">Measured Precision</th>
                    <th className="px-4 py-3 font-medium">Recall</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {EVALUATION_ROWS.map((row) => (
                    <tr key={row.cohort} className="align-top">
                      <td className="px-4 py-3 font-medium text-slate-100 whitespace-nowrap">
                        {row.cohort}
                      </td>
                      <td className="px-4 py-3 text-slate-400">
                        <div>{row.detail}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                          {row.files}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">
                        {row.duration}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200 whitespace-nowrap">
                        {row.pw001_003}
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-100 whitespace-nowrap">
                        {row.precision}
                      </td>
                      <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                        {row.recallNote}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-500">
              *Caution: <span className="font-mono text-slate-400">2/2 (100.0%)</span>{" "}
              after fixing the 4 false positives found in the 8-repo cohort is an{" "}
              <strong className="text-slate-300">in-sample</strong> result on a very
              small sample — not proof of 100% real-world precision. On the 5 unseen
              out-of-sample repos, apps yielded 0 <span className="font-mono">PW001–PW003</span>{" "}
              hits (<span className="font-mono">N/A 0/0</span> positive precision),
              and Terraform modules surfaced 54 <span className="font-mono">PW004</span>{" "}
              findings (18 <span className="font-mono">CKV_TF_1</span> example pinning checks).
              <span className="font-mono"> PW005</span> Gitleaks matches were 100% redacted
              (27/27 in-sample, 3/3 out-of-sample). After §9 single-directory Checkov
              staging, IaC scan time dropped from 286,997 ms to 87,091 ms (3.31× faster,
              <span className="font-mono"> CKV_TF_1</span> 18→0), while exposing a
              caller-expansion duplication trade-off (54→532 raw records across 51 unique
              locations). <span className="font-mono">PW006</span> missing-manifest
              advisories are excluded from code-rule precision.
            </p>
          </div>
        </section>

        {/* Provisional pricing */}
        <section id="pricing" className="border-b border-slate-800/80 px-4 py-16 sm:px-6">
          <div className="mx-auto max-w-6xl">
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="text-xl font-semibold tracking-tight text-slate-100 sm:text-2xl">
                Open-core vs. Hosted SaaS
              </h2>
              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                Provisional sketch — not live billing
              </span>
            </div>
            <p className="mt-2 max-w-2xl text-sm text-slate-400">
              Pricing tiers are provisional concepts to test with early Indian SaaS
              teams; no payments are active in v0.1.
            </p>
            <div className="mt-8 grid gap-5 md:grid-cols-3">
              <div className="flex flex-col rounded-lg border border-slate-800 bg-[#0e1526] p-6">
                <h3 className="text-sm font-semibold text-slate-100">
                  Community (Open Core)
                </h3>
                <p className="mt-2 text-2xl font-semibold text-slate-50">
                  ₹0 <span className="text-xs font-normal text-slate-400">/ Apache-2.0</span>
                </p>
                <p className="mt-2 text-xs text-slate-400">
                  Local CLI and GitHub Action running entirely on your machine or runner.
                </p>
                <ul className="mt-5 flex-1 space-y-2 text-xs text-slate-300">
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Rules PW001–PW006 &amp; DPDP catalogue v2026.12.1
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Terminal, JSON, SARIF 2.1.0 &amp; Markdown reports
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    BYO-key opt-in remediation &amp; offline patch validation
                  </li>
                </ul>
              </div>
              <div className="flex flex-col rounded-lg border border-emerald-500/40 bg-[#0e1828] p-6">
                <h3 className="text-sm font-semibold text-emerald-300">
                  Hosted Starter (Provisional)
                </h3>
                <p className="mt-2 text-2xl font-semibold text-slate-50">
                  TBD <span className="text-xs font-normal text-slate-400">/ org / month</span>
                </p>
                <p className="mt-2 text-xs text-slate-400">
                  Centralized findings dashboard for small startups (5–20 devs) ingesting
                  redacted metadata only.
                </p>
                <ul className="mt-5 flex-1 space-y-2 text-xs text-slate-300">
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Multi-tenant FastAPI + PostgreSQL control plane
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Historical scan trends &amp; cross-repo filtering
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    RBAC (owner / admin / developer / viewer) &amp; audit log
                  </li>
                </ul>
              </div>
              <div className="flex flex-col rounded-lg border border-slate-800 bg-[#0e1526] p-6">
                <h3 className="text-sm font-semibold text-slate-100">
                  Hosted Team (Provisional)
                </h3>
                <p className="mt-2 text-2xl font-semibold text-slate-50">
                  TBD <span className="text-xs font-normal text-slate-400">/ org / month</span>
                </p>
                <p className="mt-2 text-xs text-slate-400">
                  For growing SaaS teams and dev agencies managing multiple client repos.
                </p>
                <ul className="mt-5 flex-1 space-y-2 text-xs text-slate-300">
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    GitHub App webhooks &amp; draft fix PR workflows (planned)
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Managed ap-south-1 (Mumbai) hosting topology
                  </li>
                  <li className="flex gap-2">
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    Isolated sandbox validation &amp; Slack/Teams alerts (planned)
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="px-4 py-8 text-xs text-slate-500 sm:px-6">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <PrivWardLogo className="h-5 w-5" />
            <span className="text-slate-300">PrivWard</span>
            <span>— Privacy and security checks that developers can actually fix.</span>
          </div>
          <p className="text-slate-400">
            Engineering tool only — NOT legal advice or DPDP compliance certification.
          </p>
        </div>
      </footer>
    </div>
  );
}
