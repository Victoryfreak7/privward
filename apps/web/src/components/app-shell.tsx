"use client";

import {
  AlertTriangle,
  CheckCircle2,
  FolderGit2,
  GitCompareArrows,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Settings,
  ShieldAlert,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";

import { PrivWardLogo } from "./logo";
import { usePrivWardData } from "./providers";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Overview", icon: LayoutDashboard },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/remediations", label: "Remediations", icon: GitCompareArrows },
  { href: "/settings", label: "Settings", icon: Settings },
] as const;

export function AppShell({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
}) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const {
    mode,
    loading,
    errorMessage,
    organizations,
    catalogue,
    retry,
    usePreviewFallback,
  } = usePrivWardData();

  const activeOrgName = organizations[0]?.name ?? "PrivWard Workspace";

  function isActive(href: string): boolean {
    return pathname === href || (href !== "/dashboard" && pathname.startsWith(`${href}/`));
  }

  return (
    <div className="flex min-h-screen bg-[#080d18] text-slate-100">
      {/* Desktop sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-800/90 bg-[#0b1120] lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-800/90 px-4">
          <Link href="/" className="flex items-center gap-2.5 hover:opacity-90">
            <PrivWardLogo className="h-6 w-6 shrink-0" />
            <span className="text-sm font-semibold tracking-tight text-slate-100">
              PrivWard
            </span>
          </Link>
          <span className="ml-auto rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            v0.1
          </span>
        </div>

        <div className="border-b border-slate-800/80 px-4 py-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Organization
          </p>
          <p className="mt-1 truncate text-xs font-medium text-slate-200" title={activeOrgName}>
            {activeOrgName}
          </p>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active = isActive(href);
            return (
              <Link
                key={href}
                href={href}
                className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition ${
                  active
                    ? "border border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                    : "border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/90 p-4 text-[11px] leading-relaxed text-slate-500">
          <p className="font-mono text-slate-400">
            DPDP catalogue v{catalogue.catalogue_version}
          </p>
          <p className="mt-1">
            Phase 3 deadline: <span className="text-amber-300/90">May 13, 2027</span>
          </p>
          <p className="mt-2">
            Engineering tool only — not legal advice or DPDP compliance certification.
          </p>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <button
            type="button"
            className="fixed inset-0 bg-black/65"
            aria-label="Close navigation menu"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0b1120]">
            <div className="flex h-14 items-center justify-between border-b border-slate-800 px-4">
              <Link
                href="/"
                onClick={() => setMobileOpen(false)}
                className="flex items-center gap-2.5"
              >
                <PrivWardLogo className="h-6 w-6" />
                <span className="text-sm font-semibold text-slate-100">PrivWard</span>
              </Link>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                aria-label="Close navigation"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-3" aria-label="Mobile navigation">
              {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
                const active = isActive(href);
                return (
                  <Link
                    key={href}
                    href={href}
                    onClick={() => setMobileOpen(false)}
                    className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
                      active
                        ? "border border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                        : "border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    {label}
                  </Link>
                );
              })}
            </nav>
          </aside>
        </div>
      ) : null}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-slate-800/90 bg-[#080d18]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-sm font-semibold text-slate-100 sm:text-base">
                {title}
              </h1>
              {subtitle ? (
                <p className="hidden truncate text-xs text-slate-400 sm:block">
                  {subtitle}
                </p>
              ) : null}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            {mode === "live" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Live API
              </span>
            ) : mode === "error" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300">
                <AlertTriangle className="h-3.5 w-3.5" />
                API Error
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-300">
                <AlertTriangle className="h-3.5 w-3.5" />
                Offline Preview
              </span>
            )}
            <Link
              href="/login"
              className="hidden rounded border border-slate-800 bg-transparent px-2.5 py-1 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 md:inline-flex"
            >
              Sign in
            </Link>
            <Link
              href="/settings"
              className="hidden rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-slate-500 hover:bg-slate-800 sm:inline-flex"
            >
              API Config
            </Link>
          </div>
        </header>

        {/* Honest source banner */}
        {mode === "preview" ? (
          <div className="border-b border-amber-500/25 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-200 lg:px-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p>
                <strong className="font-semibold text-amber-100">
                  Sample Fixture Data (Offline Preview):
                </strong>{" "}
                Showing synthetic PrivWard fixtures (<span className="font-mono">PW001–PW006</span>, catalogue{" "}
                <span className="font-mono">v{catalogue.catalogue_version}</span>). This is{" "}
                <span className="underline decoration-amber-400/60 underline-offset-2">
                  not live customer telemetry
                </span>
                .
              </p>
              <Link
                href="/settings"
                className="font-medium text-amber-200 underline underline-offset-2 hover:text-white"
              >
                Connect live API
              </Link>
            </div>
          </div>
        ) : null}

        {mode === "error" ? (
          <div className="border-b border-rose-500/30 bg-rose-950/35 px-4 py-2.5 text-xs text-rose-200 lg:px-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p>
                <strong className="font-semibold text-rose-100">
                  Live API unreachable:
                </strong>{" "}
                {errorMessage ?? "Request failed."} Showing offline sample fixtures below so the UI remains inspectable.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={retry}
                  className="inline-flex items-center gap-1 rounded border border-rose-400/40 bg-rose-900/50 px-2 py-1 font-medium text-rose-100 hover:bg-rose-800/60"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
                <button
                  type="button"
                  onClick={usePreviewFallback}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 font-medium text-slate-200 hover:bg-slate-800"
                >
                  Use Preview
                </button>
              </div>
            </div>
          </div>
        ) : null}

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 lg:px-6">
          {loading ? (
            <div className="mb-4 rounded-md border border-slate-800 bg-[#0e1526] px-4 py-2.5 text-xs text-slate-400">
              Syncing with configured PrivWard API…
            </div>
          ) : null}
          {children}
        </main>

        <footer className="border-t border-slate-800/90 px-4 py-4 text-xs text-slate-500 lg:px-6">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
            <p>
              PrivWard — Privacy and security checks that developers can actually fix.
            </p>
            <p>
              Engineering tool only — NOT legal advice or DPDP compliance certification.
            </p>
          </div>
        </footer>
      </div>
    </div>
  );
}
