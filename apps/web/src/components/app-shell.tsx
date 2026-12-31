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
    <div className="flex min-h-screen gap-0 p-0 text-white lg:gap-4 lg:p-4">
      {/* Desktop sidebar — floating dark card */}
      <aside className="hidden w-64 shrink-0 flex-col rounded-[28px] bg-[#11131a] lg:flex">
        <div className="flex h-16 items-center gap-3 border-b border-[#4f4f4f]/70 px-5">
          <Link href="/" className="flex items-center gap-3 hover:opacity-90">
            <PrivWardLogo className="h-7 w-7 shrink-0 text-white" />
            <span className="text-base font-semibold tracking-tight text-white">
              PrivWard
            </span>
          </Link>
          <span className="ml-auto rounded-full bg-[#9eff00] px-2 py-0.5 font-mono text-[10px] font-bold text-[#11131a]">
            v0.1
          </span>
        </div>

        <div className="border-b border-[#4f4f4f]/70 px-5 py-4">
          <p className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#989aa6]">
            Organization
          </p>
          <p className="mt-1 truncate text-xs font-medium text-white" title={activeOrgName}>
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
                className={`flex items-center gap-2.5 rounded-full px-4 py-2.5 text-sm font-medium transition ${
                  active
                    ? "bg-[#9eff00] text-[#11131a]"
                    : "text-[#c4c6d0] hover:bg-white/8 hover:text-white"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-[#4f4f4f]/70 p-5 text-[11px] leading-relaxed text-[#989aa6]">
          <p className="font-mono text-white">
            DPDP v{catalogue.catalogue_version}
          </p>
          <p className="mt-1">
            Phase 3: <span className="text-[#9eff00]">May 13, 2027</span>
          </p>
          <p className="mt-2">
            Engineering tool only — not legal advice or DPDP certification.
          </p>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <button
            type="button"
            className="fixed inset-0 bg-black/70"
            aria-label="Close navigation menu"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 flex w-72 flex-col bg-[#11131a]">
            <div className="flex h-16 items-center justify-between border-b border-[#4f4f4f] px-5">
              <Link
                href="/"
                onClick={() => setMobileOpen(false)}
                className="flex items-center gap-2.5"
              >
                <PrivWardLogo className="h-7 w-7 text-white" />
                <span className="text-sm font-semibold text-white">PrivWard</span>
              </Link>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                className="rounded-full p-1.5 text-[#c4c6d0] hover:bg-white/10 hover:text-white"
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
                    className={`flex items-center gap-2.5 rounded-full px-4 py-2.5 text-sm font-medium ${
                      active
                        ? "bg-[#9eff00] text-[#11131a]"
                        : "text-[#c4c6d0] hover:bg-white/8 hover:text-white"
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

      {/* Main area — rounded dark surface card */}
      <div className="flex min-w-0 flex-1 flex-col bg-[#11131a] lg:rounded-[28px]">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-[#4f4f4f]/70 bg-[#11131a]/95 px-4 backdrop-blur lg:rounded-t-[28px] lg:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-full border border-[#4f4f4f] p-2 text-white hover:bg-white/10 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="inspiro-heading truncate text-base text-white sm:text-lg">
                {title}
              </h1>
              {subtitle ? (
                <p className="hidden truncate text-xs text-[#989aa6] sm:block">
                  {subtitle}
                </p>
              ) : null}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            {mode === "live" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[#9eff00]/15 px-3 py-1 text-[11px] font-medium text-[#9eff00]">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Live API
              </span>
            ) : mode === "error" ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-400/40 bg-rose-500/15 px-3 py-1 text-[11px] font-medium text-rose-200">
                <AlertTriangle className="h-3.5 w-3.5" />
                API Error
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#9eff00]/40 bg-[#9eff00]/10 px-3 py-1 text-[11px] font-medium text-[#9eff00]">
                <AlertTriangle className="h-3.5 w-3.5" />
                Offline Preview
              </span>
            )}
            <Link
              href="/login"
              className="inspiro-link hidden text-xs font-medium text-white md:inline-flex"
            >
              Sign in
            </Link>
            <Link
              href="/settings"
              className="hidden rounded-full border border-[#4f4f4f] px-3 py-1.5 text-xs font-medium text-white transition hover:border-[#9eff00] hover:text-[#9eff00] sm:inline-flex"
            >
              API Config
            </Link>
          </div>
        </header>

        {/* Honest source banner */}
        {mode === "preview" ? (
          <div className="border-b border-[#4f4f4f]/70 bg-[#9eff00] px-4 py-2.5 text-xs text-[#11131a] lg:px-7">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p>
                <strong className="font-semibold">
                  Sample Fixture Data (Offline Preview):
                </strong>{" "}
                Showing synthetic PrivWard fixtures (
                <span className="font-mono">PW001–PW006</span>, catalogue{" "}
                <span className="font-mono">v{catalogue.catalogue_version}</span>
                ). This is{" "}
                <span className="underline underline-offset-2">
                  not live customer telemetry
                </span>
                .
              </p>
              <Link
                href="/settings"
                className="font-semibold underline underline-offset-2 hover:opacity-75"
              >
                Connect live API
              </Link>
            </div>
          </div>
        ) : null}

        {mode === "error" ? (
          <div className="border-b border-rose-400/35 bg-rose-950/45 px-4 py-2.5 text-xs text-rose-100 lg:px-7">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p>
                <strong className="font-semibold">Live API unreachable:</strong>{" "}
                {errorMessage ?? "Request failed."} Showing offline sample
                fixtures below so the UI remains inspectable.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={retry}
                  className="inline-flex items-center gap-1 rounded-full border border-rose-300/40 bg-rose-900/50 px-3 py-1 font-medium text-white hover:bg-rose-800/60"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
                <button
                  type="button"
                  onClick={usePreviewFallback}
                  className="rounded-full border border-[#4f4f4f] bg-[#1a1d26] px-3 py-1 font-medium text-white hover:border-white"
                >
                  Use Preview
                </button>
              </div>
            </div>
          </div>
        ) : null}

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-7 lg:px-7">
          {loading ? (
            <div className="mb-4 rounded-2xl border border-[#4f4f4f] bg-[#181b25] px-4 py-2.5 text-xs text-[#c4c6d0]">
              Syncing with configured PrivWard API…
            </div>
          ) : null}
          {children}
        </main>

        <footer className="border-t border-[#4f4f4f]/70 px-4 py-4 text-xs text-[#989aa6] lg:px-7">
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
