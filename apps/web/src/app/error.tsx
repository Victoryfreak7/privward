"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";
import Link from "next/link";
import { useEffect } from "react";

import { PrivWardLogo } from "@/components/logo";

export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    // Log only the non-sensitive error class/digest for debugging; never surface stacks to users.
    console.error("PrivWard route error:", error.name, error.digest ?? "no-digest");
  }, [error]);

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#080d18] px-4 py-16 text-slate-100">
      <div className="w-full max-w-md rounded-lg border border-slate-800 bg-[#0e1526] p-6 text-center">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full border border-rose-500/35 bg-rose-500/10 text-rose-300">
          <AlertTriangle className="h-5 w-5" />
        </div>
        <h1 className="mt-4 text-lg font-semibold text-slate-50">
          Something went wrong loading this view
        </h1>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          A client or network error interrupted rendering. Internal details and stack
          traces are intentionally hidden. You can retry this screen or return to the
          offline preview dashboard.
        </p>
        {error.digest ? (
          <p className="mt-3 rounded border border-slate-800 bg-[#0b1120] px-2.5 py-1 font-mono text-[11px] text-slate-400">
            Reference: {error.digest}
          </p>
        ) : null}
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={reset}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Try again
          </button>
          <Link
            href="/dashboard"
            className="rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Open Dashboard
          </Link>
          <Link
            href="/"
            className="rounded-md border border-slate-800 px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-100"
          >
            Home
          </Link>
        </div>
        <div className="mt-6 flex items-center justify-center gap-2 border-t border-slate-800/80 pt-4 text-[11px] text-slate-500">
          <PrivWardLogo className="h-4 w-4" />
          <span>Engineering tool only — not legal advice.</span>
        </div>
      </div>
    </div>
  );
}
