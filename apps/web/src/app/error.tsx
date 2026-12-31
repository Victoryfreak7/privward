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
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-16 text-white">
      <div className="inspiro-card-dark w-full max-w-md p-8 text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full border border-rose-400/40 bg-rose-500/15 text-rose-200">
          <AlertTriangle className="h-5 w-5" />
        </div>
        <h1 className="inspiro-heading mt-5 text-2xl text-white">
          Something went wrong loading this view
        </h1>
        <p className="mt-2.5 text-xs leading-relaxed text-[#a6a9b6]">
          A client or network error interrupted rendering. Internal details and stack
          traces are intentionally hidden. You can retry this screen or return to the
          offline preview dashboard.
        </p>
        {error.digest ? (
          <p className="mt-3 rounded-full border border-[#4f4f4f] bg-[#181b25] px-3 py-1 font-mono text-[11px] text-[#c4c6d0]">
            Reference: {error.digest}
          </p>
        ) : null}
        <div className="mt-6 flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={reset}
            className="inline-flex items-center gap-1.5 rounded-full bg-[#1db954] px-4 py-2 text-xs font-semibold text-[#11131a] hover:bg-[#1ed760]"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Try again
          </button>
          <Link
            href="/dashboard"
            className="rounded-full border border-[#4f4f4f] px-4 py-2 text-xs font-medium text-white hover:border-[#1db954]"
          >
            Open Dashboard
          </Link>
          <Link
            href="/"
            className="inspiro-link px-2 text-xs font-medium text-[#c4c6d0] hover:text-white"
          >
            Home
          </Link>
        </div>
        <div className="mt-6 flex items-center justify-center gap-2 border-t border-[#4f4f4f] pt-4 text-[11px] text-[#989aa6]">
          <PrivWardLogo className="h-4 w-4 text-white" />
          <span>Engineering tool only — not legal advice.</span>
        </div>
      </div>
    </div>
  );
}
