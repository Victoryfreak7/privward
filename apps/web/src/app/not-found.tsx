import Link from "next/link";

import { PrivWardLogo } from "@/components/logo";

export default function NotFound() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#080d18] px-4 py-16 text-slate-100">
      <div className="w-full max-w-md rounded-lg border border-slate-800 bg-[#0e1526] p-6 text-center">
        <div className="mx-auto flex items-center justify-center gap-2">
          <PrivWardLogo className="h-6 w-6" />
          <span className="font-mono text-xs text-slate-400">HTTP 404</span>
        </div>
        <h1 className="mt-4 text-lg font-semibold text-slate-50">
          Page not found
        </h1>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          This route does not exist in PrivWard. Jump back to the overview dashboard
          or inspect the landing page.
        </p>
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          <Link
            href="/dashboard"
            className="rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Open Dashboard
          </Link>
          <Link
            href="/"
            className="rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Home
          </Link>
        </div>
        <p className="mt-6 border-t border-slate-800/80 pt-4 text-[11px] text-slate-500">
          Engineering tool only — not legal advice or DPDP compliance certification.
        </p>
      </div>
    </div>
  );
}
