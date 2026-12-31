import Link from "next/link";

import { PrivWardLogo } from "@/components/logo";

export default function NotFound() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-16 text-white">
      <div className="inspiro-card-dark w-full max-w-md p-8 text-center">
        <div className="mx-auto flex items-center justify-center gap-2.5">
          <PrivWardLogo className="h-7 w-7 text-[#9eff00]" />
          <span className="font-mono text-xs text-[#9eff00]">HTTP 404</span>
        </div>
        <h1 className="inspiro-display mt-5 text-4xl uppercase text-white">
          Page not found
        </h1>
        <p className="mt-3 text-xs leading-relaxed text-[#a6a9b6]">
          This route does not exist in PrivWard. Jump back to the overview dashboard
          or inspect the landing page.
        </p>
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
          <Link
            href="/dashboard"
            className="rounded-full bg-[#9eff00] px-4 py-2 text-xs font-semibold text-[#11131a] hover:bg-[#b5ff3b]"
          >
            Open Dashboard
          </Link>
          <Link
            href="/"
            className="inspiro-link text-xs font-medium text-white"
          >
            Home
          </Link>
        </div>
        <p className="mt-6 border-t border-[#4f4f4f] pt-4 text-[11px] text-[#989aa6]">
          Engineering tool only — not legal advice or DPDP compliance certification.
        </p>
      </div>
    </div>
  );
}
