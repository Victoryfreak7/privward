import { PrivWardLogo } from "@/components/logo";

export default function Loading() {
  return (
    <div
      className="flex min-h-screen flex-col items-center justify-center bg-[#080d18] px-4 text-slate-300"
      role="status"
      aria-live="polite"
    >
      <div className="flex flex-col items-center gap-3">
        <PrivWardLogo className="h-7 w-7 opacity-90" />
        <p className="text-xs font-medium text-slate-400">Loading PrivWard…</p>
      </div>
    </div>
  );
}
