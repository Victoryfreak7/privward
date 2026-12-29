import type { Metadata } from "next";
import type { ReactNode } from "react";

import { PrivWardProvider } from "@/components/providers";

import "./globals.css";

export const metadata: Metadata = {
  title: "PrivWard — Privacy & Security Checks That Developers Can Actually Fix",
  description:
    "Developer-first privacy-engineering and security scanner mapping code & Terraform findings to India's DPDP framework with verified fix previews. Engineering tool only — not legal advice.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#080d18] text-slate-100 antialiased">
        <PrivWardProvider>{children}</PrivWardProvider>
      </body>
    </html>
  );
}
