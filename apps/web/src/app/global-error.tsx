"use client";

import Link from "next/link";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en" className="dark">
      <body
        style={{
          margin: 0,
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          backgroundColor: "#080d18",
          color: "#f1f5f9",
          fontFamily:
            'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
          padding: "24px",
        }}
      >
        <main
          style={{
            width: "100%",
            maxWidth: "420px",
            borderRadius: "10px",
            border: "1px solid #1f2b42",
            backgroundColor: "#0e1526",
            padding: "24px",
            textAlign: "center",
          }}
        >
          <h1 style={{ margin: 0, fontSize: "18px", fontWeight: 600 }}>
            PrivWard hit an unexpected error
          </h1>
          <p
            style={{
              marginTop: "10px",
              fontSize: "13px",
              lineHeight: 1.5,
              color: "#94a3b8",
            }}
          >
            Stack traces and internal error details are hidden for safety. Retry
            loading the application or return to the landing page.
          </p>
          {error.digest ? (
            <p
              style={{
                marginTop: "12px",
                fontSize: "11px",
                color: "#64748b",
                fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              }}
            >
              Reference: {error.digest}
            </p>
          ) : null}
          <div
            style={{
              marginTop: "20px",
              display: "flex",
              gap: "10px",
              justifyContent: "center",
              flexWrap: "wrap",
            }}
          >
            <button
              type="button"
              onClick={reset}
              style={{
                borderRadius: "6px",
                border: "none",
                backgroundColor: "#059669",
                color: "#ffffff",
                padding: "8px 14px",
                fontSize: "12px",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Try again
            </button>
            <Link
              href="/"
              style={{
                borderRadius: "6px",
                border: "1px solid #334155",
                backgroundColor: "#0f172a",
                color: "#e2e8f0",
                padding: "8px 14px",
                fontSize: "12px",
                fontWeight: 500,
                textDecoration: "none",
              }}
            >
              Back to Home
            </Link>
          </div>
          <p style={{ marginTop: "18px", fontSize: "11px", color: "#64748b" }}>
            Engineering tool only — not legal advice or DPDP certification.
          </p>
        </main>
      </body>
    </html>
  );
}
