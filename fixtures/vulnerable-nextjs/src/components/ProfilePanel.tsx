// Deliberately vulnerable React/Next.js fixture for PrivWard PW001, PW002, PW003.
// Contains NO real personal data or real credentials.

type User = {
  id: string;
  email: string;
  phone: string;
  fullName: string;
  aadhaar: string;
};

declare const mixpanel: { track: (event: string, props: Record<string, unknown>) => void };
declare const posthog: { capture: (event: string, props: Record<string, unknown>) => void };
declare const Sentry: { setUser: (user: Record<string, unknown>) => void };

function maskEmail(email: string): string {
  return `***@${email.split("@")[1] ?? ""}`;
}

export function saveProfileVulnerable(user: User): void {
  localStorage.setItem("user_profile", JSON.stringify(user)); // EXPECTED: PW002
  sessionStorage.setItem("customer_email", user.email); // EXPECTED: PW002
  localStorage.setItem("aadhaar_number", user.aadhaar); // EXPECTED: PW002

  console.log("Login failed", user.email); // EXPECTED: PW001

  mixpanel.track("checkout_started", { email: user.email, amount: 999 }); // EXPECTED: PW003
  posthog.capture("signed_up", { phone: user.phone, tier: "free" }); // EXPECTED: PW003
  Sentry.setUser({ id: user.id, email: user.email }); // EXPECTED: PW003

  // Safe lines inside vulnerable component (MUST NOT fire!)
  localStorage.setItem("theme", "dark");
  localStorage.setItem("sidebar_collapsed", "true");
  console.info("email_verified", true);
  console.info("masked", maskEmail(user.email));
}
