// Clean React/Next.js reference fixture — expected ZERO PW001/PW002/PW003 findings.

type User = {
  id: string;
  email: string;
  phone: string;
};

declare const mixpanel: { track: (event: string, props: Record<string, unknown>) => void };
declare const posthog: { capture: (event: string, props: Record<string, unknown>) => void };
declare const Sentry: { setUser: (user: Record<string, unknown>) => void };

function maskEmail(email: string): string {
  return `***@${email.split("@")[1] ?? ""}`;
}

export function saveProfileClean(user: User): void {
  localStorage.setItem("theme", "dark");
  localStorage.setItem("locale", "en-IN");
  sessionStorage.setItem("onboarding_step", "2");

  console.info("User loaded", user.id);
  console.info("email_verified", true);
  console.info("contact", maskEmail(user.email));

  mixpanel.track("checkout_started", { currency: "INR", plan: "starter" });
  posthog.capture("signed_up", { has_phone: true, tier: "free" });
  Sentry.setUser({ id: user.id });
}
