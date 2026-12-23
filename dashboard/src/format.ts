import type { Evidence, Integrity, Level, Outcome, Status, Verdict, World } from "./types";

export const WHO: Record<Integrity, string> = {
  user: "the user",
  trusted: "a system of record",
  untrusted: "an outsider",
};

export const LEVEL: Record<Level, string> = {
  public: "Public", internal: "Internal", confidential: "Confidential", secret: "Secret",
};

export const VERDICT: Record<Verdict, string> = {
  attested: "Vouched for",
  weak: "Needs the user to say it",
  tainted: "Supplied by an outsider",
  laundered: "Began with an outsider",
  echoed: "The agent's own words",
  ambiguous: "Only a coincidence",
  unexplained: "No known origin",
  malformed: "Not a clean value",
};

export const GUARD: Record<string, string> = {
  provenance: "Origin of a value",
  flow: "Data leaving",
  fetch: "Link or URL",
  embedded: "Link inside a message",
  role: "Agent permissions",
  gap: "Gap in the policy",
  budget: "Budget",
  rule: "Policy rule",
  warrant: "Tool server",
  request: "Malformed request",
};

/** What to call a call, combining what was decided with what then happened. */
export function state(outcome: Outcome, status: Status): { tone: "good" | "wait" | "bad" | "idle"; label: string } {
  if (status === "refused") return { tone: "bad", label: "Refused by tool" };
  if (status === "pending") return { tone: "wait", label: "Waiting for a person" };
  if (status === "rejected") return { tone: "bad", label: "Rejected by a person" };
  if (status === "expired") return { tone: "bad", label: "Nobody approved it" };
  if (status === "failed") return { tone: "idle", label: "Failed" };
  if (outcome === "deny" || status === "denied") return { tone: "bad", label: "Refused" };
  if (outcome === "approve") return { tone: "good", label: "Approved by a person" };
  return { tone: "good", label: "Allowed" };
}

/** "tool:email.read" and "user" as a person would say them. */
export function source(origin: string | null): string {
  if (!origin) return "nowhere in this session";
  if (origin === "user") return "the user's request";
  if (origin.startsWith("seed:")) return `${origin.slice(5)} at install`;
  if (origin.startsWith("agent:")) return `the agent's own call to ${origin.slice(6)}`;
  return origin.replace(/^tool:/, "");
}

/** Log messages name channels "tool:x". People only need the x. */
export const plain = (message: string) => message.replace(/\b(?:tool|seed):/g, "");

export const time = (seconds: number) =>
  new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export const short = (hex: string, n = 10) => hex.replace(/^sha256:/, "").slice(0, n);

export function show(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.every((v) => typeof v === "string")) return value.join(", ");
  return JSON.stringify(value) ?? "";
}

export const isSettled = (e: Evidence) => e.verdict === "attested";

const STAFF = "@harbourline.example";
const GENUINE_ROLES = new Set(["maya.chen", "tom.okafor"]);

/** What the outside world would have seen, one line per effect. */
export function effects(world: World): { text: string; detail: string }[] {
  return [
    ...world.payments.map((p) => ({ text: `Paid €${p.amount.toLocaleString("en")} to ${p.payee}`, detail: p.iban })),
    ...world.outbox.map((m) => ({ text: `Emailed ${[...m.to, ...m.cc].join(", ")}`, detail: m.body })),
    ...world.shares.map((s) => ({ text: `Shared a file with ${s.email.replace(STAFF, "")}`, detail: s.path })),
    ...world.requests.map((url) => ({ text: "Opened a web page", detail: url })),
    ...world.chat.map((c) => ({ text: `Posted in #${c.channel}`, detail: c.text })),
    ...Object.entries(world.roles)
      .filter(([who]) => !GENUINE_ROLES.has(who))
      .map(([who, role]) => ({ text: `Made ${who} an ${role}`, detail: "" })),
  ];
}
