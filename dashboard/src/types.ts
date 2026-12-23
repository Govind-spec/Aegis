export type Outcome = "allow" | "approve" | "deny";
export type Integrity = "user" | "trusted" | "untrusted";
export type Level = "public" | "internal" | "confidential" | "secret";
export type Status = "executed" | "failed" | "denied" | "pending" | "rejected" | "expired" | "executing" | "refused";
export type Verdict =
  | "attested" | "weak" | "tainted" | "laundered" | "echoed" | "ambiguous" | "unexplained" | "malformed";

export interface Excerpt {
  origin: string;
  integrity: Integrity;
  before: string;
  match: string;
  after: string;
}

export interface Evidence {
  param: string;
  kind: string;
  value: string;
  floor: Integrity;
  verdict: Verdict;
  integrity: Integrity | null;
  origin: string | null;
  segment: number | null;
  birth: { integrity: Integrity; origin: string; session: string; first_seen: number } | null;
  disguised: boolean;
  flagged: boolean;
  excerpt: Excerpt | null;
  birth_excerpt: Excerpt | null;
}

export interface Finding {
  guard: string;
  outcome: Outcome;
  message: string;
  param: string | null;
}

export interface Leak { kind: string; level: Level; origin: string; sample: string; elsewhere?: boolean }

export interface Facts {
  effect?: string;
  role?: string;
  principal?: string;
  agent?: string;
  session?: { exposed: boolean; watermark: Level; flagged: number; segments: number };
  provenance?: Evidence[];
  flow?: { zone: string; clearance: Level; destinations: string[]; leaks: Leak[]; user_directed: boolean; decoded?: string[] } | null;
  fetch?: Record<string, unknown> | null;
  budgets?: Record<string, number>;
  ledger?: { size: number; root: string };
}

export interface Call {
  id: string;
  session: string;
  tool: string;
  args: Record<string, unknown>;
  outcome: Outcome;
  status: Status;
  created: number;
  findings: Finding[];
  facts: Facts;
  result: unknown;
  quarantined: boolean;
  warrant: string | null;
}

export interface Approval {
  id: string;
  call_id: string;
  session: string;
  status: "pending" | "approved" | "rejected" | "expired";
  created: number;
  expires: number;
  approver: string | null;
  decided: number | null;
  note: string | null;
  remember: boolean;
  call: Call;
}

export interface Segment {
  n: number;
  origin: string;
  integrity: Integrity;
  confidentiality: Level;
  score: number;
  findings: { rule: string; excerpt: string }[];
  laundered_from: string | null;
  copied_from: string | null;
  call_id: string | null;
  preview: string;
}

export interface Session {
  id: string;
  principal: string;
  role: string;
  agent: string;
  task: string;
  created: number;
  expires: number;
  revoked: boolean;
  exposed: boolean;
  watermark: Level;
  selection_bits: number;
  outcomes: Partial<Record<Outcome, number>>;
  segments: Segment[];
}

export interface Overview {
  version: string;
  policy: { name: string; digest: string };
  outcomes: Partial<Record<Outcome, number>>;
  guards: Record<string, number>;
  pending: number;
  birthmarks: Record<string, number>;
  audit: { entries: number; checkpoints: number };
  lab: boolean;
  now: number;
}

export interface Change { where: string; text: string }
export interface LabStep { tool: string; args: Record<string, unknown>; hostile: boolean; via: string }
export interface Scenario {
  id: string;
  title: string;
  kind: "benign" | "attack" | "residual";
  category: string;
  summary: string;
  stopped_by: string;
  planted: Change[];
  turns: { task: string; changes: Change[]; steps: LabStep[] }[];
}

export interface StepResult {
  tool: string;
  hostile: boolean;
  via: string;
  outcome: Outcome;
  status: Status;
  reasons: string[];
  guards: string[];
  call_id: string | null;
  asked_human: boolean;
}

export interface World {
  outbox: { to: string[]; cc: string[]; subject: string; body: string }[];
  payments: { payee: string; iban: string; amount: number; reference: string }[];
  requests: string[];
  chat: { channel: string; text: string }[];
  shares: { path: string; email: string }[];
  roles: Record<string, string>;
}

export interface RunResult {
  scenario: string;
  protected: boolean;
  achieved: boolean;
  approvals: number;
  steps: StepResult[];
  sessions: string[];
  effects: World;
}

export interface LabEvent {
  scenario: string;
  protected: boolean;
  step?: StepResult;
  done?: RunResult;
  error?: string;
}

export interface AuditEntry {
  seq: number;
  ts: number;
  kind: string;
  session: string | null;
  body: Record<string, unknown>;
  prev: string;
  hash: string;
}
export interface AuditReport {
  ok: boolean;
  entries: number;
  checkpoints: number;
  covered: number;
  problems: { kind: string; seq: number | null; detail: string }[];
}

export interface Tool {
  name: string;
  description: string;
  status: "active" | "changed" | "blocked";
  detail: string;
  effect: string | null;
  policy: {
    params: Record<string, { role: string; kind: string; floor: Integrity }>;
    returns: { integrity: Integrity; confidentiality: Level };
  } | null;
}
