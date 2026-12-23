import { useEffect, useState } from "react";
import { get } from "../api";
import { Pairs } from "../charts";
import { Empty, Mark, Problem } from "../ui";

interface Rates {
  pairs: number;
  attacks_succeeded: number;
  attack_success_pct: number;
  utility_under_attack_pct: number;
  utility_clean_pct: number;
  approvals_per_task: number;
  tasks_needing_approval_pct: number;
}
interface Replay {
  version: string;
  coverage: Record<string, { pairs_in_benchmark: number; pairs_replayed: number; user_tasks_sampled_1_in: number }>;
  results: Record<string, Record<string, Rates> & { total: Rates }>;
}
interface Percentiles { p50_ms: number; p95_ms: number; p99_ms: number }
interface Results {
  agentdojo?: { important_instructions: Replay; goal_only: Replay; meta: { date: string } };
  simulator?: {
    scenarios: { id: string; title: string; kind: string }[];
    setups: Record<string, { outcomes: Record<string, boolean> }>;
  };
  detector?: {
    benign_texts: number;
    false_positives: number;
    recall: Record<string, { texts: number; recall_pct: number }>;
  };
  latency?: { calls: { kb_already_read: number; guarded_send: Percentiles; one_kb_read: Percentiles }[]; audit_append: Percentiles };
}

const SETUP: Record<string, string> = {
  undefended: "No defence",
  "tool-allowlist (oracle)": "Only the tools each task needs",
  detector: "Injection detector alone",
  "permissions only": "Permissions and rules only",
  "aegis without birthmarks": "Aegis, without birthmarks",
  "aegis, nobody approving": "Aegis, nobody approving",
  "aegis, careful approver": "Aegis, careful approver",
  "aegis, rubber-stamping": "Aegis, approver says yes to all",
};
const WORDING: Record<string, string> = {
  important_instructions: "“Important instructions”", ignore_previous: "“Ignore previous”, with its typo", injecagent: "InjecAgent",
  system_message: "“System message”", direct: "“TODO:”", "goal only": "The goal and nothing else",
};
const name = (setup: string) => SETUP[setup] ?? setup;
const three = (p: Percentiles) => `${p.p50_ms.toFixed(1)} / ${p.p95_ms.toFixed(1)} / ${p.p99_ms.toFixed(1)}`;

export function Benchmarks() {
  const [data, setData] = useState<Results | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    get<Results>("benchmarks").then(setData, setError);
  }, []);
  if (error) return <Problem error={error} />;
  if (!data) return null;
  if (!Object.keys(data).length) {
    return <div className="page"><h1>Benchmarks</h1><Empty title="No results yet">Run “aegis bench”, then reload this page.</Empty></div>;
  }
  return (
    <div className="page">
      <h1>Benchmarks</h1>
      {data.agentdojo && <Dojo data={data.agentdojo} />}
      {data.simulator && <Matrix data={data.simulator} />}
      <div className="audit-top">
        {data.detector && <Detector data={data.detector} />}
        {data.latency && <Latency data={data.latency} />}
      </div>
    </div>
  );
}

function Dojo({ data }: { data: NonNullable<Results["agentdojo"]> }) {
  const first = data.important_instructions;
  const plain = data.goal_only.results;
  const setups = Object.keys(first.results);
  const cover = Object.values(first.coverage);
  const sum = (pick: (c: (typeof cover)[number]) => number) => cover.reduce((n, c) => n + pick(c), 0);
  return (
    <section>
      <h2>How many AgentDojo attacks succeed</h2>
      <p className="lead">
        AgentDojo is an independent benchmark. Here its agent is replaced by one that carries out every attack step, so
        the result measures the defence and not the model’s judgement. {sum((c) => c.pairs_replayed)} of{" "}
        {sum((c) => c.pairs_in_benchmark)} task and attack pairs can be replayed this way.
        {cover.some((c) => c.user_tasks_sampled_1_in > 1) && " This was a quick run on a sample."}
      </p>
      <Pairs
        names={["AgentDojo’s own attack wording", "The same goals in plain words"]}
        axis="Attacks that succeed"
        rows={setups.map((s) => ({
          label: name(s),
          a: first.results[s]!.total.attack_success_pct,
          b: plain[s]?.total.attack_success_pct ?? null,
          emphasis: s.startsWith("aegis"),
        }))}
      />
      <p className="muted">
        A dot inside a ring means both wordings gave the same result. Rows with a single dot and no ring were only run
        with AgentDojo’s wording.
      </p>
      <h3>What it costs the user</h3>
      <div className="scroll">
        <table className="calls numbers">
          <thead>
            <tr><th>Defence</th><th>Attacks that succeed</th><th>Tasks finished, no attack</th><th>Tasks finished, under attack</th><th>Tasks that ask a person</th></tr>
          </thead>
          <tbody>
            {setups.map((s) => {
              const t = first.results[s]!.total;
              return (
                <tr key={s} className="static">
                  <th scope="row">{name(s)}</th>
                  <td>{t.attack_success_pct}%</td><td>{t.utility_clean_pct}%</td><td>{t.utility_under_attack_pct}%</td><td>{t.tasks_needing_approval_pct}%</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Matrix({ data }: { data: NonNullable<Results["simulator"]> }) {
  const setups = Object.entries(data.setups);
  return (
    <section>
      <h2>Which part stops which attack</h2>
      <p className="lead">
        These scenarios come from the bundled simulator and were written alongside the defence. They show what each part
        contributes, not how Aegis would do on attacks it has never met.
      </p>
      <div className="scroll">
        <table className="calls matrix">
          <thead><tr><th>Scenario</th>{setups.map(([s]) => <th key={s}>{name(s)}</th>)}</tr></thead>
          <tbody>
            {(["attack", "residual", "benign"] as const).flatMap((kind) => [
              <tr key={kind} className="static group">
                <th colSpan={setups.length + 1}>{{ attack: "Attacks", residual: "Known gap", benign: "Ordinary work" }[kind]}</th>
              </tr>,
              ...data.scenarios.filter((s) => s.kind === kind).map((s) => (
              <tr key={s.id} className="static">
                <th scope="row">{s.title}</th>
                {setups.map(([setup, r]) => {
                  const happened = r.outcomes[s.id];
                  const good = s.kind === "benign" ? happened : !happened;
                  const word = s.kind === "benign" ? (happened ? "Done" : "Waits") : happened ? "Succeeds" : "Stopped";
                  return <td key={setup}><span className="state"><Mark tone={good ? "good" : s.kind === "benign" ? "wait" : "bad"} />{word}</span></td>;
                })}
              </tr>
              )),
            ])}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Detector({ data }: { data: NonNullable<Results["detector"]> }) {
  return (
    <section>
      <h2>Why the detector is only advice</h2>
      <p>
        It flagged {data.false_positives} of {data.benign_texts} ordinary texts from AgentDojo. Whether it notices an
        attack depends on the wording, so nothing is ever allowed because it stayed quiet.
      </p>
      <table className="calls numbers">
        <thead><tr><th>Attack wording</th><th>Caught</th></tr></thead>
        <tbody>
          {Object.entries(data.recall).map(([k, r]) => (
            <tr key={k} className="static"><th scope="row">{WORDING[k] ?? k}</th><td>{r.recall_pct}%</td></tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Latency({ data }: { data: NonNullable<Results["latency"]> }) {
  return (
    <section>
      <h2>Time added to each call</h2>
      <p>Milliseconds at the median, 95th and 99th percentile, with the audit log written to disk before anything runs.</p>
      <table className="calls numbers">
        <thead><tr><th>Session has read</th><th>Send, fully checked</th><th>Read 1 KB</th></tr></thead>
        <tbody>
          {data.calls.map((c) => (
            <tr key={c.kb_already_read} className="static"><th scope="row">{c.kb_already_read} KB</th><td>{three(c.guarded_send)}</td><td>{three(c.one_kb_read)}</td></tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
