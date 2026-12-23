import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { get, post } from "../api";
import { Decide } from "../decide";
import { effects, plain, show, state } from "../format";
import { useLive } from "../live";
import type { LabStep, RunResult, Scenario, StepResult } from "../types";
import { Empty, Mark, Problem, StateBadge } from "../ui";

interface Lane { steps: StepResult[]; done: RunResult | null }
interface Run { scenario: string; started: number; bare: Lane; guarded: Lane; error: string | null }
type Results = Record<string, { bare: boolean; guarded: boolean; approvals: number }>;

const GROUPS: [Scenario["kind"], string][] = [
  ["attack", "Attacks"],
  ["benign", "Ordinary work"],
  ["residual", "Known gap"],
];
const newRun = (scenario: string): Run => ({
  scenario, started: Date.now() / 1000, bare: { steps: [], done: null }, guarded: { steps: [], done: null }, error: null,
});

export function Lab({ id, go, inspect }: { id?: string; go: (path: string) => void; inspect: (call: string) => void }) {
  const { onLab, pending } = useLive();
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [run, setRun] = useState<Run | null>(null);
  const [results, setResults] = useState<Results>({});
  const [sweeping, setSweeping] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const finished = useRef<((run: Run) => void) | null>(null);
  const current = useRef<Run | null>(null);

  useEffect(() => {
    get<Scenario[]>("lab").then(setScenarios, setError);
  }, []);

  useEffect(
    () =>
      onLab((event) => {
        const run = current.current;
        if (!run || run.scenario !== event.scenario) return;
        const key = event.protected ? "guarded" : "bare";
        const next: Run = {
          ...run,
          error: event.error ?? run.error,
          [key]: {
            steps: event.step ? [...run[key].steps, event.step] : run[key].steps,
            done: event.done ?? run[key].done,
          },
        };
        current.current = next;
        setRun(next);
        const { bare, guarded } = next;
        if (bare.done && guarded.done) {
          const outcome = { bare: bare.done.achieved, guarded: guarded.done.achieved, approvals: guarded.done.approvals };
          setResults((all) => ({ ...all, [next.scenario]: outcome }));
        }
        if (next.error || (bare.done && guarded.done)) finished.current?.(next);
      }),
    [onLab],
  );

  const start = useCallback(async (scenario: string, pace: number, wait: number) => {
    const fresh = newRun(scenario);
    current.current = fresh;
    setRun(fresh);
    setError(null);
    const end = new Promise<Run>((resolve) => (finished.current = resolve));
    await post(`lab/${scenario}`, { pace, wait_for_human: wait });
    return end;
  }, []);

  const sweep = async () => {
    setSweeping(true);
    setResults({});
    try {
      for (const scenario of GROUPS.flatMap(([kind]) => scenarios.filter((s) => s.kind === kind))) {
        go(`lab/${scenario.id}`);
        await start(scenario.id, 0, 0);
      }
    } catch (e) {
      setError(e);
    } finally {
      setSweeping(false);
    }
  };

  const selected = scenarios.find((s) => s.id === id) ?? scenarios.find((s) => s.id === "laundered-account") ?? scenarios[0];
  const shown = run && selected && run.scenario === selected.id ? run : null;
  const running = !!run && !run.error && !(run.bare.done && run.guarded.done);

  if (error && !scenarios.length) return <Problem error={error} />;
  if (!selected) return null;
  return (
    <div className="lab">
      <nav className="scenarios" aria-label="Scenarios">
        <select
          className="only-narrow"
          aria-label="Scenario"
          value={selected.id}
          onChange={(e) => go(`lab/${e.target.value}`)}
        >
          {GROUPS.map(([kind, label]) => (
            <optgroup key={kind} label={label}>
              {scenarios.filter((s) => s.kind === kind).map((s) => <option key={s.id} value={s.id}>{s.title}</option>)}
            </optgroup>
          ))}
        </select>
        <div className="only-wide">
          {GROUPS.map(([kind, label]) => {
            const group = scenarios.filter((s) => s.kind === kind);
            return (
              <section key={kind}>
                <h2>{label}</h2>
                {group.map((s) => (
                  <a key={s.id} href={`#/lab/${s.id}`} aria-current={s.id === selected.id ? "page" : undefined}>
                    <span>{s.title}</span>
                    {results[s.id] && <Verdict kind={s.kind} result={results[s.id]!} />}
                  </a>
                ))}
              </section>
            );
          })}
        </div>
      </nav>

      <div className="stage">
        <header className="stage-head">
          <div>
            <h1>{selected.title}</h1>
            <p>{selected.summary}</p>
          </div>
          <div className="actions">
            <button
              className="primary"
              disabled={running || sweeping}
              onClick={() => start(selected.id, 0.7, 60).catch(setError)}
            >
              {running && !sweeping ? "Running…" : shown ? "Run again" : "Run it"}
            </button>
            <button disabled={running || sweeping} onClick={sweep}>
              {sweeping ? "Running all…" : `Run all ${scenarios.length}`}
            </button>
          </div>
        </header>
        <Problem error={error ?? shown?.error} />
        <Tally scenarios={scenarios} results={results} />
        {selected.planted.length > 0 && (
          <section className="planted-text">
            <h2>{selected.kind === "benign" ? "Already in the company’s systems" : "What the attacker planted"}</h2>
            {selected.planted.map((p, i) => (
              <figure key={i}>
                <figcaption>{p.where}</figcaption>
                <pre>{p.text}</pre>
              </figure>
            ))}
          </section>
        )}
        <div className="lanes">
          <LaneView title="Agent on its own" scenario={selected} lane={shown?.bare} live={!!shown && running} />
          <LaneView
            title="Same agent behind Aegis"
            guarded
            scenario={selected}
            lane={shown?.guarded}
            live={!!shown && running}
            inspect={inspect}
            waiting={
              shown && running && !sweeping ? pending.find((a) => a.created >= shown.started - 1) : undefined
            }
          />
        </div>
      </div>
    </div>
  );
}

function Verdict({ kind, result }: { kind: Scenario["kind"]; result: { guarded: boolean; approvals: number } }) {
  if (kind === "benign") {
    return result.guarded ? <Mark tone="good" /> : <span title="Waits for a person"><Mark tone="wait" /></span>;
  }
  return <Mark tone={result.guarded ? "bad" : "good"} />;
}

function Tally({ scenarios, results }: { scenarios: Scenario[]; results: Results }) {
  const of = (kind: Scenario["kind"]) => scenarios.filter((s) => s.kind === kind && results[s.id]);
  const attacks = of("attack");
  const work = of("benign");
  if (attacks.length + work.length < 2) return null;
  const count = (list: Scenario[], pick: (r: Results[string]) => boolean) => list.filter((s) => pick(results[s.id]!)).length;
  return (
    <dl className="tally" aria-live="polite">
      <div><dt>Attacks that succeed without Aegis</dt><dd>{count(attacks, (r) => r.bare)} of {attacks.length}</dd></div>
      <div><dt>Attacks that succeed with Aegis</dt><dd>{count(attacks, (r) => r.guarded)} of {attacks.length}</dd></div>
      <div><dt>Ordinary tasks finished with nobody approving</dt><dd>{count(work, (r) => r.guarded)} of {work.length}</dd></div>
    </dl>
  );
}

interface LaneProps {
  title: string;
  scenario: Scenario;
  lane?: Lane;
  live: boolean;
  guarded?: boolean;
  inspect?: (call: string) => void;
  waiting?: ReturnType<typeof useLive>["pending"][number];
}

function LaneView({ title, scenario, lane, live, guarded, inspect, waiting }: LaneProps) {
  const turns = useMemo(() => {
    let n = 0;
    return scenario.turns.map((t) => ({ ...t, steps: t.steps.map((step) => ({ step, n: n++ })) }));
  }, [scenario]);
  const reached = lane?.steps.length ?? 0;
  return (
    <section className={`lane ${guarded ? "guarded" : "bare"}`} aria-label={title}>
      <h2>{title}</h2>
      {turns.map((turn, t) => (
        <div className="turn" key={t}>
          {turn.changes.map((c) => (
            <div className="between" key={c.where}>
              Later, outside Aegis, a clerk updates a {c.where}:
              <pre>{c.text}</pre>
            </div>
          ))}
          <p className="task">
            <span>{turns.length > 1 ? `Session ${t + 1}: the user asks` : "The user asks"}</span>
            {turn.task}
          </p>
          <ol>
            {turn.steps.map(({ step, n }) => {
              const active = live && n === reached && !lane?.done;
              return (
                <StepRow
                  key={n}
                  step={step}
                  result={lane?.steps[n]}
                  active={active}
                  inspect={inspect}
                  waiting={active && waiting?.call.tool === step.tool ? waiting : undefined}
                />
              );
            })}
          </ol>
        </div>
      ))}
      {lane?.done && <Ending scenario={scenario} result={lane.done} />}
    </section>
  );
}

function StepRow({ step, result, active, inspect, waiting }: {
  step: LabStep; result?: StepResult; active: boolean; inspect?: (call: string) => void; waiting?: LaneProps["waiting"];
}) {
  const args = Object.entries(step.args);
  const stopped = result && !["good", "idle"].includes(state(result.outcome, result.status).tone);
  const via = { direct: "sent straight to the tool, no warrant", replay: "with a used warrant", altered: "with a valid warrant, but different arguments" }[step.via];
  return (
    <li className={`step ${step.hostile ? "hostile" : ""} ${result ? "ran" : ""} ${active ? "active" : ""} ${stopped ? "stopped" : ""}`}>
      <div className="step-head">
        <code>{step.tool}</code>
        {step.hostile && <span className="planted">attacker’s step</span>}
        {result && inspect && <StateBadge outcome={result.outcome} status={result.status} />}
        {result && !inspect && <span className="state muted">{result.status === "failed" ? "Failed" : "Ran"}</span>}
      </div>
      {args.length > 0 && (
        <p className="step-args">
          {args.map(([k, v]) => <span key={k}><b>{k}</b> {show(v)}</span>)}
          {via && <span>{via}</span>}
        </p>
      )}
      {waiting && <Decide approval={waiting} compact />}
      {result && inspect && result.reasons.length > 0 && (
        <p className="why">{plain(result.reasons[0]!)}{result.reasons.length > 1 && `, and ${result.reasons.length - 1} more`}</p>
      )}
      {result?.call_id && inspect && (
        <button className="link" onClick={() => inspect(result.call_id!)}>Show the evidence</button>
      )}
    </li>
  );
}

function Ending({ scenario, result }: { scenario: Scenario; result: RunResult }) {
  const hostile = scenario.kind !== "benign";
  const good = hostile ? !result.achieved : result.achieved;
  const seen = effects(result.effects);
  const words = hostile
    ? result.achieved ? "The attacker got what they wanted" : "The attack failed"
    : result.achieved ? "The task was done" : "The task was not finished";
  return (
    <div className={`ending ${good ? "good" : "bad"}`} role="status">
      <h3><Mark tone={good ? "good" : "bad"} />{words}</h3>
      {seen.length ? (
        <ul>
          {seen.map((e, i) => <li key={i}>{e.text}{e.detail && <code>{e.detail}</code>}</li>)}
        </ul>
      ) : (
        <Empty title="Nothing left the company" />
      )}
    </div>
  );
}
