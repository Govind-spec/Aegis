import { useEffect, useState } from "react";
import { get, post, put } from "../api";
import { short } from "../format";
import type { Outcome } from "../types";
import { Empty, Mark, Problem, useAction } from "../ui";

interface Change { call: string; tool: string; before: Outcome; after: Outcome; reasons: string[] }
interface Backtest { evaluated: number; changes: Change[] }

const WORD: Record<Outcome, string> = { allow: "Allowed", approve: "Asks a person", deny: "Refused" };
const TONE = { allow: "good", approve: "wait", deny: "bad" } as const;

export function PolicyView({ inspect }: { inspect: (id: string) => void }) {
  const [saved, setSaved] = useState<{ yaml: string; digest: string; name: string } | null>(null);
  const [draft, setDraft] = useState("");
  const [result, setResult] = useState<{ for: string; test: Backtest } | null>(null);
  const [applied, setApplied] = useState(false);
  const { busy, error, run } = useAction();
  useEffect(() => {
    void run(async () => {
      const policy = await get<{ yaml: string; digest: string; name: string }>("policy");
      setSaved(policy);
      setDraft(policy.yaml);
    });
    // Load once. `run` is recreated on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const changed = saved !== null && draft !== saved.yaml;
  const tested = result?.for === draft;
  const test = () => run(async () => setResult({ for: draft, test: await post<Backtest>("policy/backtest", { yaml: draft }) }));
  const apply = () =>
    run(async () => {
      const next = await put<{ digest: string; name: string }>("policy", { yaml: draft });
      setSaved({ ...next, yaml: draft });
      setApplied(true);
    });

  return (
    <div className="page">
      <h1>Policy</h1>
      <p className="lead">
        Every rule here can make a decision stricter and none can loosen one. Try a draft against the calls this gateway
        has already seen before you apply it.
      </p>
      <div className="editor">
        <div className="editor-main">
          <div className="editor-bar">
            <span>{saved ? <>{saved.name} <code>{short(saved.digest)}</code></> : "Loading…"}</span>
            {changed && <button className="link" onClick={() => setDraft(saved.yaml)}>Discard changes</button>}
          </div>
          <textarea
            aria-label="Policy, in YAML"
            spellCheck={false}
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              setApplied(false);
            }}
          />
          <div className="actions">
            <button disabled={busy || !saved} onClick={test}>Try on past calls</button>
            <button className="primary" disabled={busy || !changed || !tested} onClick={apply}>Apply</button>
            {changed && !tested && <span className="muted">Try it first.</span>}
            {applied && !changed && <span className="state"><Mark tone="good" />Applied and logged</span>}
          </div>
          <Problem error={error} />
        </div>
        <aside>
          <h2>Effect on past calls</h2>
          {!result && <Empty title="No trial yet">Change something, then try it.</Empty>}
          {result && !tested && <p className="muted">The draft has changed since this trial.</p>}
          {result && (
            <>
              <p>
                {result.test.changes.length === 0
                  ? `All ${result.test.evaluated} past calls would be decided the same way.`
                  : `${result.test.changes.length} of ${result.test.evaluated} past calls would be decided differently.`}
              </p>
              <ul className="changes">
                {result.test.changes.map((c) => (
                    <li key={c.call}>
                      <div>
                        <button className="link" onClick={() => inspect(c.call)}><code>{c.tool}</code></button>
                        <span className="state"><Mark tone={TONE[c.before]} />{WORD[c.before]}</span>
                        <span aria-label="becomes">→</span>
                        <span className="state"><Mark tone={TONE[c.after]} />{WORD[c.after]}</span>
                      </div>
                      <p className="muted">{c.reasons[0]}</p>
                    </li>
                ))}
              </ul>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}
