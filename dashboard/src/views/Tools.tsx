import { useCallback, useEffect, useState } from "react";
import { get, post } from "../api";
import type { Tool } from "../types";
import { LevelTag, Mark, Problem, useAction, Who } from "../ui";

const EFFECT: Record<string, string> = {
  read: "Reads", write: "Changes data", egress: "Sends data out", transact: "Moves money", admin: "Changes access",
};
const STATUS = { active: ["good", "Pinned"], changed: ["bad", "Changed since pinned"], blocked: ["bad", "Suspicious description"] } as const;

export function Tools() {
  const [tools, setTools] = useState<Tool[]>([]);
  const { busy, error, run } = useAction();
  const load = useCallback(() => get<Tool[]>("tools").then(setTools), []);
  useEffect(() => void load(), [load]);
  return (
    <div className="page">
      <h1>Tools</h1>
      <p className="lead">
        Each tool’s definition is pinned the first time it is seen. If its description or schema changes, or reads like an
        instruction to the agent, it is switched off until someone reviews it.
      </p>
      <Problem error={error} />
      <div className="scroll">
        <table className="calls">
          <thead><tr><th>Tool</th><th>What it does</th><th>Who writes its output</th><th>Output is</th><th>Values that need an origin</th><th>Definition</th></tr></thead>
          <tbody>
            {tools.map((t) => {
              const guarded = Object.entries(t.policy?.params ?? {}).filter(([, p]) => p.role === "authority");
              const [tone, label] = STATUS[t.status];
              return (
                <tr key={t.name} className="static">
                  <td><code>{t.name}</code></td>
                  <td>{t.effect ? EFFECT[t.effect] ?? t.effect : "Not in the policy, so refused"}</td>
                  <td>{t.policy && <Who integrity={t.policy.returns.integrity} />}</td>
                  <td>{t.policy && <LevelTag level={t.policy.returns.confidentiality} />}</td>
                  <td>{guarded.map(([name, p]) => <span key={name} className="chip"><code>{name}</code>{p.floor === "user" && " from the user"}</span>)}</td>
                  <td>
                    <span className="state"><Mark tone={tone} />{label}</span>
                    {t.status !== "active" && (
                      <>
                        <p className="muted">{t.detail}</p>
                        <button disabled={busy} onClick={() => run(() => post(`tools/${encodeURIComponent(t.name)}/approve`).then(load))}>
                          I have reviewed it
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
