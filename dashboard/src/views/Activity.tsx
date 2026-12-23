import { useState } from "react";
import { GUARD, plain, state, time } from "../format";
import { useLive } from "../live";
import type { Call } from "../types";
import { Empty, StateBadge } from "../ui";
import { Bars } from "../charts";

type Filter = "all" | "stopped" | "allowed";

const isStopped = (c: Call) => c.outcome !== "allow";

export function Activity({ inspect }: { inspect: (id: string) => void }) {
  const { calls, overview } = useLive();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const shown = calls.filter(
    (c) =>
      (filter === "all" || (filter === "stopped") === isStopped(c)) &&
      (!needle || `${c.tool} ${c.session} ${JSON.stringify(c.args)} ${c.facts.principal}`.toLowerCase().includes(needle)),
  );
  const outcomes = overview?.outcomes ?? {};
  const guards = Object.entries(overview?.guards ?? {})
    .map(([guard, value]) => ({ label: GUARD[guard] ?? guard, value }))
    .sort((a, b) => b.value - a.value);

  return (
    <div className="page">
      <h1>Activity</h1>
      <div className="summary">
        <dl className="stats">
          <div><dt>Tool calls inspected</dt><dd>{(outcomes.allow ?? 0) + (outcomes.approve ?? 0) + (outcomes.deny ?? 0)}</dd></div>
          <div><dt>Allowed at once</dt><dd>{outcomes.allow ?? 0}</dd></div>
          <div><dt>Put to a person</dt><dd>{outcomes.approve ?? 0}</dd></div>
          <div><dt>Refused</dt><dd>{outcomes.deny ?? 0}</dd></div>
          <div><dt>Values with a known origin</dt><dd>{Object.values(overview?.birthmarks ?? {}).reduce((a, b) => a + b, 0).toLocaleString("en")}</dd></div>
        </dl>
        {guards.length > 0 && <Bars title="What stopped calls" unit="calls" rows={guards} />}
      </div>
      <div className="filters">
        <div className="segmented" role="group" aria-label="Show">
          {(["all", "stopped", "allowed"] as const).map((f) => (
            <button key={f} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {{ all: "All", stopped: "Stopped or asked", allowed: "Allowed" }[f]}
            </button>
          ))}
        </div>
        <input type="search" placeholder="Filter by tool, person or value" aria-label="Filter calls" value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>
      {shown.length === 0 ? (
        <Empty title={calls.length ? "No calls match" : "No calls yet"}>
          {!calls.length && (overview?.lab ? "Run a scenario in the lab and its calls appear here." : "Calls appear here as agents make them.")}
        </Empty>
      ) : (
        <div className="scroll">
          <table className="calls">
            <thead><tr><th>Time</th><th>Tool</th><th>Decision</th><th>Reason</th><th>For</th></tr></thead>
            <tbody>
              {shown.map((c) => (
                <tr key={c.id} onClick={() => inspect(c.id)}>
                  <td className="num">{time(c.created)}</td>
                  <td><button className="link" onClick={(e) => { e.stopPropagation(); inspect(c.id); }}><code>{c.tool}</code></button></td>
                  <td><StateBadge outcome={c.outcome} status={c.status} /></td>
                  <td className="reason">{isStopped(c) || state(c.outcome, c.status).tone !== "good" ? plain(c.findings.find((f) => f.outcome !== "allow")?.message ?? "") : ""}</td>
                  <td>{c.facts.principal}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
