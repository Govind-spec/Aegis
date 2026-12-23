import { useEffect, useState } from "react";
import { get, post } from "../api";
import { short, time } from "../format";
import { useLive } from "../live";
import type { AuditEntry, AuditReport } from "../types";
import { Mark, Problem, useAction } from "../ui";

const ATTEMPTS = [
  ["edit", "Edit a refusal", "Change one entry to say “allowed”"],
  ["delete", "Delete an entry", "Remove the refusal altogether"],
  ["reorder", "Swap two entries", "Change what happened first"],
  ["truncate", "Cut off the end", "Drop the three newest entries"],
  ["rewrite", "Rewrite history", "Edit, then recompute every later hash"],
] as const;

interface Page { entries: AuditEntry[]; size: number; checkpoints: { size: number; ts: number; root: string; signature: string }[] }
interface Attempt { kind: string; seq: number | null; action: string; report: AuditReport | null }

const about = (e: AuditEntry) =>
  [e.body.tool, e.body.outcome, e.body.status, e.body.by, e.body.principal].filter((v) => typeof v === "string").join(", ");

export function Audit() {
  const { overview } = useLive();
  const [page, setPage] = useState<Page | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [attempt, setAttempt] = useState<Attempt | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const { busy, error, run } = useAction();
  const size = overview?.audit.entries;
  useEffect(() => {
    get<Page>("audit?limit=60").then(setPage, () => undefined);
  }, [size]);
  const latest = page?.checkpoints.at(-1);

  return (
    <div className="page">
      <h1>Audit log</h1>
      <p className="lead">
        Each entry is chained to the one before it, and signed checkpoints are copied to a separate file. Someone who
        controls the database can still damage the log, but not without it showing.
      </p>
      <div className="audit-top">
        <section>
          <h2>Check the log</h2>
          <p>
            {page ? `${page.size} entries, ${overview?.audit.checkpoints ?? 0} signed checkpoints.` : "Loading…"}
            {latest && <> Latest root <code>{short(latest.root, 16)}</code>, signed {time(latest.ts)}.</>}
          </p>
          <button disabled={busy} onClick={() => run(async () => setReport(await post<AuditReport>("audit/verify")))}>
            Verify every entry
          </button>
          {report && <Report report={report} />}
          <Problem error={error} />
        </section>
        <section>
          <h2>Try to tamper with it</h2>
          <p>Each button works on a copy, as an intruder with full write access to the database.</p>
          <div className="attempts">
            {ATTEMPTS.map(([kind, label, hint]) => (
              <button key={kind} disabled={busy} title={hint} aria-pressed={attempt?.kind === kind}
                onClick={() => run(async () => setAttempt(await post<Attempt>("audit/tamper", { kind })))}>
                {label}
              </button>
            ))}
          </div>
          {attempt && (
            <div aria-live="polite">
              <p>The intruder {attempt.action}.</p>
              {attempt.report && <Report report={attempt.report} />}
            </div>
          )}
        </section>
      </div>
      <h2>Newest entries</h2>
      <div className="scroll">
        <table className="calls audit">
          <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Details</th><th>Hash</th></tr></thead>
          <tbody>
            {page?.entries.map((e) => (
              <Row key={e.seq} entry={e} open={open === e.seq} toggle={() => setOpen(open === e.seq ? null : e.seq)} />
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Row({ entry: e, open, toggle }: { entry: AuditEntry; open: boolean; toggle: () => void }) {
  return (
    <>
      <tr onClick={toggle}>
        <td className="num">{e.seq}</td>
        <td className="num">{time(e.ts)}</td>
        <td><button className="link" aria-expanded={open} onClick={(ev) => { ev.stopPropagation(); toggle(); }}>{e.kind}</button></td>
        <td className="reason">{about(e)}</td>
        <td><code>{short(e.hash)}</code></td>
      </tr>
      {open && <tr className="expanded"><td colSpan={5}><pre>{JSON.stringify({ previous: e.prev, ...e.body }, null, 2)}</pre></td></tr>}
    </>
  );
}

function Report({ report }: { report: AuditReport }) {
  return (
    <div className={`ending ${report.ok ? "good" : "bad"}`}>
      <h3>
        <Mark tone={report.ok ? "good" : "bad"} />
        {report.ok ? `Intact: ${report.entries} entries, ${report.covered} under a signature` : "Tampering found"}
      </h3>
      {!report.ok && (
        <ul>
          {report.problems.slice(0, 4).map((p, i) => <li key={i}>{p.detail}{p.seq !== null && ` (entry ${p.seq})`}</li>)}
          {report.problems.length > 4 && <li>and {report.problems.length - 4} more</li>}
        </ul>
      )}
    </div>
  );
}
