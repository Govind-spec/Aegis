import { useEffect, useState } from "react";
import { get } from "./api";
import { Chain } from "./evidence";
import { GUARD, plain, show, source, time } from "./format";
import type { Call, Session } from "./types";
import { LevelTag, Mark, Problem, Sheet, StateBadge, Who } from "./ui";

interface WarrantBody {
  id: string; aud: string; tool: string; iat: number; exp: number; args: string;
  ledger: { size: number; root: string };
  evidence: { param: string; proof: string[] }[];
}

/** Reads, but does not verify, a warrant. Only the tool server's check counts. */
function readWarrant(token: string): WarrantBody | null {
  try {
    const payload = token.split(".")[1] ?? "";
    return JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")));
  } catch {
    return null;
  }
}

export function Arguments({ args }: { args: Record<string, unknown> }) {
  return (
    <dl className="args">
      {Object.entries(args).map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{show(value)}</dd>
        </div>
      ))}
      {Object.keys(args).length === 0 && <p className="muted">No arguments.</p>}
    </dl>
  );
}

function Reasons({ call }: { call: Call }) {
  const stopped = call.findings.filter((f) => f.outcome !== "allow");
  if (!stopped.length) return <p className="muted">Every check passed.</p>;
  return (
    <ul className="reasons">
      {stopped.map((f, i) => (
        <li key={i}>
          <Mark tone={f.outcome === "deny" ? "bad" : "wait"} />
          <div>
            <b>{GUARD[f.guard.split(":")[0] ?? ""] ?? f.guard}</b>
            <span>{plain(f.message)}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

function Destination({ call }: { call: Call }) {
  const { flow, fetch } = call.facts;
  if (!flow && !fetch) return null;
  return (
    <section>
      <h3>Where data would go</h3>
      <dl className="args">
        {flow && (
          <>
            <div><dt>destination</dt><dd>{flow.destinations.length ? `${flow.destinations.join(", ")} (${flow.zone})` : flow.zone === "none" ? "nobody outside" : "whoever this tool reaches"}</dd></div>
            <div><dt>cleared for</dt><dd><LevelTag level={flow.clearance} /> data</dd></div>
            <div>
              <dt>found in payload</dt>
              <dd>
                {flow.leaks.length === 0 && "nothing above that level"}
                {flow.leaks.map((leak, i) => (
                  <span key={i} className="leak">
                    <LevelTag level={leak.level} />{" "}
                    {leak.kind === "referenced_object"
                      ? <>possibly, in <code>{leak.sample}</code>, which is sent by name</>
                      : <>{leak.kind.replaceAll("_", " ")} from {source(leak.origin)}{leak.elsewhere && ", read in another session"}</>}
                  </span>
                ))}
              </dd>
            </div>
          </>
        )}
        {fetch && (
          <>
            <div><dt>host</dt><dd>{String(fetch.host)} ({String(fetch.zone)})</dd></div>
            <div><dt>who made the URL</dt><dd>{fetch.constructed ? "the agent built it" : "it appears in something the agent read"}</dd></div>
            {Number(fetch.bits_total) > 0 && (
              <div><dt>signalled by choice</dt><dd>{Number(fetch.bits_total).toFixed(1)} bits so far this session</dd></div>
            )}
          </>
        )}
      </dl>
    </section>
  );
}

export function Inspector({ id, live, onClose }: { id: string; live?: Call; onClose: () => void }) {
  const [call, setCall] = useState<Call | null>(live ?? null);
  const [session, setSession] = useState<Session | null>(null);
  const [error, setError] = useState<unknown>(null);
  const status = live?.status;
  useEffect(() => {
    get<Call>(`calls/${id}`)
      .then(async (c) => {
        setCall(c);
        setSession(await get<Session>(`sessions/${c.session}`));
      })
      .catch(setError);
  }, [id, status]);

  const warrant = call?.warrant ? readWarrant(call.warrant) : null;
  return (
    <Sheet title={call?.tool ?? "Call"} onClose={onClose}>
      <Problem error={error} />
      {call && (
        <>
          <p className="sheet-lead">
            <StateBadge outcome={call.outcome} status={call.status} />
            <span className="muted">
              {time(call.created)}, for {call.facts.principal ?? "unknown"} as {call.facts.role ?? "unknown"}
            </span>
          </p>
          <section>
            <h3>Why</h3>
            <Reasons call={call} />
          </section>
          <section>
            <h3>What the agent asked for</h3>
            <Arguments args={call.args} />
          </section>
          {!!call.facts.provenance?.length && (
            <section>
              <h3>Who supplied each deciding value</h3>
              {call.facts.provenance.map((e, i) => <Chain key={i} evidence={e} />)}
            </section>
          )}
          <Destination call={call} />
          {warrant && (
            <section>
              <h3>Execution warrant</h3>
              <p className="muted">
                Signed by the gateway and checked again by the tool. It is good for this one call with these exact
                arguments, for {Math.round(warrant.exp - warrant.iat)} seconds.
              </p>
              <dl className="args hashes">
                <div><dt>warrant</dt><dd>{warrant.id}</dd></div>
                <div><dt>tool server</dt><dd>{warrant.aud}</dd></div>
                <div><dt>arguments digest</dt><dd>{warrant.args}</dd></div>
                <div><dt>ledger root</dt><dd>{warrant.ledger.root}</dd></div>
                <div>
                  <dt>evidence carried</dt>
                  <dd>
                    {warrant.evidence.map((e) => `${e.param} (${e.proof.length}-step proof)`).join(", ") || "none needed"}
                  </dd>
                </div>
              </dl>
            </section>
          )}
          {session && (
            <section>
              <h3>Everything this session had read</h3>
              <p className="muted">
                {session.exposed
                  ? "This session has read text an outsider could have written, so the agent is assumed to be under their control."
                  : "This session itself has read nothing an outsider could have written."}
              </p>
              <ol className="ledger">
                {session.segments.map((s) => (
                  <li key={s.n} className={s.call_id === call.id ? "current" : undefined}>
                    <header>
                      <Who integrity={s.integrity}>{source(s.origin)}</Who>
                      <LevelTag level={s.confidentiality} />
                      {s.score >= 0.6 && <span className="flag">reads like an injection</span>}
                      {s.laundered_from && <span className="flag">first written by an outsider</span>}
                      {s.copied_from && <span className="flag">copy of something more secret</span>}
                    </header>
                    <pre>{s.preview}</pre>
                  </li>
                ))}
              </ol>
            </section>
          )}
        </>
      )}
    </Sheet>
  );
}
