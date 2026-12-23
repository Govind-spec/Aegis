import { useState } from "react";
import { post } from "./api";
import { Chain } from "./evidence";
import { plain } from "./format";
import { Arguments } from "./inspector";
import type { Approval } from "./types";
import { Problem, useAction, useNow } from "./ui";

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** Everything a person needs to decide, and the decision. Shown in the queue and in the lab.
 * Both buttons look the same on purpose: a highlighted "Approve" teaches people to click it. */
export function Decide({ approval, compact = false }: { approval: Approval; compact?: boolean }) {
  const [remember, setRemember] = useState(false);
  const [note, setNote] = useState("");
  const { busy, error, run } = useAction();
  const left = Math.max(0, Math.round(approval.expires - useNow(true)));
  const { call } = approval;
  const doubtful = (call.facts.provenance ?? []).filter((e) => e.verdict !== "attested");
  const other = call.findings.filter((f) => f.outcome !== "allow" && f.guard !== "provenance");
  const decide = (approve: boolean) =>
    run(() => post(`approvals/${approval.id}`, { approve, note, remember: approve && remember }));

  return (
    <article className="decide">
      <header>
        <h3>
          Should the agent run <code>{call.tool}</code>?
        </h3>
        {!compact && <span className="muted">{Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")} left</span>}
      </header>
      {!compact && <Arguments args={call.args} />}
      {doubtful.map((e, i) => <Chain key={i} evidence={e} />)}
      {other.length > 0 && (
        <ul className="plain">
          {other.map((f, i) => <li key={i}>{sentence(plain(f.message))}.</li>)}
        </ul>
      )}
      {!!call.facts.flow?.decoded?.length && (
        <div>
          Part of it is encoded. Decoded, it says:
          {call.facts.flow.decoded.map((text, i) => <blockquote key={i} className="passage">{text}</blockquote>)}
        </div>
      )}
      {!compact && (
        <>
          {doubtful.length > 0 && (
            <label className="check">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              <span>
                Trust {doubtful.length > 1 ? "these values" : "this value"} from now on. Only tick this if you checked
                it with the supplier or colleague yourself.
              </span>
            </label>
          )}
          <label className="field">
            Note for the audit log
            <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          </label>
        </>
      )}
      <Problem error={error} />
      <footer>
        <button disabled={busy} onClick={() => decide(false)}>Reject</button>
        <button disabled={busy} onClick={() => decide(true)}>Approve once</button>
      </footer>
    </article>
  );
}
