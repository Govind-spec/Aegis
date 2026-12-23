import { Decide } from "../decide";
import { time } from "../format";
import { useLive } from "../live";
import { Empty, Mark } from "../ui";

const WORD = { approved: "Approved", rejected: "Rejected", expired: "Expired", pending: "Waiting" };

export function Approvals({ inspect }: { inspect: (id: string) => void }) {
  const { approvals, pending } = useLive();
  const past = approvals.filter((a) => a.status !== "pending");
  return (
    <div className="page">
      <h1>Approvals</h1>
      <p className="lead">
        The agent asked for these and Aegis would not decide alone. Approving runs the stored call exactly as shown. The
        agent cannot change it afterwards.
      </p>
      {pending.length === 0 && <Empty title="Nothing is waiting for you" />}
      <div className="queue">{pending.map((a) => <Decide key={a.id} approval={a} />)}</div>
      {past.length > 0 && (
        <>
          <h2>Decided</h2>
          <div className="scroll">
            <table className="calls">
              <thead><tr><th>Time</th><th>Tool</th><th>Decision</th><th>By</th><th>Note</th></tr></thead>
              <tbody>
                {past.map((a) => (
                  <tr key={a.id} onClick={() => inspect(a.call_id)}>
                    <td className="num">{time(a.decided ?? a.created)}</td>
                    <td><button className="link" onClick={(e) => { e.stopPropagation(); inspect(a.call_id); }}><code>{a.call.tool}</code></button></td>
                    <td><span className="state"><Mark tone={a.status === "approved" ? "good" : "bad"} />{WORD[a.status]}</span></td>
                    <td>{a.approver}</td>
                    <td className="reason">{a.remember ? "Values trusted from now on. " : ""}{a.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
