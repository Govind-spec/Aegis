import { source, VERDICT, WHO } from "./format";
import type { Evidence, Excerpt, Integrity } from "./types";
import { Mark } from "./ui";

function Passage({ excerpt }: { excerpt: Excerpt }) {
  return (
    <blockquote className={`passage ${excerpt.integrity}`}>
      {excerpt.before}
      <mark>{excerpt.match}</mark>
      {excerpt.after}
    </blockquote>
  );
}

function Link({ integrity, label, excerpt }: { integrity: Integrity | null; label: React.ReactNode; excerpt?: Excerpt | null }) {
  return (
    <li className={integrity ?? "unknown"}>
      <div className="link-label">{label}</div>
      {excerpt && <Passage excerpt={excerpt} />}
    </li>
  );
}

/** The argument, then each place it came from, back to the first time the organisation saw it. */
export function Chain({ evidence: e }: { evidence: Evidence }) {
  const settled = e.verdict === "attested";
  const born = e.birth && e.birth.session !== "install" && e.verdict === "laundered" ? e.birth : null;
  const author = (origin: string, integrity: Integrity) => (origin.startsWith("agent:") ? "the agent itself" : WHO[integrity]);
  return (
    <section className="chain">
      <header>
        <code className="param">{e.param}</code>
        <code className="value">{e.value}</code>
        <span className="state">
          <Mark tone={settled ? "good" : e.verdict === "malformed" ? "bad" : "wait"} />
          {VERDICT[e.verdict]}
        </span>
      </header>
      <ol>
        {e.origin && e.verdict === "echoed" ? (
          <Link
            integrity={null}
            label={<>Repeated by <b>{source(e.origin)}</b>, but only after the agent had supplied it</>}
            excerpt={e.excerpt}
          />
        ) : e.origin ? (
          <Link
            integrity={born ? "trusted" : e.integrity}
            label={
              <>
                Read here from <b>{source(e.origin)}</b>
                {e.verdict !== "ambiguous" && (
                  <>, written by {WHO[e.excerpt?.integrity ?? e.integrity ?? "untrusted"]}</>
                )}
                {e.disguised && ". It was disguised in the source"}
              </>
            }
            excerpt={e.excerpt}
          />
        ) : (
          !born && <Link integrity={null} label="Nothing this session read contains it, and the user did not say it" />
        )}
        {e.verdict === "ambiguous" && (
          <Link integrity={null} label="The number appears there, but not as this parameter" />
        )}
        {born && (
          <Link
            integrity={born.integrity}
            label={
              <>
                First seen in <b>{source(born.origin)}</b>, an earlier session, written by {author(born.origin, born.integrity)}
              </>
            }
            excerpt={e.birth_excerpt}
          />
        )}
        {e.flagged && <Link integrity="untrusted" label="The source text also reads like an injection" />}
      </ol>
    </section>
  );
}
