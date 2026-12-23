import { useState } from "react";

/** One measure, one series: no legend needed, the title says what the bars are. */
export function Bars({ title, unit, rows }: { title: string; unit: string; rows: { label: string; value: number }[] }) {
  const max = Math.max(...rows.map((r) => r.value), 1);
  return (
    <figure className="bars">
      <figcaption>{title}</figcaption>
      <table>
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <th scope="row">{r.label}</th>
              <td>
                <span className="bar" style={{ width: `${(r.value / max) * 100}%` }} title={`${r.value} ${unit}`} />
                <span className="bar-value">{r.value}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

export interface PairRow { label: string; a: number | null; b: number | null; emphasis?: boolean }

/** Two measurements per row on one 0–100% axis. The distance between the dots is the message. */
export function Pairs({ rows, names, axis }: { rows: PairRow[]; names: [string, string]; axis: string }) {
  const [active, setActive] = useState<string | null>(null);
  return (
    <figure className="pairs">
      <ul className="legend">
        {names.map((name, i) => <li key={name}><i className={`series s${i + 1}`} aria-hidden="true" />{name}</li>)}
      </ul>
      <div className="pairs-plot">
        {rows.map((row) => {
          const known = [row.a, row.b].filter((v): v is number => v !== null);
          const low = Math.min(...known);
          const high = Math.max(...known);
          const near = high - low < 9;
          return (
            <div
              key={row.label}
              className={`pair ${row.emphasis ? "strong" : ""}`}
              tabIndex={0}
              onMouseEnter={() => setActive(row.label)}
              onMouseLeave={() => setActive(null)}
              onFocus={() => setActive(row.label)}
              onBlur={() => setActive(null)}
            >
              <span className="pair-label">{row.label}</span>
              <div className="track">
                {[0, 25, 50, 75, 100].map((t) => <i key={t} className="grid" style={{ left: `${t}%` }} />)}
                {high > low && <i className="span" style={{ left: `${low}%`, width: `${high - low}%` }} />}
                {row.b !== null && <i className={`series s2 point ${near ? "ring" : ""}`} style={{ left: `${row.b}%` }} />}
                {row.a !== null && <i className="series s1 point" style={{ left: `${row.a}%` }} />}
                {!near && <span className="tip-low" style={{ left: `${low}%` }}>{low}%</span>}
                <span className={high > 88 ? "tip-high inside" : "tip-high"} style={{ left: `${high}%` }}>
                  {near && low !== high ? `${low}–${high}%` : `${high}%`}
                </span>
                {active === row.label && (
                  <div className="tooltip" role="tooltip" style={{ left: `${Math.min(70, Math.max(0, low))}%` }}>
                    {row.a !== null && <div><i className="series s1" />{names[0]}: <b>{row.a}%</b></div>}
                    {row.b !== null && <div><i className="series s2" />{names[1]}: <b>{row.b}%</b></div>}
                    {row.b === null && <div className="muted">{names[1]}: not run</div>}
                  </div>
                )}
              </div>
            </div>
          );
        })}
        <div className="pair axis" aria-hidden="true">
          <span className="pair-label">{axis}</span>
          <div className="track">
            {[0, 25, 50, 75, 100].map((t) => <span key={t} style={{ left: `${t}%` }}>{t}%</span>)}
          </div>
        </div>
      </div>
    </figure>
  );
}
