import { useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "./api";
import { LEVEL, state, WHO } from "./format";
import type { Integrity, Level, Outcome, Status } from "./types";

const PATHS = {
  good: "M3.5 8.5l3 3 6-7",
  wait: "M8 4v4.2l2.6 1.6",
  bad: "M4.5 4.5l7 7M11.5 4.5l-7 7",
  idle: "M4 8h8",
};

export function Mark({ tone }: { tone: keyof typeof PATHS }) {
  return (
    <svg className={`mark ${tone}`} viewBox="0 0 16 16" aria-hidden="true">
      <circle cx="8" cy="8" r="8" />
      <path d={PATHS[tone]} />
    </svg>
  );
}

export function StateBadge({ outcome, status }: { outcome: Outcome; status: Status }) {
  const { tone, label } = state(outcome, status);
  return (
    <span className="state">
      <Mark tone={tone} />
      {label}
    </span>
  );
}

/** Who said it. The colour is never alone: the words are always there. */
export function Who({ integrity, children }: { integrity: Integrity; children?: ReactNode }) {
  return (
    <span className="who">
      <i className={`dot ${integrity}`} aria-hidden="true" />
      {children ?? WHO[integrity]}
    </span>
  );
}

export const LevelTag = ({ level }: { level: Level }) => <span className={`level ${level}`}>{LEVEL[level]}</span>;

export function Problem({ error }: { error: unknown }) {
  if (!error) return null;
  const { message, problems } = error instanceof ApiError ? error : { message: String(error), problems: [] };
  return (
    <div className="problem" role="alert">
      <Mark tone="bad" />
      <div>
        {message}
        {problems.length > 0 && <ul>{problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      </div>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

/** A side sheet built on <dialog>, which supplies the focus trap, Escape and inertness. */
export function Sheet({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className="sheet"
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => e.target === ref.current && onClose()}
    >
      <div className="sheet-body">
        <header>
          <h2>{title}</h2>
          <button className="quiet" onClick={onClose}>Close</button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

/** Runs an async action, disabling its button and keeping any error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run };
}

export function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}
