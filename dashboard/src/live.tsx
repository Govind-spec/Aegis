import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { get, listen } from "./api";
import type { Approval, Call, LabEvent, Overview } from "./types";

interface Live {
  connected: boolean;
  overview: Overview | null;
  calls: Call[];
  approvals: Approval[];
  pending: Approval[];
  refresh: () => Promise<void>;
  onLab: (listener: (event: LabEvent) => void) => () => void;
}

const Context = createContext<Live | null>(null);
const KEEP = 300;

const upsert = <T extends { id: string; created: number }>(items: T[], item: T): T[] =>
  [item, ...items.filter((i) => i.id !== item.id)].sort((a, b) => b.created - a.created).slice(0, KEEP);

/** One copy of the gateway's state: loaded once, then kept current by its event stream. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [calls, setCalls] = useState<Call[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const lab = useRef(new Set<(event: LabEvent) => void>());

  const refresh = useCallback(async () => {
    const [o, c, a] = await Promise.all([
      get<Overview>("overview"),
      get<Call[]>("calls?limit=200"),
      get<Approval[]>("approvals"),
    ]);
    setOverview(o);
    setCalls(c);
    setApprovals(a);
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    let retry: ReturnType<typeof setTimeout>;
    let counting: ReturnType<typeof setTimeout> | undefined;

    const recount = () => {
      counting ??= setTimeout(() => {
        counting = undefined;
        get<Overview>("overview").then(setOverview, () => undefined);
      }, 400);
    };
    const connect = async () => {
      try {
        await listen(
          abort.signal,
          () => {
            setConnected(true);
            // Anything that happened while disconnected is only in the REST view.
            refresh().catch(() => undefined);
          },
          (kind, data) => {
            if (kind === "lab") lab.current.forEach((l) => l(data as LabEvent));
            if (kind === "call") setCalls((all) => upsert(all, data as Call));
            if (kind === "approval") {
              const approval = data as Approval;
              setApprovals((all) => upsert(all, approval));
              setCalls((all) => upsert(all, approval.call));
            }
            recount();
          },
        );
      } catch {
        /* fall through and try again */
      }
      if (!abort.signal.aborted) {
        setConnected(false);
        retry = setTimeout(connect, 1500);
      }
    };
    void connect();
    return () => {
      abort.abort();
      clearTimeout(retry);
      clearTimeout(counting);
    };
  }, [refresh]);

  const onLab = useCallback((listener: (event: LabEvent) => void) => {
    lab.current.add(listener);
    return () => void lab.current.delete(listener);
  }, []);

  const value = useMemo(
    () => ({
      connected, overview, calls, approvals, refresh, onLab,
      pending: approvals.filter((a) => a.status === "pending").reverse(),
    }),
    [connected, overview, calls, approvals, refresh, onLab],
  );
  return <Context value={value}>{children}</Context>;
}

export function useLive(): Live {
  const live = useContext(Context);
  if (!live) throw new Error("useLive outside LiveProvider");
  return live;
}
