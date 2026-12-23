import "@fontsource-variable/schibsted-grotesk/index.css";
import "@fontsource-variable/spline-sans-mono/index.css";
import "./styles.css";
import { StrictMode, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { dropToken, get, openToken, setToken, takeToken } from "./api";
import { Inspector } from "./inspector";
import { LiveProvider, useLive } from "./live";
import { Problem, useAction } from "./ui";
import { Activity } from "./views/Activity";
import { Approvals } from "./views/Approvals";
import { Audit } from "./views/Audit";
import { Benchmarks } from "./views/Benchmarks";
import { Lab } from "./views/Lab";
import { PolicyView } from "./views/Policy";
import { Tools } from "./views/Tools";

const go = (path: string) => {
  location.hash = `/${path}`;
};
const readRoute = () => location.hash.replace(/^#\/?/, "").split("/");

function App() {
  const [route, setRoute] = useState(readRoute);
  const [open, setOpen] = useState<string | null>(null);
  const { connected, overview, pending, calls } = useLive();
  useEffect(() => {
    const update = () => setRoute(readRoute());
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);

  // On a phone the tabs scroll sideways. Keep the open one in view.
  const nav = useRef<HTMLElement>(null);
  const ready = overview !== null;
  useEffect(() => {
    nav.current?.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [route, ready]);

  if (!overview) return <p className="loading">Connecting to the gateway…</p>;
  const tabs = [
    ...(overview.lab ? [["lab", "Attack lab"]] : []),
    ["activity", "Activity"], ["approvals", "Approvals"], ["policy", "Policy"],
    ["audit", "Audit log"], ["tools", "Tools"], ["benchmarks", "Benchmarks"],
  ] as [string, string][];
  const view = tabs.some(([t]) => t === route[0]) ? route[0]! : tabs[0]![0];

  return (
    <>
      <header className="top">
        <a className="brand" href="#/">
          <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M7 25 16 6l9 19" /><circle cx="16" cy="20" r="3.4" /></svg>
          Aegis
        </a>
        <nav aria-label="Main" ref={nav}>
          {tabs.map(([id, label]) => (
            <a key={id} href={`#/${id}`} aria-current={id === view ? "page" : undefined}>
              {label}
              {id === "approvals" && pending.length > 0 && <span className="count" aria-label={`${pending.length} waiting`}>{pending.length}</span>}
            </a>
          ))}
        </nav>
        <span className={`link-state ${connected ? "on" : "off"}`} role="status">{connected ? "Live" : "Reconnecting…"}</span>
      </header>
      <main>
        {view === "lab" && <Lab id={route[1]} go={go} inspect={setOpen} />}
        {view === "activity" && <Activity inspect={setOpen} />}
        {view === "approvals" && <Approvals inspect={setOpen} />}
        {view === "policy" && <PolicyView inspect={setOpen} />}
        {view === "audit" && <Audit />}
        {view === "tools" && <Tools />}
        {view === "benchmarks" && <Benchmarks />}
      </main>
      {open && <Inspector key={open} id={open} live={calls.find((c) => c.id === open)} onClose={() => setOpen(null)} />}
    </>
  );
}

function SignIn({ onDone }: { onDone: () => void }) {
  const [value, setValue] = useState("");
  const { busy, error, run } = useAction();
  return (
    <form
      className="sign-in"
      onSubmit={(e) => {
        e.preventDefault();
        void run(async () => {
          setToken(value.trim());
          await get("overview").catch((e) => {
            dropToken();
            throw e;
          });
          onDone();
        });
      }}
    >
      <h1>Aegis</h1>
      <p>Open the link that the command line printed when the gateway started, or paste its operator token here.</p>
      <label className="field">
        Operator token
        <input type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      <Problem error={error} />
      <button className="primary" disabled={busy || !value.trim()}>Open dashboard</button>
    </form>
  );
}

function Root() {
  const [access, setAccess] = useState<"in" | "asking" | "out">(() => (takeToken() === null ? "asking" : "in"));
  useEffect(() => {
    if (access !== "asking") return;
    let current = true;
    void openToken().then((open) => current && setAccess(open ? "in" : "out"));
    return () => {
      current = false;
    };
  }, [access]);
  useEffect(() => {
    // Also how a page left open finds its way back after the demo was restarted.
    const out = () => {
      dropToken();
      setAccess("asking");
    };
    const link = () => {
      if (location.hash.startsWith("#token=")) {
        takeToken();
        setAccess("in");
      }
    };
    addEventListener("aegis:signed-out", out);
    addEventListener("hashchange", link);
    return () => {
      removeEventListener("aegis:signed-out", out);
      removeEventListener("hashchange", link);
    };
  }, []);
  if (access === "asking") return null;
  return access === "in" ? <LiveProvider><App /></LiveProvider> : <SignIn onDone={() => setAccess("in")} />;
}

createRoot(document.getElementById("root")!).render(<StrictMode><Root /></StrictMode>);
