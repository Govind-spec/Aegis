const KEY = "aegis.token";

/** The CLI prints a link ending in `#token=…`. Fragments never reach a server or its logs. */
export function takeToken(): string | null {
  const match = /^#token=([\w.-]+)/.exec(location.hash);
  if (match?.[1]) {
    sessionStorage.setItem(KEY, match[1]);
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem(KEY);
}

/** The local demo needs no sign-in and hands over its token. A real gateway answers null. */
export async function openToken(): Promise<boolean> {
  try {
    const { token } = await (await fetch("/v1/sign-in")).json();
    if (typeof token !== "string") return false;
    setToken(token);
    return true;
  } catch {
    return false;
  }
}

export const setToken = (token: string) => sessionStorage.setItem(KEY, token);
export const dropToken = () => sessionStorage.removeItem(KEY);

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly problems: string[] = []) {
    super(message);
  }
}

const auth = () => ({ Authorization: `Bearer ${sessionStorage.getItem(KEY) ?? ""}` });

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/v1/ops/${path}`, {
      method,
      headers: { ...auth(), ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? (method === "GET" ? undefined : "") : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "The gateway is not reachable. Is `aegis demo` still running?");
  }
  if (response.status === 401) window.dispatchEvent(new Event("aegis:signed-out"));
  if (!response.ok) {
    const detail = await response.json().then((d) => d.detail, () => null);
    if (detail?.problems) throw new ApiError(response.status, "The policy is not valid.", detail.problems);
    throw new ApiError(response.status, typeof detail === "string" ? detail : `Request failed (${response.status}).`);
  }
  return (response.status === 204 || response.headers.get("content-length") === "0" ? undefined : await response.json()) as T;
}

export const get = <T,>(path: string) => request<T>("GET", path);
export const post = <T,>(path: string, body?: unknown) => request<T>("POST", path, body);
export const put = <T,>(path: string, body: unknown) => request<T>("PUT", path, body);

/** Server-sent events over fetch, because EventSource cannot send an Authorization header. */
export async function listen(signal: AbortSignal, onOpen: () => void, onEvent: (kind: string, data: unknown) => void) {
  const response = await fetch("/v1/ops/events", { headers: auth(), signal });
  if (response.status === 401) window.dispatchEvent(new Event("aegis:signed-out"));
  if (!response.ok || !response.body) throw new ApiError(response.status, "event stream refused");
  onOpen();
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += value;
    let end: number;
    while ((end = buffer.indexOf("\n\n")) >= 0) {
      const lines = buffer.slice(0, end).split("\n");
      buffer = buffer.slice(end + 2);
      const kind = lines.find((l) => l.startsWith("event: "))?.slice(7);
      const data = lines.find((l) => l.startsWith("data: "))?.slice(6);
      if (kind && data) onEvent(kind, JSON.parse(data));
    }
  }
}
