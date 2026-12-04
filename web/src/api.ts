import type { Page, Scope, SessionList } from "./types";

declare global {
  interface Window {
    __GLASSJAIL__: Page | null;
  }
}

/** The data inlined by `glassjail report -html`, if this is a saved report. */
export const inlinedPage: Page | null = window.__GLASSJAIL__ ?? null;

/** True when the page was saved to a file and has no server behind it. */
export const isStatic = inlinedPage !== null;

// Served live, the dashboard authenticates with the cookie the server set
// from the link `glassjail ui` printed. Same-origin requests carry it
// automatically, so there is no key to handle here.

async function get<T>(path: string): Promise<T> {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) {
    throw new Error((await response.text()).trim() || `request failed (${response.status})`);
  }
  return (await response.json()) as T;
}

export function fetchPage(id?: string): Promise<Page> {
  return get<Page>(id ? `api/session?id=${encodeURIComponent(id)}` : "api/session");
}

export function fetchSessions(): Promise<SessionList> {
  return get<SessionList>("api/sessions");
}

export async function sendAnswer(id: number, allow: boolean, scope: Scope): Promise<void> {
  const response = await fetch("api/answer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id, allow, scope }),
  });
  if (!response.ok) {
    throw new Error((await response.text()).trim() || `could not send the answer (${response.status})`);
  }
}

/** The address of the live event stream. */
export function streamURL(): string {
  return "api/stream";
}
