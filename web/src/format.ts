import type { ExecEvent, NetEvent, Session } from "./types";

/** Quotes an argument the way a shell would, when it needs it. */
export function quoteArg(arg: string): string {
  if (arg === "") return '""';
  if (/^[\w@%+=:,./-]+$/.test(arg)) return arg;
  return JSON.stringify(arg);
}

export function formatArgv(argv: string[] | undefined): string {
  if (!argv || argv.length === 0) return "";
  return argv.map(quoteArg).join(" ");
}

export function bytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} kB`;
  return `${n} B`;
}

export function duration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const minutes = Math.floor(ms / 60_000);
  return `${minutes} min ${Math.round((ms % 60_000) / 1000)} s`;
}

export function clockTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString();
}

export function dateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleString();
}

/** Seconds since the session started, for timeline rows. */
export function offset(iso: string, startedISO: string): string {
  const t = new Date(iso).getTime();
  const start = new Date(startedISO).getTime();
  if (Number.isNaN(t) || Number.isNaN(start)) return "";
  return `+${Math.max(0, (t - start) / 1000).toFixed(3)}s`;
}

export function destination(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function sessionDuration(session: Session): string {
  if (!session.ended) return "";
  return duration(new Date(session.ended).getTime() - new Date(session.started).getTime());
}

export function isExec(event: ExecEvent | NetEvent): event is ExecEvent {
  return event.kind === "exec";
}

/** The program a process is running, for a tree or timeline row. */
export function programLabel(event: ExecEvent): string {
  const argv = formatArgv(event.argv);
  return argv || event.resolved || event.path;
}
