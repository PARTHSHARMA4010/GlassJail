// These types mirror the JSON the Go side produces: internal/ui.Page,
// internal/report.Summary, internal/record.Session, and the event types.

export interface Session {
  id: string;
  glassjail_version?: string;
  started: string;
  ended?: string;
  argv: string[];
  dir: string;
  walls: boolean;
  policy?: string;
  policy_digest?: string;
  kernel?: string;
  landlock_abi?: number;
  exit_code?: number;
  events: number;
  network_proxy?: boolean;
}

export interface Program {
  path: string;
  runs: number;
}

export interface ProcessNode {
  pid: number;
  path: string;
  argv?: string[];
  children?: ProcessNode[];
}

export interface Destination {
  host: string;
  port: number;
  allowed: number;
  denied: number;
  sent: number;
  received: number;
  reasons?: string[];
  programs?: string[];
  /** The process opened this connection itself, not through the proxy. */
  direct?: boolean;
}

export interface LocalSocket {
  path: string;
  abstract?: boolean;
  allowed: number;
  denied: number;
  reasons?: string[];
}

export interface ExecEvent {
  time: string;
  kind: "exec";
  pid: number;
  ppid?: number;
  path: string;
  resolved?: string;
  argv?: string[];
  argv_truncated?: boolean;
  cwd?: string;
  missing?: boolean;
  error?: string;
}

/** A connection a process opened itself, rather than through the proxy. */
export interface ConnectEvent {
  time: string;
  kind: "connect";
  pid: number;
  host?: string;
  port?: number;
  unix_path?: string;
  abstract?: boolean;
  decision: "allow" | "deny";
  reason?: string;
  error?: string;
}

export interface NetEvent {
  time: string;
  kind: "net" | "net_end";
  conn: number;
  method?: string;
  host: string;
  port: number;
  decision?: "allow" | "deny";
  reason?: string;
  pid?: number;
  process?: string;
  sent?: number;
  received?: number;
  millis?: number;
  error?: string;
}

export type AnyEvent = ExecEvent | NetEvent | ConnectEvent;

export interface FileRefusal {
  path: string;
  operations: string[];
  count: number;
  reasons?: string[];
}

export interface DirCount {
  path: string;
  files: number;
}

export interface Files {
  refusals: FileRefusal[];
  changed: number;
  busiest: DirCount[];
  /** Recording stopped short of every allowed change. */
  partial?: boolean;
}

export interface ToolCall {
  seq: number;
  tool: string;
  detail?: string;
  started: string;
  ended?: string;
  programs: number;
  network: number;
  files: number;
  refusals: number;
  destinations?: string[];
}

export interface Intent {
  /** False when the agent announced nothing, leaving nothing to compare. */
  announced: boolean;
  calls: ToolCall[];
  unannounced: number;
  unannounced_network: number;
  unannounced_files: number;
}

export interface Summary {
  session: Session;
  runs: number;
  path_lookups: number;
  programs: Program[];
  tree: ProcessNode[];
  timeline: ExecEvent[];
  destinations: Destination[];
  local_sockets: LocalSocket[];
  files: Files;
  intent: Intent;
}

export interface ApprovalProcess {
  pid: number;
  cmd: string;
}

export interface ApprovalRequest {
  id: number;
  host: string;
  port: number;
  method: string;
  proc?: ApprovalProcess;
  time: string;
}

export interface Page {
  summary: Summary;
  live: boolean;
  pending?: ApprovalRequest[];
  version?: string;
}

export interface SessionList {
  sessions: Session[];
  current: string;
}

export type Scope = "once" | "session" | "always";

/** One message from the live session's event stream. */
export interface Update {
  kind: "event" | "request" | "resolved" | "note" | "ended";
  event?: AnyEvent;
  request?: ApprovalRequest;
  id?: number;
  allow?: boolean;
  scope?: Scope;
  reason?: string;
  text?: string;
}
