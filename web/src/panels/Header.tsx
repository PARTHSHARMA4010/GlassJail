import type { Session, Summary } from "../types";
import { dateTime, formatArgv, sessionDuration } from "../format";

interface Props {
  summary: Summary;
  live: boolean;
  sessions: Session[];
  selected: string;
  onSelect: (id: string) => void;
  isStatic: boolean;
}

export function Header({ summary, live, sessions, selected, onSelect, isStatic }: Props) {
  const s = summary.session;
  const finished = s.exit_code !== undefined && s.exit_code !== null;

  let status: { label: string; tone: string };
  if (live) {
    status = { label: "running", tone: "live" };
  } else if (!finished) {
    status = { label: "incomplete", tone: "warn" };
  } else if (s.exit_code === 0) {
    status = { label: "exit 0", tone: "ok" };
  } else {
    status = { label: `exit ${s.exit_code}`, tone: "warn" };
  }

  const blocked = summary.destinations.reduce((n, d) => n + d.denied, 0);

  return (
    <header className="header">
      <div className="header-top">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span className="brand-name">GlassJail</span>
        </div>
        {!isStatic && sessions.length > 0 && (
          <label className="session-picker">
            <span className="visually-hidden">Session</span>
            <select value={selected} onChange={(e) => onSelect(e.target.value)}>
              {sessions.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.id} · {formatArgv(item.argv).slice(0, 48) || "(no command)"}
                </option>
              ))}
            </select>
          </label>
        )}
        {isStatic && <span className="static-note">saved report</span>}
      </div>

      <h1 className="command" title={formatArgv(s.argv)}>
        {formatArgv(s.argv) || s.id}
      </h1>

      <div className="status-row">
        <span className={`pill pill-${status.tone}`}>
          {live && <span className="pulse" aria-hidden="true" />}
          {status.label}
        </span>
        {sessionDuration(s) && <span className="pill">{sessionDuration(s)}</span>}
        <span className={`pill ${s.walls ? "pill-ok" : "pill-warn"}`}>
          {s.walls ? "walls on" : "walls off"}
        </span>
        {s.network_proxy && <span className="pill pill-ok">network through proxy</span>}
        {blocked > 0 && (
          <span className="pill pill-blocked">
            {blocked} connection{blocked === 1 ? "" : "s"} blocked
          </span>
        )}
        <span className="pill">{s.events} events</span>
      </div>

      <dl className="facts">
        <div>
          <dt>Session</dt>
          <dd className="mono">{s.id}</dd>
        </div>
        <div>
          <dt>Started</dt>
          <dd>{dateTime(s.started)}</dd>
        </div>
        <div>
          <dt>Directory</dt>
          <dd className="mono truncate" title={s.dir}>
            {s.dir}
          </dd>
        </div>
        {s.policy && (
          <div>
            <dt>Policy</dt>
            <dd className="mono truncate" title={s.policy}>
              {s.policy}
            </dd>
          </div>
        )}
        {s.kernel && (
          <div>
            <dt>Kernel</dt>
            <dd className="mono">
              {s.kernel}
              {s.landlock_abi ? ` · Landlock ABI ${s.landlock_abi}` : ""}
            </dd>
          </div>
        )}
      </dl>
    </header>
  );
}
