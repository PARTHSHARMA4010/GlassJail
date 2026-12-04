import type { ApprovalRequest, Scope } from "../types";
import { clockTime, destination } from "../format";

interface Props {
  requests: ApprovalRequest[];
  onAnswer: (id: number, allow: boolean, scope: Scope) => void;
}

const choices: { label: string; allow: boolean; scope: Scope; tone: string; hint: string }[] = [
  { label: "Allow once", allow: true, scope: "once", tone: "allow", hint: "just the connections waiting now" },
  { label: "Allow this session", allow: true, scope: "session", tone: "allow", hint: "until this session ends" },
  { label: "Always allow", allow: true, scope: "always", tone: "allow", hint: "and add it to the policy file" },
  { label: "Deny once", allow: false, scope: "once", tone: "deny", hint: "just the connections waiting now" },
  { label: "Deny this session", allow: false, scope: "session", tone: "deny", hint: "until this session ends" },
  { label: "Always deny", allow: false, scope: "always", tone: "deny", hint: "and add it to the policy file" },
];

export function Approvals({ requests, onAnswer }: Props) {
  const [first, ...queued] = requests;
  if (!first) return null;

  return (
    <section className="approvals" aria-live="polite">
      <div className="approval-card">
        <div className="approval-head">
          <span className="approval-label">Approval needed</span>
          <span className="approval-time">{clockTime(first.time)}</span>
        </div>

        <p className="approval-what">
          {first.proc?.cmd ? (
            <>
              <code className="approval-prog">{first.proc.cmd}</code>
              <span className="approval-pid">pid {first.proc.pid}</span>
            </>
          ) : (
            <span className="approval-prog">A program in the sandbox</span>
          )}
        </p>
        <p className="approval-dest">
          wants to connect to <strong className="mono">{destination(first.host, first.port)}</strong>
        </p>

        <div className="approval-actions">
          {choices.map((choice) => (
            <button
              key={choice.label}
              type="button"
              className={`choice choice-${choice.tone}`}
              title={choice.hint}
              onClick={() => onAnswer(first.id, choice.allow, choice.scope)}
            >
              {choice.label}
            </button>
          ))}
        </div>
        <p className="approval-foot">
          The connection is paused until you answer, and is refused if nobody does.
        </p>
      </div>

      {queued.length > 0 && (
        <ul className="approval-queue">
          {queued.map((r) => (
            <li key={r.id}>
              <span className="mono">{destination(r.host, r.port)}</span>
              <span className="approval-queue-when">{clockTime(r.time)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
