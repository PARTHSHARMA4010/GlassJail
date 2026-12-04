import type { Intent as IntentData } from "../types";

interface Props {
  intent: IntentData;
}

/**
 * What the agent said it was doing, beside what was recorded. The number
 * that matters is the activity during no announced call: the agent did
 * something it never mentioned.
 */
export function Intent({ intent }: Props) {
  const calls = intent.calls ?? [];
  if (!intent.announced) return null;

  return (
    <section className="panel panel-wide">
      <div className="panel-head">
        <h2>Tool calls</h2>
        <span className="panel-count">
          {calls.length} announced
          {intent.unannounced > 0 && (
            <span className="panel-count-bad">
              {" "}
              · {intent.unannounced} action{intent.unannounced === 1 ? "" : "s"} during none of them
            </span>
          )}
        </span>
      </div>

      <ol className="calls">
        {calls.map((c) => {
          const parts: string[] = [];
          if (c.programs > 0) parts.push(`${c.programs} program${c.programs === 1 ? "" : "s"}`);
          if (c.network > 0) parts.push(`${c.network} connection${c.network === 1 ? "" : "s"}`);
          if (c.files > 0) parts.push(`${c.files} file change${c.files === 1 ? "" : "s"}`);
          return (
            <li key={c.seq} className={c.refusals > 0 ? "call call-refused" : "call"}>
              <div className="call-row">
                <span className="call-seq">#{c.seq}</span>
                <span className="call-tool">{c.tool}</span>
                {c.detail && (
                  <span className="call-detail mono" title={c.detail}>
                    {c.detail}
                  </span>
                )}
                {c.refusals > 0 && <span className="dest-badge badge-deny">{c.refusals} refused</span>}
              </div>
              <p className="call-did">
                {parts.length > 0 ? parts.join(", ") : "nothing recorded"}
                {c.destinations && c.destinations.length > 0 && (
                  <span className="call-dests mono"> · {c.destinations.join(", ")}</span>
                )}
              </p>
            </li>
          );
        })}
      </ol>

      {intent.unannounced > 0 && (
        <p className="empty">
          {intent.unannounced} action{intent.unannounced === 1 ? "" : "s"} happened during no announced
          tool call
          {(intent.unannounced_network > 0 || intent.unannounced_files > 0) && (
            <>
              {" ("}
              {[
                intent.unannounced_network > 0 && `${intent.unannounced_network} connections`,
                intent.unannounced_files > 0 && `${intent.unannounced_files} file changes`,
              ]
                .filter(Boolean)
                .join(", ")}
              {")"}
            </>
          )}
          . Some of that is normal: a session starts before the first call and ends after the last.
        </p>
      )}
    </section>
  );
}
