import type { Files } from "../types";

interface Props {
  files: Files;
}

export function FilesPanel({ files }: Props) {
  const refusals = files.refusals ?? [];
  const busiest = files.busiest ?? [];
  if (refusals.length === 0 && files.changed === 0) return null;

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Files</h2>
        <span className="panel-count">
          {files.changed} changed
          {files.partial && <span title="recording stopped short of every change"> (partial)</span>}
          {refusals.length > 0 && (
            <span className="panel-count-bad">
              {" "}
              · {refusals.length} path{refusals.length === 1 ? "" : "s"} refused
            </span>
          )}
        </span>
      </div>

      {refusals.length > 0 && (
        <ul className="dest-list">
          {refusals.map((r) => (
            <li key={r.path} className="dest dest-blocked">
              <div className="dest-row">
                <span className="dest-badge badge-deny">refused {r.count}</span>
                <span className="dest-host mono" title={r.path}>
                  {r.path}
                </span>
                <span className="dest-tag">{r.operations.join(", ")}</span>
              </div>
              {r.reasons?.map((reason) => (
                <p className="dest-detail" key={reason}>
                  {reason}
                </p>
              ))}
            </li>
          ))}
        </ul>
      )}

      {busiest.length > 0 && (
        <>
          <h3 className="subhead">Where the changes went</h3>
          <ul className="program-list">
            {busiest.map((d) => (
              <li key={d.path}>
                <span
                  className="program-bar"
                  style={{ width: `${(d.files / (busiest[0]?.files || 1)) * 100}%` }}
                  aria-hidden="true"
                />
                <span className="program-runs">{d.files}</span>
                <span className="program-path mono" title={d.path}>
                  {d.path}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
