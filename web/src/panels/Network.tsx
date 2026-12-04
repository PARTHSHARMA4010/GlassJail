import type { Destination, LocalSocket, Session } from "../types";
import { bytes, destination } from "../format";

interface Props {
  destinations: Destination[];
  sockets: LocalSocket[];
  session: Session;
  waiting: number;
}

export function Network({ destinations, sockets, session, waiting }: Props) {
  const blocked = destinations.filter((d) => d.denied > 0).length;

  let emptyMessage: string;
  if (!session.network_proxy) {
    emptyMessage =
      "This session did not route traffic through the proxy, so connections were not recorded. Use a policy with a network.proxy section to see them.";
  } else if (waiting > 0) {
    emptyMessage = `${waiting} connection${waiting === 1 ? "" : "s"} waiting for your approval.`;
  } else {
    emptyMessage = "No connections yet.";
  }

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Network</h2>
        <span className="panel-count">
          {destinations.length} destination{destinations.length === 1 ? "" : "s"}
          {blocked > 0 && <span className="panel-count-bad"> · {blocked} blocked</span>}
          {waiting > 0 && <span> · {waiting} waiting</span>}
        </span>
      </div>

      {destinations.length === 0 ? (
        <p className="empty">{emptyMessage}</p>
      ) : (
        <ul className="dest-list">
          {destinations.map((d) => {
            const isBlocked = d.denied > 0;
            return (
              <li key={`${d.host}:${d.port}`} className={isBlocked ? "dest dest-blocked" : "dest"}>
                <div className="dest-row">
                  <span className={`dest-badge ${isBlocked ? "badge-deny" : "badge-allow"}`}>
                    {isBlocked ? `blocked ${d.denied}` : `allowed ${d.allowed}`}
                  </span>
                  <span className="dest-host mono" title={destination(d.host, d.port)}>
                    {destination(d.host, d.port)}
                  </span>
                  {d.direct && (
                    <span className="dest-tag" title="the process opened this itself, not through the proxy">
                      direct
                    </span>
                  )}
                  {d.sent + d.received > 0 && (
                    <span className="dest-traffic" title="sent / received">
                      ↑{bytes(d.sent)} ↓{bytes(d.received)}
                    </span>
                  )}
                </div>
                {isBlocked && d.allowed > 0 && (
                  <p className="dest-detail">also allowed {d.allowed} time{d.allowed === 1 ? "" : "s"}</p>
                )}
                {d.reasons?.map((reason) => (
                  <p className="dest-detail" key={reason}>
                    {reason}
                  </p>
                ))}
                {d.programs && d.programs.length > 0 && (
                  <p className="dest-detail dest-prog mono" title={d.programs.join("\n")}>
                    {d.programs[0]}
                    {d.programs.length > 1 && ` +${d.programs.length - 1} more`}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}

      {sockets.length > 0 && (
        <>
          <h3 className="subhead">Sockets on this machine</h3>
          <ul className="dest-list">
            {sockets.map((s) => {
              const isBlocked = s.denied > 0;
              return (
                <li key={s.path} className={isBlocked ? "dest dest-blocked" : "dest"}>
                  <div className="dest-row">
                    <span className={`dest-badge ${isBlocked ? "badge-deny" : "badge-allow"}`}>
                      {isBlocked ? `blocked ${s.denied}` : `allowed ${s.allowed}`}
                    </span>
                    <span className="dest-host mono" title={s.path}>
                      {s.abstract ? `@${s.path}` : s.path}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}
