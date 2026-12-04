import { useMemo, useState } from "react";
import type { ExecEvent } from "../types";
import { offset, programLabel } from "../format";

interface Props {
  events: ExecEvent[];
  startedISO: string;
}

const PAGE = 40;

export function Timeline({ events, startedISO }: Props) {
  const [filter, setFilter] = useState("");
  const [limit, setLimit] = useState(PAGE);

  const matching = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return events;
    return events.filter((e) => programLabel(e).toLowerCase().includes(needle));
  }, [events, filter]);

  const shown = matching.slice(0, limit);

  return (
    <section className="panel panel-wide">
      <div className="panel-head">
        <h2>Timeline</h2>
        <span className="panel-count">
          {matching.length} of {events.length} program start{events.length === 1 ? "" : "s"}
        </span>
        {events.length > 0 && (
          <input
            className="filter"
            type="search"
            placeholder="Filter…"
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
              setLimit(PAGE);
            }}
            aria-label="Filter the timeline"
          />
        )}
      </div>

      {events.length === 0 ? (
        <p className="empty">No programs were started.</p>
      ) : (
        <>
          <ol className="timeline">
            {shown.map((e, i) => (
              <li key={`${e.pid}-${e.time}-${i}`}>
                <span className="timeline-at mono">{offset(e.time, startedISO)}</span>
                <span className="timeline-pid">{e.pid}</span>
                <span className="timeline-cmd mono" title={e.cwd ? `${programLabel(e)}\nin ${e.cwd}` : programLabel(e)}>
                  {programLabel(e)}
                </span>
              </li>
            ))}
          </ol>
          {matching.length > shown.length && (
            <button type="button" className="more" onClick={() => setLimit((n) => n + PAGE)}>
              Show {Math.min(PAGE, matching.length - shown.length)} more
            </button>
          )}
        </>
      )}
    </section>
  );
}
