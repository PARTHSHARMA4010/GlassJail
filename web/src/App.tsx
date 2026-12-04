import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchPage, fetchSessions, inlinedPage, isStatic, sendAnswer, streamURL } from "./api";
import type { ApprovalRequest, Page, Scope, Session, Update } from "./types";
import { Approvals } from "./panels/Approvals";
import { FilesPanel } from "./panels/FilesPanel";
import { Header } from "./panels/Header";
import { Intent } from "./panels/Intent";
import { Network } from "./panels/Network";
import { Processes } from "./panels/Processes";
import { Timeline } from "./panels/Timeline";

/** How long to wait after a live event before refreshing the aggregates.
 *  The server does the grouping, so the page always agrees with it. */
const REFRESH_DELAY_MS = 400;

export function App() {
  const [page, setPage] = useState<Page | null>(inlinedPage);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selected, setSelected] = useState<string | undefined>(undefined);
  const [pending, setPending] = useState<ApprovalRequest[]>(inlinedPage?.pending ?? []);
  const [notes, setNotes] = useState<string[]>([]);
  const [ended, setEnded] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (id?: string) => {
      try {
        const next = await fetchPage(id);
        setPage(next);
        setPending(next.pending ?? []);
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [],
  );

  // Initial load, and whenever another session is chosen.
  useEffect(() => {
    if (isStatic) return;
    void load(selected);
  }, [load, selected]);

  useEffect(() => {
    if (isStatic) return;
    fetchSessions()
      .then((list) => {
        setSessions(list.sessions);
        setSelected((current) => current ?? list.current);
      })
      .catch(() => {
        /* the session list is optional */
      });
  }, []);

  const live = page?.live === true && !ended;
  const viewingCurrent = selected === undefined || selected === page?.summary.session.id;

  // The live stream: prompts appear at once, and the grouped panels refresh
  // shortly after any activity.
  const refreshTimer = useRef<number | null>(null);
  useEffect(() => {
    if (isStatic || !page?.live || !viewingCurrent) return;
    const source = new EventSource(streamURL());
    const scheduleRefresh = () => {
      if (refreshTimer.current !== null) return;
      refreshTimer.current = window.setTimeout(() => {
        refreshTimer.current = null;
        void load(selected);
      }, REFRESH_DELAY_MS);
    };
    const onUpdate = (raw: MessageEvent<string>) => {
      let update: Update;
      try {
        update = JSON.parse(raw.data) as Update;
      } catch {
        return;
      }
      switch (update.kind) {
        case "request":
          if (update.request) {
            const request = update.request;
            setPending((queue) =>
              queue.some((r) => r.id === request.id) ? queue : [...queue, request],
            );
          }
          break;
        case "resolved":
          setPending((queue) => queue.filter((r) => r.id !== update.id));
          scheduleRefresh();
          break;
        case "event":
          scheduleRefresh();
          break;
        case "note":
          if (update.text) setNotes((all) => [...all, update.text as string]);
          break;
        case "ended":
          setEnded(true);
          source.close();
          void load(selected);
          break;
      }
    };
    for (const kind of ["request", "resolved", "event", "note", "ended"]) {
      source.addEventListener(kind, onUpdate as EventListener);
    }
    source.onerror = () => {
      // The stream drops when the session ends; a reload shows the final state.
      source.close();
      void load(selected);
    };
    return () => {
      source.close();
      if (refreshTimer.current !== null) {
        window.clearTimeout(refreshTimer.current);
        refreshTimer.current = null;
      }
    };
  }, [load, page?.live, selected, viewingCurrent]);

  const answer = useCallback(async (id: number, allow: boolean, scope: Scope) => {
    setPending((queue) => queue.filter((r) => r.id !== id));
    try {
      await sendAnswer(id, allow, scope);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const dismissNote = useCallback((index: number) => {
    setNotes((all) => all.filter((_, i) => i !== index));
  }, []);

  const summary = page?.summary;
  const visiblePending = useMemo(() => (live ? pending : []), [live, pending]);

  if (!summary) {
    return (
      <main className="shell">
        <div className="placeholder">{error ?? "Loading the session…"}</div>
      </main>
    );
  }

  return (
    <main className="shell">
      <Header
        summary={summary}
        live={live}
        sessions={sessions}
        selected={selected ?? summary.session.id}
        onSelect={setSelected}
        isStatic={isStatic}
      />

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}
      {notes.map((note, i) => (
        <div className="banner banner-note" key={`${i}-${note}`} role="status">
          {note}
          <button type="button" className="banner-close" onClick={() => dismissNote(i)} aria-label="Dismiss">
            ×
          </button>
        </div>
      ))}

      {visiblePending.length > 0 && <Approvals requests={visiblePending} onAnswer={answer} />}

      {summary.intent?.announced && <Intent intent={summary.intent} />}

      <div className="panels">
        <Network
          destinations={summary.destinations}
          sockets={summary.local_sockets ?? []}
          session={summary.session}
          waiting={visiblePending.length}
        />
        <Processes tree={summary.tree} programs={summary.programs} runs={summary.runs} lookups={summary.path_lookups} />
        {summary.files && <FilesPanel files={summary.files} />}
      </div>
      <Timeline events={summary.timeline} startedISO={summary.session.started} />
    </main>
  );
}
