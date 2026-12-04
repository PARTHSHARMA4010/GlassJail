package intent

import (
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func TestTrackerSpans(t *testing.T) {
	tr := NewTracker()
	if tr.Current() != nil || tr.Announced() {
		t.Fatal("a new tracker should have nothing open and nothing announced")
	}

	first, err := tr.Apply(Announcement{Phase: PhaseStart, Tool: "Read", Detail: "main.go"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if first.Seq != 1 || first.Label() != "Read main.go" {
		t.Errorf("first call = %+v", first)
	}
	if got := tr.Current(); got == nil || got.Seq != 1 {
		t.Errorf("current = %+v, want the open call", got)
	}

	// A second call started inside the first: the inner one is current.
	if _, err := tr.Apply(Announcement{Phase: PhaseStart, Tool: "Bash", Detail: "npm test"}, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := tr.Current(); got.Seq != 2 {
		t.Errorf("current = %+v, want the inner call", got)
	}
	// Ending it returns to the outer one.
	if _, err := tr.Apply(Announcement{Phase: PhaseEnd}, t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := tr.Current(); got.Seq != 1 {
		t.Errorf("current = %+v, want the outer call again", got)
	}
	if _, err := tr.Apply(Announcement{Phase: PhaseEnd}, t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if tr.Current() != nil {
		t.Error("nothing should be open once both have ended")
	}

	if open := tr.Open(); len(open) != 0 {
		t.Errorf("open = %+v, want nothing open", open)
	}
}

func TestTrackerPairsByID(t *testing.T) {
	tr := NewTracker()
	tr.Apply(Announcement{Phase: PhaseStart, ID: "a", Tool: "Read"}, t0)
	tr.Apply(Announcement{Phase: PhaseStart, ID: "b", Tool: "Bash"}, t0)
	// Ending the outer one by name leaves the inner one open.
	call, err := tr.Apply(Announcement{Phase: PhaseEnd, ID: "a"}, t0.Add(time.Second))
	if err != nil || call == nil || call.Tool != "Read" {
		t.Fatalf("ending by name = %+v, %v", call, err)
	}
	if got := tr.Current(); got == nil || got.Tool != "Bash" {
		t.Errorf("current = %+v, want the call that is still open", got)
	}
	// An end for something never started is reported as no call.
	if call, _ := tr.Apply(Announcement{Phase: PhaseEnd, ID: "nope"}, t0); call != nil {
		t.Errorf("ending an unknown call = %+v, want nothing", call)
	}
}

func TestTrackerBoundsOpenCalls(t *testing.T) {
	tr := NewTracker()
	for i := range maxOpen * 3 {
		if _, err := tr.Apply(Announcement{Phase: PhaseStart, Tool: "Tool"}, t0.Add(time.Duration(i))); err != nil {
			t.Fatal(err)
		}
	}
	// A command that only ever announces starts must not grow the
	// supervisor's memory; every announcement is in the session record
	// regardless, which is where reports read them from.
	if open := len(tr.Open()); open > maxOpen {
		t.Errorf("%d calls left open, more than the %d bound", open, maxOpen)
	}
	if !tr.Announced() {
		t.Error("Announced() = false after announcing")
	}
}

func TestAnnouncementValidation(t *testing.T) {
	long := strings.Repeat("x", 5000)
	for name, a := range map[string]Announcement{
		"no phase":           {Tool: "Read"},
		"unknown phase":      {Phase: "middle", Tool: "Read"},
		"start with no tool": {Phase: PhaseStart},
		"tool too long":      {Phase: PhaseStart, Tool: long},
		"detail too long":    {Phase: PhaseStart, Tool: "Read", Detail: long},
	} {
		if err := a.Validate(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if err := (Announcement{Phase: PhaseEnd}).Validate(); err != nil {
		t.Errorf("an end needs no tool name: %v", err)
	}
}

func TestParseRejectsNonsense(t *testing.T) {
	for _, body := range []string{"", "{", "[]", `{"phase":"start"}`, `{"phase":"nope"}`} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("Parse(%q): want an error", body)
		}
	}
	a, err := Parse([]byte(`{"phase":"start","tool":"Bash","detail":"ls","id":"7"}`))
	if err != nil || a.Tool != "Bash" || a.ID != "7" {
		t.Errorf("Parse = %+v, %v", a, err)
	}
}

// The socket carries announcements from inside the sandbox to the session.
func TestListenerReceivesAnnouncements(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	l, err := Listen(dir, "20261205-100000-aaaa")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	tracker := NewTracker()
	events := make(chan Event, 8)
	go l.Serve(tracker, func(e Event) { events <- e })

	if err := Send(l.Path(), Announcement{Phase: PhaseStart, Tool: "Bash", Detail: "npm test"}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		if e.Phase != PhaseStart || e.Tool != "Bash" || e.Seq != 1 || e.Kind != KindTool {
			t.Errorf("event = %+v", e)
		}
		if !strings.Contains(e.String(), "start #1 Bash npm test") {
			t.Errorf("line = %q", e.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event arrived")
	}

	if err := Send(l.Path(), Announcement{Phase: PhaseEnd}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		if e.Phase != PhaseEnd || e.Seq != 1 {
			t.Errorf("end event = %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no end event arrived")
	}
	if tracker.Current() != nil {
		t.Error("the call should be closed")
	}

	// Nonsense from inside the sandbox is dropped, not acted on.
	conn, err := dialRaw(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("not json at all"))
	conn.Write([]byte(`{"phase":"end","id":"never started"}`))
	select {
	case e := <-events:
		t.Errorf("nonsense produced an event: %+v", e)
	case <-time.After(300 * time.Millisecond):
	}
	// Nothing was counted as a call: the next real one is still the second.
	call, err := tracker.Apply(Announcement{Phase: PhaseStart, Tool: "Read"}, time.Now())
	if err != nil || call.Seq != 2 {
		t.Errorf("next call = %+v, %v; want the second call", call, err)
	}

	// Sending to a socket that is gone fails rather than hanging.
	l.Close()
	if err := Send(l.Path(), Announcement{Phase: PhaseStart, Tool: "Read"}); err == nil {
		t.Error("sending to a closed session: want an error")
	}
}

func TestSendRejectsBadAnnouncements(t *testing.T) {
	if err := Send("/nonexistent", Announcement{Phase: "nope"}); err == nil {
		t.Error("an invalid announcement should be refused before any socket work")
	}
}

// Close waits for Serve to finish with what it is holding. A caller closes
// the socket before the record the events go to, so an announcement still
// in the socket buffer cannot arrive after that record is closed.
func TestCloseWaitsForServe(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := Listen(dir, "closewait")
	if err != nil {
		t.Fatal(err)
	}
	tracker := NewTracker()
	started := make(chan struct{})
	release := make(chan struct{})
	var handled atomic.Int32
	go func() {
		l.Serve(tracker, func(Event) {
			if handled.Add(1) == 1 {
				close(started)
				<-release // hold the event, as a slow recorder would
			}
		})
	}()
	if err := Send(l.Path(), Announcement{Phase: PhaseStart, Tool: "Read"}); err != nil {
		t.Fatal(err)
	}
	<-started

	closed := make(chan struct{})
	go func() { l.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while Serve was still handling an announcement")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after Serve finished")
	}
}

// Send returns only once the announcement has been applied. Without that
// promise, a program the agent starts immediately afterwards could be
// recorded before the call was open, and counted as activity during no
// call at all — which is the one number this whole feature exists to
// produce.
func TestSendWaitsUntilTheCallIsOpen(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := Listen(dir, "ack")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	tracker := NewTracker()
	// A slow recorder, so that returning early would be visible.
	go l.Serve(tracker, func(Event) { time.Sleep(200 * time.Millisecond) })

	start := time.Now()
	if err := Send(l.Path(), Announcement{Phase: PhaseStart, Tool: "Read", Detail: "main.go"}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 150*time.Millisecond {
		t.Errorf("Send returned after %v, before the announcement could have been applied", took)
	}
	if call := tracker.Current(); call == nil || call.Tool != "Read" {
		t.Errorf("current call = %+v, want the one just announced", call)
	}
}

// An announcement nobody is listening to must not hold the agent up for
// long, and must not fail it either: the session may have ended.
func TestSendDoesNotWaitForeverWithoutAListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := Listen(dir, "noserve") // created, never served
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	start := time.Now()
	if err := Send(l.Path(), Announcement{Phase: PhaseStart, Tool: "Read"}); err != nil {
		t.Errorf("Send = %v, want it to treat an unanswered announcement as sent", err)
	}
	if took := time.Since(start); took > 2*ackTimeout {
		t.Errorf("Send waited %v for an answer that was never coming", took)
	}
}
