package record

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordAndReadBack(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "sessions")}
	rec, err := s.Start(Session{Argv: []string{"go", "build"}, Dir: "/work", Walls: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := rec.Record(map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
	}

	// While running, the session is listed but unfinished.
	running, err := s.Find("last")
	if err != nil || running.Finished() || running.Duration() != 0 {
		t.Fatalf("running session = %+v, %v", running, err)
	}

	final, err := rec.Finish(3)
	if err != nil {
		t.Fatal(err)
	}
	if !final.Finished() || *final.ExitCode != 3 || final.Events != 3 {
		t.Errorf("final session = %+v", final)
	}

	got, err := s.Find(rec.ID())
	if err != nil || got.Events != 3 || *got.ExitCode != 3 || strings.Join(got.Argv, " ") != "go build" {
		t.Fatalf("Find = %+v, %v", got, err)
	}
	var lines []string
	if err := s.Events(rec.ID(), func(l []byte) error { lines = append(lines, string(l)); return nil }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(lines, "|") != `{"n":0}|{"n":1}|{"n":2}` {
		t.Errorf("events = %q", lines)
	}

	for _, name := range []string{"", rec.ID(), filepath.Join(rec.ID(), eventsFile), filepath.Join(rec.ID(), sessionFile)} {
		info, err := os.Stat(filepath.Join(s.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if info.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %o, want %o", name, info.Mode().Perm(), want)
		}
	}
}

func TestListAndFind(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	base := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	ids := []string{"20261204-180000-aaaa", "20261204-180500-bbbb", "20261204-180501-bbcc"}
	for i, id := range ids {
		rec, err := s.Start(Session{ID: id, Started: base.Add(time.Duration(i) * time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		rec.Finish(0)
	}
	// Foreign entries in the directory are ignored.
	os.Mkdir(filepath.Join(s.Dir, "not-a-session"), 0o700)
	os.Mkdir(filepath.Join(s.Dir, "20261204-190000-dddd"), 0o700) // no session.json

	all, err := s.List()
	if err != nil || len(all) != 3 || all[0].ID != ids[2] || all[2].ID != ids[0] {
		t.Fatalf("List = %+v, %v", all, err)
	}
	for ref, want := range map[string]string{
		"last":                 ids[2],
		"":                     ids[2],
		"20261204-180000":      ids[0],
		"20261204-180501-bbcc": ids[2],
	} {
		if got, err := s.Find(ref); err != nil || got.ID != want {
			t.Errorf("Find(%q) = %v, %v; want %s", ref, got, err, want)
		}
	}
	for _, ref := range []string{"20261204-1805", "2025", "../x"} {
		if _, err := s.Find(ref); err == nil {
			t.Errorf("Find(%q): want error", ref)
		}
	}
	if err := s.Events("../../etc", func([]byte) error { return nil }); err == nil {
		t.Error("Events with a path-like ID: want error")
	}
}

func TestSameSecondSessionsOrderByStartTime(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	base := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	// The later session gets the alphabetically smaller ID.
	for _, sess := range []Session{
		{ID: "20261204-180000-ffff", Started: base.Add(10 * time.Millisecond)},
		{ID: "20261204-180000-0000", Started: base.Add(20 * time.Millisecond)},
	} {
		if _, err := s.Start(sess); err != nil {
			t.Fatal(err)
		}
	}
	last, err := s.Find("last")
	if err != nil || last.ID != "20261204-180000-0000" {
		t.Errorf("last = %v, %v; want the session that started later", last, err)
	}
}

func TestEmptyStore(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "missing")}
	if all, err := s.List(); err != nil || len(all) != 0 {
		t.Errorf("List = %v, %v", all, err)
	}
	if _, err := s.Find("last"); err == nil {
		t.Error("Find on an empty store: want error")
	}
}

func TestStartRejectsBadAndDuplicateIDs(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if _, err := s.Start(Session{ID: "../escape"}); err == nil {
		t.Error("invalid ID: want error")
	}
	id := "20261204-180000-aaaa"
	if _, err := s.Start(Session{ID: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(Session{ID: id}); err == nil {
		t.Error("duplicate ID: want error")
	}
}
