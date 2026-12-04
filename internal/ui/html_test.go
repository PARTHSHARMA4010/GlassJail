package ui

import (
	"bytes"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
)

// TestBuiltDashboardMakesASelfContainedReport checks the real built files,
// not a stand-in: the shareable report must carry the dashboard's script,
// styles, and data with nothing left to fetch.
func TestBuiltDashboardMakesASelfContainedReport(t *testing.T) {
	assets := Assets()
	if assets == nil {
		t.Fatal("no dashboard files are embedded")
	}
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(index, []byte("/*GLASSJAIL_DATA*/null")) {
		t.Skip("the dashboard has not been built yet (run 'make web')")
	}

	store, id := seedStore(t)
	sess, err := store.Find(id)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := report.Load(store, sess)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := report.WriteHTML(&out, assets, Page{Summary: summary, Version: "test"}); err != nil {
		t.Fatal(err)
	}
	html := out.String()

	// Nothing may be fetched when the file is opened. The check looks for
	// tags, not raw text: the bundled dashboard code itself contains
	// strings like `rel="stylesheet"`.
	for name, pattern := range map[string]*regexp.Regexp{
		"a stylesheet link":  regexp.MustCompile(`(?i)<link[^>]*\brel="stylesheet"`),
		"an external script": regexp.MustCompile(`(?i)<script[^>]*\bsrc=`),
	} {
		if loc := pattern.FindString(html); loc != "" {
			t.Errorf("the report still fetches something (%s): %q", name, loc)
		}
	}
	for _, want := range []string{
		"<style>",    // styles inlined
		"api.test",   // the session's data inlined
		id,           // the session ID
		"createRoot", // the dashboard's own code
	} {
		if !strings.Contains(html, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if n := len(html); n < 50_000 {
		t.Errorf("the report is only %d bytes; the dashboard code looks missing", n)
	}
}
