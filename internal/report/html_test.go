package report

import (
	"bytes"
	"strings"
	"testing"
	"testing/fstest"
)

func testAssets() fstest.MapFS {
	return fstest.MapFS{
		// Vite writes relative references ("./assets/…"); absolute ones
		// must work too.
		"index.html": {Data: []byte(`<!doctype html><html><head>` +
			`<link rel="stylesheet" crossorigin href="./assets/app.css">` +
			`<link rel="stylesheet" href="https://cdn.example.com/other.css">` +
			`</head><body><div id="root"></div>` +
			`<script>const DATA = ` + dataMarker + `;</script>` +
			`<script type="module" crossorigin src="/assets/app.js"></script>` +
			`</body></html>`)},
		"assets/app.js":  {Data: []byte("console.log('dashboard');")},
		"assets/app.css": {Data: []byte("body{margin:0}")},
	}
}

func TestWriteHTMLIsSelfContained(t *testing.T) {
	var b bytes.Buffer
	page := map[string]any{"session": map[string]string{"id": "20261204-180000-aaaa"}}
	if err := WriteHTML(&b, testAssets(), page); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	for _, want := range []string{
		"console.log('dashboard');",                 // the script is inlined
		"<style>body{margin:0}</style>",             // the stylesheet is inlined
		`{"session":{"id":"20261204-180000-aaaa"}}`, // the data is inlined
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out, `src="/assets/app.js"`) || strings.Contains(out, `href="./assets/app.css"`) {
		t.Error("the page still refers to local files")
	}
	if !strings.Contains(out, "https://cdn.example.com/other.css") {
		t.Error("a reference to another server was removed")
	}
	if strings.Contains(out, dataMarker) {
		t.Error("the data placeholder is still present")
	}
}

func TestWriteHTMLEscapesDataForAScriptBlock(t *testing.T) {
	var b bytes.Buffer
	page := map[string]string{
		"command":   `sh -c "</script><script>alert(1)</script>"`,
		"separator": "line separator",
	}
	if err := WriteHTML(&b, testAssets(), page); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "</script><script>alert(1)") {
		t.Errorf("session data closed the script block:\n%s", out)
	}
	if !strings.Contains(out, `</script`) {
		t.Errorf("'<' in session data was not escaped:\n%s", out)
	}
	if strings.Contains(out, "line separator") {
		t.Error("a Unicode line separator was left unescaped")
	}
}

func TestWriteHTMLErrors(t *testing.T) {
	if err := WriteHTML(&bytes.Buffer{}, fstest.MapFS{}, nil); err == nil {
		t.Error("missing index.html: want error")
	}
	noMarker := fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}
	if err := WriteHTML(&bytes.Buffer{}, noMarker, nil); err == nil {
		t.Error("missing data placeholder: want error")
	}
	missingScript := fstest.MapFS{"index.html": {Data: []byte(
		`<script>` + dataMarker + `</script><script src="/assets/gone.js"></script>`)}}
	if err := WriteHTML(&bytes.Buffer{}, missingScript, nil); err == nil {
		t.Error("missing script file: want error")
	}
	if err := WriteHTML(&bytes.Buffer{}, testAssets(), func() {}); err == nil {
		t.Error("unencodable data: want error")
	}
}
