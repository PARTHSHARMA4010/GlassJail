package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

// dataMarker is the placeholder the dashboard's index.html carries. The
// shareable report replaces it with the session's data, so the page needs
// no server and no network.
const dataMarker = "/*GLASSJAIL_DATA*/null"

var (
	scriptSrc = regexp.MustCompile(`<script[^>]*\ssrc="([^"]+)"[^>]*></script>`)
	styleHref = regexp.MustCompile(`<link[^>]*\srel="stylesheet"[^>]*\shref="([^"]+)"[^>]*>`)
)

// WriteHTML writes a single self-contained HTML file: the dashboard's own
// page with its script, styles, and the session's data inlined. assets is
// the built dashboard; page is what the dashboard would fetch from the API.
func WriteHTML(w io.Writer, assets fs.FS, page any) error {
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		return fmt.Errorf("report: the dashboard files are missing from this build (run 'make web'): %w", err)
	}
	html := string(index)
	if !strings.Contains(html, dataMarker) {
		return errors.New("report: the dashboard page has no data placeholder; rebuild it with 'make web'")
	}
	data, err := scriptJSON(page)
	if err != nil {
		return err
	}

	// Inline every local script and stylesheet.
	html, err = inline(html, assets, scriptSrc, func(body []byte) string {
		return "<script>" + string(body) + "</script>"
	})
	if err != nil {
		return err
	}
	html, err = inline(html, assets, styleHref, func(body []byte) string {
		return "<style>" + string(body) + "</style>"
	})
	if err != nil {
		return err
	}

	// The data goes in last, so its contents are never scanned for tags.
	html = strings.Replace(html, dataMarker, data, 1)
	_, err = io.WriteString(w, html)
	return err
}

// inline replaces each tag matching re with the file it refers to, wrapped
// by wrap. References to other servers are left alone.
func inline(html string, assets fs.FS, re *regexp.Regexp, wrap func([]byte) string) (string, error) {
	var failed error
	out := re.ReplaceAllStringFunc(html, func(tag string) string {
		ref := re.FindStringSubmatch(tag)[1]
		if strings.Contains(ref, "//") {
			return tag // not ours to inline
		}
		body, err := fs.ReadFile(assets, path.Clean("/" + ref)[1:])
		if err != nil {
			failed = fmt.Errorf("report: %w", err)
			return tag
		}
		return wrap(body)
	})
	return out, failed
}

// scriptJSON encodes v as JSON that is safe to place inside a <script>
// block. Go escapes <, >, and & as \u sequences; the two Unicode line
// separators are escaped here as well, for older browsers.
func scriptJSON(v any) (string, error) {
	data, err := json.Marshal(v) // escapes HTML characters by default
	if err != nil {
		return "", fmt.Errorf("report: %w", err)
	}
	s := string(data)
	s = strings.ReplaceAll(s, " ", ` `)
	s = strings.ReplaceAll(s, " ", ` `)
	return s, nil
}
