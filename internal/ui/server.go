package ui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
)

const (
	// tokenParam carries the token in the link `glassjail ui` prints.
	tokenParam = "t"
	// tokenCookie keeps it for the rest of the visit. A browser cannot add
	// a header to its requests for the page's own script, stylesheet, or
	// event stream, so the cookie is what authenticates those.
	tokenCookie = "glassjail_ui"
)

// Config configures a Server.
type Config struct {
	Store   *record.Store
	Session string // the session the dashboard opens
	Token   string // required on every request; NewToken makes one
	Live    *Live  // set for a running session
	// Assets is the built dashboard. Nil serves a message explaining that
	// the dashboard was not built into this binary.
	Assets fs.FS
}

// Server serves the dashboard over HTTP. Create it with New.
type Server struct {
	cfg Config
	mux *http.ServeMux
	csp string
}

// NewToken returns a random token for one run of the dashboard.
func NewToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// New creates the dashboard server.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg, mux: http.NewServeMux(), csp: contentPolicy(cfg.Assets)}
	s.mux.HandleFunc("GET /api/sessions", s.handleSessions)
	s.mux.HandleFunc("GET /api/session", s.handleSession)
	s.mux.HandleFunc("GET /api/stream", s.handleStream)
	s.mux.HandleFunc("POST /api/answer", s.handleAnswer)
	s.mux.HandleFunc("/", s.handleStatic)
	return s
}

// Listen opens a loopback-only listener. port 0 picks a free port.
func Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("ui: %w", err)
	}
	return ln, nil
}

// URL is the address to open in a browser, including the token.
func URL(ln net.Listener, token string) string {
	return fmt.Sprintf("http://%s/?%s=%s", ln.Addr(), tokenParam, url.QueryEscape(token))
}

// Serve runs the server on ln until it is closed.
func (s *Server) Serve(ln net.Listener) error {
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeHTTP checks every request before the handlers see it.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The dashboard is for this machine only. Requiring a loopback Host
	// stops a page on the internet from using a name that points here.
	if !loopbackHost(r.Host) {
		http.Error(w, "GlassJail: this dashboard is only reachable as 127.0.0.1 or localhost", http.StatusMisdirectedRequest)
		return
	}
	if r.Method == http.MethodPost && !sameOrigin(r) {
		http.Error(w, "GlassJail: request came from another page", http.StatusForbidden)
		return
	}
	if !s.authenticated(r) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "GlassJail: open the dashboard with the link printed by 'glassjail ui'", http.StatusUnauthorized)
		return
	}
	// The link carries the key once. Keep it in a cookie for the rest of
	// the visit, then send the browser to the same page without it, so the
	// key is not left in the address bar or the browser's history.
	if r.URL.Query().Get(tokenParam) != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     tokenCookie,
			Value:    s.cfg.Token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		if r.Method == http.MethodGet {
			clean := *r.URL
			query := clean.Query()
			query.Del(tokenParam)
			clean.RawQuery = query.Encode()
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, clean.RequestURI(), http.StatusSeeOther)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", s.csp)
	s.mux.ServeHTTP(w, r)
}

var inlineScript = regexp.MustCompile(`(?s)<script(?:\s[^>]*)?>(.*?)</script>`)

// contentPolicy builds the page's content-security policy: the dashboard
// loads nothing from anywhere else and is never framed. The page carries
// one small inline script (the placeholder for a saved report's data), so
// its digest is listed rather than allowing inline scripts in general.
func contentPolicy(assets fs.FS) string {
	script := "'self'"
	if assets != nil {
		if index, err := fs.ReadFile(assets, "index.html"); err == nil {
			for _, m := range inlineScript.FindAllSubmatch(index, -1) {
				if len(m[1]) == 0 {
					continue // a <script src=...> tag, already covered by 'self'
				}
				sum := sha256.Sum256(m[1])
				script += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			}
		}
	}
	return "default-src 'none'; script-src " + script +
		"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'" +
		"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
}

// authenticated accepts the token from the link's query string, the cookie
// set from it, or an Authorization header.
func (s *Server) authenticated(r *http.Request) bool {
	if s.cfg.Token == "" {
		return false // fail closed: a server without a token serves nobody
	}
	candidates := []string{
		r.URL.Query().Get(tokenParam),
		strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
	}
	if cookie, err := r.Cookie(tokenCookie); err == nil {
		candidates = append(candidates, cookie.Value)
	}
	for _, given := range candidates {
		if given != "" && subtle.ConstantTimeCompare([]byte(given), []byte(s.cfg.Token)) == 1 {
			return true
		}
	}
	return false
}

func loopbackHost(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	name = strings.Trim(name, "[]")
	if name == "localhost" {
		return true
	}
	ip := net.ParseIP(name)
	return ip != nil && ip.IsLoopback()
}

// sameOrigin reports whether a state-changing request came from the
// dashboard itself.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // no Origin: not a browser page
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	all, err := s.cfg.Store.List()
	if err != nil {
		http.Error(w, "GlassJail: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if all == nil {
		all = []record.Session{}
	}
	writeJSON(w, map[string]any{"sessions": all, "current": s.cfg.Session})
}

// Page is everything the dashboard needs to render a session. The same
// shape is inlined into the shareable HTML report.
type Page struct {
	Summary *report.Summary   `json:"summary"`
	Live    bool              `json:"live"`
	Pending []approve.Request `json:"pending,omitempty"`
	Version string            `json:"version,omitempty"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		id = s.cfg.Session
	}
	sess, err := s.cfg.Store.Find(id)
	if err != nil {
		http.Error(w, "GlassJail: "+err.Error(), http.StatusNotFound)
		return
	}
	summary, err := report.Load(s.cfg.Store, sess)
	if err != nil {
		http.Error(w, "GlassJail: "+err.Error(), http.StatusInternalServerError)
		return
	}
	page := Page{Summary: summary}
	if s.cfg.Live != nil && sess.ID == s.cfg.Session && !s.cfg.Live.Ended() {
		page.Live, page.Pending = true, s.cfg.Live.Pending()
	}
	writeJSON(w, page)
}

// handleStream sends updates for the live session as server-sent events.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "GlassJail: streaming is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	if s.cfg.Live == nil {
		fmt.Fprintf(w, "event: %s\ndata: {}\n\n", UpdateEnded)
		flusher.Flush()
		return
	}
	updates, unsubscribe := s.cfg.Live.Subscribe()
	defer unsubscribe()

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()
	for {
		select {
		case u, ok := <-updates:
			if !ok {
				return
			}
			body, err := json.Marshal(u)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", u.Kind, body); err != nil {
				return
			}
			flusher.Flush()
			if u.Kind == UpdateEnded {
				return
			}
		case <-keepAlive.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleAnswer(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Live == nil || s.cfg.Live.Ended() {
		http.Error(w, "GlassJail: this session is not waiting for answers", http.StatusConflict)
		return
	}
	var body struct {
		ID    uint64        `json:"id"`
		Allow bool          `json:"allow"`
		Scope approve.Scope `json:"scope"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "GlassJail: "+err.Error(), http.StatusBadRequest)
		return
	}
	switch body.Scope {
	case approve.ScopeOnce, approve.ScopeSession, approve.ScopeAlways:
	default:
		http.Error(w, "GlassJail: scope must be once, session, or always", http.StatusBadRequest)
		return
	}
	if err := s.cfg.Live.Answer(body.ID, body.Allow, body.Scope); err != nil {
		http.Error(w, "GlassJail: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// contentTypes keeps the dashboard's files correctly typed without relying
// on the machine's MIME database, which varies between systems.
var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".ico":   "image/x-icon",
	".png":   "image/png",
	".woff2": "font/woff2",
}

// handleStatic serves the built dashboard, falling back to index.html so
// in-page navigation works.
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Assets == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "This build has no dashboard files. Build them with 'make web', or use 'glassjail report'.")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if _, err := fs.Stat(s.cfg.Assets, name); err != nil {
		name = "index.html"
	}
	if ct, ok := contentTypes[strings.ToLower(path.Ext(name))]; ok {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeFileFS(w, r, s.cfg.Assets, name)
}
