//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

const e2eHelperEnv = "GLASSJAIL_E2E_HELPER"

// The test binary doubles as the confined command: with e2eHelperEnv set it
// probes the network from inside the walls and writes what it saw to a file.
func TestMain(m *testing.M) {
	sandbox.MaybeLaunch()
	if os.Getenv(e2eHelperEnv) != "" {
		os.Exit(e2eHelper())
	}
	// A test may use this binary as the glassjail command, the way a
	// scripted agent announces its tool calls. Without this the test suite
	// would run again inside the sandbox instead.
	if len(os.Args) > 1 && os.Args[1] == "tool-call" {
		os.Exit(toolCallCmd(os.Stdout, os.Args[2:]))
	}
	// And a test may run it as 'glassjail run', in a process of its own.
	if len(os.Args) > 1 && os.Args[1] == "run" {
		os.Exit(runCmd(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func e2eHelper() int {
	results, err := os.Create(os.Getenv("GJ_RESULTS"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper:", err)
		return 1
	}
	defer results.Close()
	note := func(key, value string) { fmt.Fprintf(results, "%s=%s\n", key, value) }

	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxy.Host == "" {
		note("proxy_env", "missing")
		return 1
	}
	// connect asks the proxy for a tunnel and returns the status code. The
	// proxy needs no credential: it serves the sandboxed command by
	// identifying it.
	connect := func(dest string) (int, net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", proxy.Host)
		if err != nil {
			return 0, nil, nil
		}
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dest, dest)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			c.Close()
			return 0, nil, nil
		}
		return resp.StatusCode, c, br
	}

	target := os.Getenv("GJ_TARGET")
	status, c, br := connect(target)
	note("allowed_status", fmt.Sprint(status))
	if c != nil && status == 200 {
		fmt.Fprint(c, "ping\n")
		line, _ := br.ReadString('\n')
		note("echo", strings.TrimSpace(line))
	}
	if c != nil {
		c.Close()
	}
	for key, dest := range map[string]string{"denied_status": "blocked.test:443", "unlisted_status": "other.test:443"} {
		status, c, _ := connect(dest)
		note(key, fmt.Sprint(status))
		if c != nil {
			c.Close()
		}
	}
	// Going around the proxy must fail in the kernel.
	switch d, err := net.DialTimeout("tcp", target, 3*time.Second); {
	case err == nil:
		d.Close()
		note("direct", "connected")
	case errors.Is(err, syscall.EACCES):
		note("direct", "denied")
	default:
		note("direct", "error: "+err.Error())
	}
	note("secret", os.Getenv("GJ_SECRET"))
	return 0
}

func TestEndToEndNetworkThroughProxy(t *testing.T) {
	features := kernel.Probe()
	kerneltest.Require(t, features.SeccompNotif, "seccomp user-notify")
	kerneltest.Require(t, features.LandlockABI >= minProxyABI, "Landlock ABI 4 (TCP rules)")

	// The destination: a local echo server, reachable only through the proxy.
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	target := upstream.Addr().String()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("GJ_SECRET", "must-not-reach-the-command")
	project, resultsDir := t.TempDir(), t.TempDir()
	resultsFile := filepath.Join(resultsDir, "results.txt")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	pol := policy.Policy{
		Version: 1,
		Filesystem: policy.Filesystem{
			Read:    []string{"/etc", "/proc", "/sys"},
			Write:   []string{resultsDir},
			Execute: []string{"/usr", "/bin", "/lib", "/lib64", filepath.Dir(exe)},
		},
		Network: &policy.Network{
			Connect: []uint16{}, Bind: []uint16{},
			Proxy: &policy.Proxy{Allow: []string{"127.0.0.1:*"}, Deny: []string{"blocked.test"}, Default: "deny", AllowPrivate: true},
		},
		Env: policy.Env{
			Pass: []string{"PATH"},
			Set: map[string]string{
				e2eHelperEnv: "1", "GJ_TARGET": target, "GJ_RESULTS": resultsFile,
				"GORACE": "atexit_sleep_ms=0", // the race detector otherwise sleeps at exit
			},
		},
	}
	data, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, policy.FileName)
	if err := os.WriteFile(policyPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	trust, err := policy.DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := policy.Canonical(policyPath)
	if err := trust.Trust(canon, data); err != nil {
		t.Fatal(err)
	}

	if code := runCmd([]string{"-policy", policyPath, "-project", project, "-q", "--", exe}); code != 0 {
		t.Fatalf("run exited with %d", code)
	}

	raw, err := os.ReadFile(resultsFile)
	if err != nil {
		t.Fatalf("the confined command left no results: %v", err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		k, v, _ := strings.Cut(line, "=")
		got[k] = v
	}
	want := map[string]string{
		"allowed_status":  "200",    // an allowed destination, through the proxy
		"echo":            "ping",   // and bytes really flow
		"denied_status":   "403",    // a deny rule
		"unlisted_status": "403",    // the default action
		"direct":          "denied", // going around the proxy is refused
		"secret":          "",       // environment scrubbed
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all results: %v)", k, got[k], v, got)
		}
	}

	// The session recording explains what happened.
	store, err := record.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := store.Find("last")
	if err != nil {
		t.Fatal(err)
	}
	if !sess.Network || !sess.Finished() {
		t.Errorf("session = %+v, want a finished session with the network proxy", sess)
	}
	if _, err := os.Stat(store.ControlPath(sess.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the control socket outlived the session: %v", err)
	}
	summary, err := report.Load(store, sess)
	if err != nil {
		t.Fatal(err)
	}
	dest := map[string]report.Destination{}
	for _, d := range summary.Destinations {
		name := net.JoinHostPort(d.Host, fmt.Sprint(d.Port))
		if d.Direct {
			name += " direct"
		}
		dest[name] = d
	}
	if d := dest[target]; d.Allowed < 1 || d.Sent < 5 || d.Received < 5 {
		t.Errorf("allowed destination %s = %+v, want a connection with traffic", target, d)
	}
	for _, blocked := range []string{"blocked.test:443", "other.test:443"} {
		if d := dest[blocked]; d.Denied != 1 || d.Allowed != 0 {
			t.Errorf("%s = %+v, want exactly one denial", blocked, d)
		}
	}
	// The connection that went around the proxy is in the report, so a
	// refusal is explained rather than just failing inside the command.
	if d := dest[target+" direct"]; d.Denied == 0 {
		t.Errorf("the direct connection to %s is not recorded as refused: %+v", target, d)
	}
}

// A watcher told that the session has ended finds it finished. The
// dashboard looks the session up again the moment it is told, and showed a
// session that had exited as incomplete while the farewell went out before
// the exit status was saved.
func TestWatchersHearOfTheEndOnceTheRecordIsFinal(t *testing.T) {
	features := kernel.Probe()
	kerneltest.Require(t, features.SeccompNotif, "seccomp user-notify")
	kerneltest.Require(t, features.LandlockABI >= minProxyABI, "Landlock ABI 4 (TCP rules)")

	home := privateHome(t)
	project, gate := filepath.Join(home, "project"), filepath.Join(home, "gate")
	for _, dir := range []string{project, gate} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pol := policy.Policy{
		Version: 1,
		Filesystem: policy.Filesystem{
			Read:    []string{"/etc", "/proc", "/sys", gate},
			Execute: []string{"/usr", "/bin", "/lib", "/lib64"},
		},
		Network: &policy.Network{
			Connect: []uint16{}, Bind: []uint16{},
			Proxy: &policy.Proxy{Default: "deny"},
		},
		Env: policy.Env{Pass: []string{"PATH"}},
	}
	data, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, policy.FileName)
	if err := os.WriteFile(policyPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	trust, err := policy.DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := policy.Canonical(policyPath)
	if err := trust.Trust(canon, data); err != nil {
		t.Fatal(err)
	}

	// GlassJail runs in a process of its own, as it does for real: it turns
	// a watcher from inside its own process tree away, as part of the
	// sandbox. The command waits to be let go, so it is still running when
	// the watcher arrives.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(gate, "go")
	out := &syncBuffer{}
	cmd := exec.Command(exe, "run", "-policy", policyPath, "-project", project, "-q", "--",
		"/bin/sh", "-c", `while [ ! -e "$1" ]; do sleep 0.01; done; exit 7`, "sh", release)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill() // if the test fails before the session ends

	store, err := record.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	var sess *record.Session
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if sess, err = findWatchable(store, ""); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the session never took a watcher: %v\n%s", err, out)
		}
	}
	c, err := dialSession(store, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for {
		m, err := c.Next()
		if err != nil {
			t.Fatalf("the session went away without saying it had ended: %v\n%s", err, out)
		}
		if m.Type == control.TypeBye {
			break
		}
	}
	got, err := store.Find(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Finished() || *got.ExitCode != 7 {
		saved := "no exit status"
		if got.Finished() {
			saved = fmt.Sprintf("exit %d", *got.ExitCode)
		}
		t.Errorf("when the watcher heard the session had ended, its record had %s; want exit 7", saved)
	}

	err = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 7 {
		t.Errorf("glassjail run exited with %d (%v), want the command's 7\n%s", code, err, out)
	}
}
