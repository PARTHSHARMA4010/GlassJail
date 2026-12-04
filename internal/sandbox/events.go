// Package sandbox launches a command under GlassJail's supervisor and
// reports what the command and its descendants do.
package sandbox

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Exit statuses returned by Run besides the command's own (decision D9).
const (
	ExitInternal      = 125 // GlassJail itself failed
	ExitNotExecutable = 126 // the command exists but could not be executed
	ExitNotFound      = 127 // the command was not found
)

// KindExec marks an event for a program execution (execve or execveat).
const KindExec = "exec"

// Options configures Run.
type Options struct {
	Argv    []string    // command and arguments
	Env     []string    // the command's environment; nil means the supervisor's own
	Walls   *Walls      // confinement; nil observes without confining
	Stdin   io.Reader   // defaults to os.Stdin
	Stdout  io.Writer   // defaults to os.Stdout
	Stderr  io.Writer   // defaults to os.Stderr
	OnEvent func(Event) // called sequentially for each event; may be nil
}

// Access is a set of permissions on a path and everything beneath it.
type Access uint8

const (
	AccessRead    Access = 1 << iota // read files and list directories
	AccessWrite                      // create, modify, rename, and delete; implies read
	AccessExecute                    // run programs; implies read
	AccessDevice                     // read, write, and ioctl on device files
)

// PathRule grants Access to Path.
type PathRule struct {
	Path   string `json:"path"`
	Access Access `json:"access"`
}

// Walls is the kernel-enforced confinement applied before the command
// starts. Standard devices (/dev/null, terminals, ...) are always allowed.
type Walls struct {
	Paths           []PathRule `json:"paths"`
	RestrictNetwork bool       `json:"restrict_network,omitempty"` // TCP limited to Connect/Bind
	Connect         []uint16   `json:"connect,omitempty"`
	Bind            []uint16   `json:"bind,omitempty"`
}

// Event is one observed action of a sandboxed process.
type Event struct {
	Time          time.Time `json:"time"`
	Kind          string    `json:"kind"`
	Pid           int       `json:"pid"`
	PPid          int       `json:"ppid,omitempty"`
	Path          string    `json:"path"`               // as passed to the system call
	Resolved      string    `json:"resolved,omitempty"` // absolute form of Path
	Argv          []string  `json:"argv,omitempty"`
	ArgvTruncated bool      `json:"argv_truncated,omitempty"`
	Cwd           string    `json:"cwd,omitempty"`
	Missing       bool      `json:"missing,omitempty"` // Path did not exist, e.g. a PATH-search miss
	Err           string    `json:"error,omitempty"`   // why some details could not be read
}

// String renders e as one readable line, e.g. "exec [4242] /usr/bin/git status".
func (e Event) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s [%d] ", e.Kind, e.Pid)
	path := e.Resolved
	if path == "" {
		path = e.Path
	}
	b.WriteString(quoteArg(path))
	if len(e.Argv) > 1 {
		b.WriteByte(' ')
		b.WriteString(FormatArgv(e.Argv[1:]))
	}
	if e.ArgvTruncated {
		b.WriteString(" …")
	}
	if e.Err != "" {
		fmt.Fprintf(&b, " (%s)", e.Err)
	}
	return b.String()
}

// FormatArgv renders arguments for display, quoting any that need it.
func FormatArgv(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteArg(a)
	}
	return strings.Join(quoted, " ")
}

// quoteArg quotes s when printing it bare would be ambiguous or unsafe for
// a terminal (whitespace, quotes, shell metacharacters, control characters).
func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) || strings.ContainsRune("\"'\\$`", r) {
			return strconv.Quote(s)
		}
	}
	return s
}

// parsePPid extracts the parent PID from the contents of /proc/<pid>/stat.
// The command name (field 2) may contain spaces and parentheses, so fields
// are counted from the last ')'.
func parsePPid(stat string) (int, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("malformed stat: no ')'")
	}
	fields := strings.Fields(stat[i+1:])
	if len(fields) < 2 {
		return 0, errors.New("malformed stat: too few fields")
	}
	return strconv.Atoi(fields[1]) // fields[0] is the state, fields[1] the parent PID
}
