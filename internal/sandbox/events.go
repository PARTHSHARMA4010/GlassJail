// Package sandbox launches a command under GlassJail's supervisor and
// reports what the command and its descendants do.
package sandbox

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Exit statuses returned by Run besides the command's own (decision D9).
const (
	ExitInternal      = 125 // GlassJail itself failed
	ExitNotExecutable = 126 // the command exists but could not be executed
	ExitNotFound      = 127 // the command was not found
)

// Event kinds.
const (
	KindExec    = "exec"    // a program was executed (execve or execveat)
	KindConnect = "connect" // a process tried to open a connection itself
	KindFile    = "file"    // a process tried to change a file
)

// What a file operation was trying to do.
const (
	FileWrite     = "write"
	FileDelete    = "delete"
	FileRename    = "rename"
	FileLink      = "link"
	FileTruncate  = "truncate"
	FileCreateDir = "create directory"
)

// Connection decisions.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
)

// Options configures Run.
type Options struct {
	Argv   []string  // command and arguments
	Env    []string  // the command's environment; nil means the supervisor's own
	Walls  *Walls    // confinement; nil observes without confining
	Stdin  io.Reader // defaults to os.Stdin
	Stdout io.Writer // defaults to os.Stdout
	Stderr io.Writer // defaults to os.Stderr
	// OnEvent receives each observed event. It may be called from several
	// goroutines at once.
	OnEvent func(Event)
	// OnConnect decides what to do when a process opens a connection
	// itself, rather than through a proxy. Nil allows them all. It may be
	// called from several goroutines at once, and may block: other activity
	// in the sandbox continues to be handled.
	OnConnect func(ConnectAttempt) ConnectVerdict
	// OnFile decides what to do when a process changes a file. Nil leaves
	// file operations alone, and nothing about them is intercepted, which
	// is the cheaper arrangement. Same calling conditions as OnConnect.
	OnFile func(FileOp) FileVerdict
}

// FileOp is a process asking to change what a path holds.
type FileOp struct {
	Pid  int
	Kind string // one of the File* constants
	// Path is the path as the call gave it, and Resolved its absolute form
	// with symbolic links followed.
	Path     string
	Resolved string
	// OtherPath is the second path of a rename or link, and OtherResolved
	// its absolute form. Both are empty for other operations.
	OtherPath     string
	OtherResolved string
	Flags         uint32 // open flags, where the call has them
	Mode          uint32 // permissions for a file the call may create
	// ReadOnly marks a call whose flags turn out not to change anything
	// after all. The kernel filter already tests those flags, so this
	// should never be true; checking it again means a mistake in the
	// filter costs speed rather than refusing every library load.
	ReadOnly bool
	// Err is set when the operation could not be read, which leaves
	// nothing to judge.
	Err error
}

// Targets are the paths the operation would change.
func (o FileOp) Targets() []string {
	targets := []string{o.Resolved}
	if o.OtherResolved != "" {
		targets = append(targets, o.OtherResolved)
	}
	return targets
}

// FileVerdict is the decision about one file operation.
type FileVerdict struct {
	Allow bool
	Errno syscall.Errno // returned to the caller when Allow is false; default EACCES
	// Reason is recorded and shown; for example "the policy protects this path".
	Reason string
}

// FileEvent records a file operation and the decision made about it.
type FileEvent struct {
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Operation string    `json:"operation"`
	Pid       int       `json:"pid"`
	Path      string    `json:"path"`
	OtherPath string    `json:"other_path,omitempty"`
	Decision  string    `json:"decision"`
	Reason    string    `json:"reason,omitempty"`
	Err       string    `json:"error,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Call      int       `json:"call,omitempty"`
}

// Event builds the record of this operation and the decision made about it.
func (o FileOp) Event(v FileVerdict) FileEvent {
	e := FileEvent{
		Time: time.Now().UTC(), Kind: KindFile, Operation: o.Kind, Pid: o.Pid,
		Path: cmp.Or(o.Resolved, o.Path), OtherPath: o.OtherResolved,
		Decision: DecisionDeny, Reason: v.Reason,
	}
	if v.Allow {
		e.Decision = DecisionAllow
	}
	if o.Err != nil {
		e.Err = o.Err.Error()
	}
	return e
}

// String renders the event as one readable line.
func (e FileEvent) String() string {
	line := fmt.Sprintf("%s %-5s %s %s", KindFile, e.Decision, e.Operation, quoteArg(e.Path))
	if e.OtherPath != "" {
		line += " from " + quoteArg(e.OtherPath)
	}
	if e.Reason != "" {
		line += ": " + e.Reason
	}
	if e.Err != "" {
		line += " [" + e.Err + "]"
	}
	return fmt.Sprintf("%s [%d] %s", KindFile, e.Pid, strings.TrimPrefix(line, KindFile+" "))
}

// ConnectAttempt is a process asking to open a connection.
type ConnectAttempt struct {
	Pid      int
	Addr     netip.AddrPort // the destination, for network sockets
	UnixPath string         // the destination, for local sockets
	Abstract bool           // a local socket with a name rather than a path
	// Datagram is true when the destination came with a message rather
	// than from a connect, which is how a process can reach the network
	// without connecting first.
	Datagram bool
	// Known is false for kernel interfaces such as netlink, which carry no
	// destination. Those are always allowed and never recorded.
	Known bool
	// Err is set when the destination could not be read, which leaves
	// nothing to judge.
	Err error
}

// Event builds the record of this attempt and the decision made about it.
func (a ConnectAttempt) Event(v ConnectVerdict) ConnectEvent {
	e := ConnectEvent{
		Time: time.Now().UTC(), Kind: KindConnect, Pid: a.Pid,
		UnixPath: a.UnixPath, Abstract: a.Abstract, Datagram: a.Datagram,
		Decision: DecisionDeny, Reason: v.Reason,
	}
	if v.Allow {
		e.Decision = DecisionAllow
	}
	if a.Addr.IsValid() {
		e.Host, e.Port = a.Addr.Addr().String(), int(a.Addr.Port())
	}
	if a.Err != nil {
		e.Err = a.Err.Error()
	}
	return e
}

// Dest describes the attempt's destination for a person to read.
func (a ConnectAttempt) Dest() string {
	switch {
	case a.Abstract:
		return "local socket @" + a.UnixPath
	case a.UnixPath != "":
		return "local socket " + a.UnixPath
	default:
		return a.Addr.String()
	}
}

// ConnectVerdict is the decision about one attempt.
type ConnectVerdict struct {
	Allow bool
	Errno syscall.Errno // returned to the caller when Allow is false; default EACCES
	// Reason is recorded and shown to the person; for example
	// "the policy sends network traffic through the proxy".
	Reason string
	// Pin says the policy chose this destination over others, so the
	// supervisor must carry the call out itself rather than let the kernel
	// read the address again. Where the policy restricts nothing, there is
	// nothing to enforce and the kernel runs the call as before.
	Pin bool
}

// ConnectEvent records a connection a process tried to open itself.
type ConnectEvent struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Pid      int       `json:"pid"`
	Host     string    `json:"host,omitempty"` // the destination address
	Port     int       `json:"port,omitempty"`
	UnixPath string    `json:"unix_path,omitempty"` // for local sockets
	Abstract bool      `json:"abstract,omitempty"`
	Datagram bool      `json:"datagram,omitempty"` // the destination came with a message, not a connect
	Decision string    `json:"decision"`
	Reason   string    `json:"reason,omitempty"`
	Err      string    `json:"error,omitempty"`
	Tool     string    `json:"tool,omitempty"`
	Call     int       `json:"call,omitempty"`
}

// Target names what the process was reaching for.
func (e ConnectEvent) Target() string {
	switch {
	case e.Abstract:
		return "local socket @" + e.UnixPath
	case e.UnixPath != "":
		return "local socket " + e.UnixPath
	case e.Port != 0:
		return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	default:
		return e.Host
	}
}

// String renders the event as one readable line.
func (e ConnectEvent) String() string {
	how := "direct"
	if e.Datagram {
		how = "datagram"
	}
	line := fmt.Sprintf("%s %-5s %s", how, e.Decision, e.Target())
	if e.Reason != "" {
		line += ": " + e.Reason
	}
	if e.Err != "" {
		line += " [" + e.Err + "]"
	}
	return fmt.Sprintf("%s [%d] %s", KindConnect, e.Pid, line)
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
	// Tool names the agent tool call this happened during, when the agent
	// announced one, and Call its number. Empty means the agent claimed
	// nothing was going on, which is worth noticing.
	Tool string `json:"tool,omitempty"`
	Call int    `json:"call,omitempty"`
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
