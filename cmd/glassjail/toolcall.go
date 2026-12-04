package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/intent"
)

const toolCallUsage = `Usage:
  glassjail tool-call start -tool NAME [-detail TEXT] [-id ID]
  glassjail tool-call end [-id ID]

Announces what an agent is doing, so the recorded activity can be set
beside it. Run from inside a GlassJail session: the address comes from the
` + intent.EnvSocket + ` variable the session sets.

An announcement is a claim. GlassJail trusts nothing on its account; it
only labels the record, so that activity the agent did not announce stands
out.
`

func toolCallCmd(out io.Writer, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, toolCallUsage)
		return 2
	}
	phase := args[0]
	switch phase {
	case intent.PhaseStart, intent.PhaseEnd:
	case "-h", "--help", "help":
		fmt.Fprint(out, toolCallUsage)
		return 0
	default:
		errorf("unknown tool-call phase %q\n\n%s", phase, toolCallUsage)
		return 2
	}

	fs := flag.NewFlagSet("tool-call "+phase, flag.ContinueOnError)
	tool := fs.String("tool", "", "the tool's `name`, such as Bash or Read")
	detail := fs.String("detail", "", "what it was asked to do, in short")
	id := fs.String("id", "", "an `identifier` pairing this start with its end")
	socket := fs.String("socket", "", "the session's announcement socket (default: $"+intent.EnvSocket+")")
	stdin := fs.Bool("stdin", false, "read the announcement as JSON from standard input, for an agent hook")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	path := *socket
	if path == "" {
		path = os.Getenv(intent.EnvSocket)
	}
	if path == "" {
		errorf("no announcement socket: run this inside a GlassJail session, or pass -socket")
		return 1
	}

	a := intent.Announcement{Phase: phase, ID: *id, Tool: *tool, Detail: *detail}
	if *stdin {
		var err error
		if a, err = hookAnnouncement(phase, os.Stdin); err != nil {
			errorf("%v", err)
			return 1
		}
	}
	if err := intent.Send(path, a); err != nil {
		errorf("%v", err)
		return 1
	}
	return 0
}

// hookPayload is the shape an agent hook tends to provide on standard
// input: the tool's name and the input it was given. Unknown fields are
// ignored, so a payload with more in it still works.
type hookPayload struct {
	ToolName  string          `json:"tool_name"`
	Tool      string          `json:"tool"`
	ToolInput json.RawMessage `json:"tool_input"`
	ID        string          `json:"tool_use_id"`
}

// hookAnnouncement builds an announcement from a hook's payload.
func hookAnnouncement(phase string, r io.Reader) (intent.Announcement, error) {
	body, err := io.ReadAll(io.LimitReader(r, intent.MaxAnnouncement))
	if err != nil {
		return intent.Announcement{}, err
	}
	var p hookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return intent.Announcement{}, fmt.Errorf("the hook payload is not JSON: %w", err)
	}
	a := intent.Announcement{Phase: phase, ID: p.ID, Tool: cmpOr(p.ToolName, p.Tool)}
	if phase == intent.PhaseStart && a.Tool == "" {
		a.Tool = "unnamed tool"
	}
	a.Detail = summarizeInput(p.ToolInput)
	return a, nil
}

// summarizeInput renders a tool's input in one short line. The whole input
// is not kept: it can be large, and may hold things not worth recording.
func summarizeInput(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		return ""
	}
	// The fields agents use for the thing being acted on, in preference order.
	for _, key := range []string{"command", "file_path", "path", "pattern", "url", "query", "description"} {
		if v, ok := fields[key]; ok {
			if text, ok := v.(string); ok && text != "" {
				return oneLine(text, maxDetail)
			}
		}
	}
	return ""
}

// maxDetail bounds the recorded description of a tool call.
const maxDetail = 160

// oneLine renders text as a single short line, so a long command or a
// multi-line prompt does not fill the record.
func oneLine(text string, max int) string {
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return text
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
