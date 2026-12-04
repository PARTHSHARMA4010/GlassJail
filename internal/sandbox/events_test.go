package sandbox

import "testing"

func TestEventString(t *testing.T) {
	tests := []struct {
		name string
		ev   Event
		want string
	}{
		{
			"resolved path with args",
			Event{Kind: KindExec, Pid: 42, Path: "git", Resolved: "/usr/bin/git", Argv: []string{"git", "status", "--short"}},
			"exec [42] /usr/bin/git status --short",
		},
		{
			"falls back to raw path",
			Event{Kind: KindExec, Pid: 7, Path: "./run.sh", Argv: []string{"./run.sh"}},
			"exec [7] ./run.sh",
		},
		{
			"quotes ambiguous args",
			Event{Kind: KindExec, Pid: 1, Resolved: "/bin/sh", Argv: []string{"sh", "-c", "echo hi; ls", ""}},
			`exec [1] /bin/sh -c "echo hi; ls" ""`,
		},
		{
			"escapes control characters",
			Event{Kind: KindExec, Pid: 1, Resolved: "/bin/echo", Argv: []string{"echo", "a\x1b[31mb"}},
			`exec [1] /bin/echo "a\x1b[31mb"`,
		},
		{
			"marks truncation and errors",
			Event{Kind: KindExec, Pid: 3, Resolved: "/bin/true", Argv: []string{"true", "x"}, ArgvTruncated: true, Err: "gone"},
			"exec [3] /bin/true x … (gone)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ev.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParsePPid(t *testing.T) {
	tests := []struct {
		stat    string
		want    int
		wantErr bool
	}{
		{"1234 (bash) S 1000 1234 1234 0 -1", 1000, false},
		{"99 (weird ) name) R 55 99 99", 55, false},
		{"5 (sh)", 0, true},
		{"garbage", 0, true},
	}
	for _, tt := range tests {
		got, err := parsePPid(tt.stat)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parsePPid(%q) = %d, %v; want %d, err=%v", tt.stat, got, err, tt.want, tt.wantErr)
		}
	}
}
