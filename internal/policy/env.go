package policy

import (
	"maps"
	"slices"
	"strings"
)

// Environ returns the KEY=VALUE entries of environ whose names match a pass
// pattern, in their original order, followed by the set variables (sorted),
// which replace any passed variable of the same name. A pattern matches a
// name exactly, or as a prefix when it ends in '*'.
func Environ(environ, pass []string, set map[string]string) []string {
	var out []string
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, replaced := set[name]; replaced {
			continue
		}
		if matchAny(name, pass) {
			out = append(out, kv)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		out = append(out, name+"="+set[name])
	}
	return out
}

func matchAny(name string, patterns []string) bool {
	for _, p := range patterns {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		} else if name == p {
			return true
		}
	}
	return false
}
