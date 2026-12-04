package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestProfilesAreValidAndDocumented(t *testing.T) {
	ctx := Context{Project: "/work/app", Home: "/home/dev"}
	for _, profile := range Profiles() {
		t.Run(profile.Name, func(t *testing.T) {
			if profile.About == "" || profile.Verified == "" {
				t.Error("every profile must say what it is for and how it was checked")
			}
			if len(profile.Allow) == 0 && len(profile.Write) == 0 && len(profile.Read) == 0 {
				t.Error("the profile adds nothing")
			}
			p, err := WithProfiles(profile.Name)
			if err != nil {
				t.Fatal(err)
			}
			r, err := p.Resolve(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// A profile must not reach past the tool's own state.
			for _, private := range []string{
				"/home/dev/.ssh", "/home/dev/.aws", "/home/dev/.config/glassjail",
				"/home/dev/.local/state/glassjail", "/home/dev/.gnupg",
			} {
				if where, ok := r.AnyCovers(private); ok {
					t.Errorf("profile %s reaches %s through %s", profile.Name, private, where)
				}
			}
			for _, dest := range profile.Allow {
				if !slices.Contains(p.Network.Proxy.Allow, dest) {
					t.Errorf("%s is missing from the allow list", dest)
				}
			}
		})
	}
}

func TestWithProfilesCombinesAndDeduplicates(t *testing.T) {
	p, err := WithProfiles("claude", "npm", "git")
	if err != nil {
		t.Fatal(err)
	}
	allow := p.Network.Proxy.Allow
	for _, want := range []string{"api.anthropic.com", "registry.npmjs.org", "github.com"} {
		if !slices.Contains(allow, want) {
			t.Errorf("allow list %q lacks %s", allow, want)
		}
	}
	// github.com is in the strict base as well; it must appear once.
	count := 0
	for _, a := range allow {
		if a == "github.com" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("github.com appears %d times in %q", count, allow)
	}
	if _, err := Parse(JSON(p)); err != nil {
		t.Errorf("a combined profile does not parse: %v", err)
	}
}

func TestUnknownProfileNamesTheKnownOnes(t *testing.T) {
	_, err := WithProfiles("nope")
	if err == nil || !strings.Contains(err.Error(), "claude") {
		t.Errorf("err = %v, want a list of the known profiles", err)
	}
}
