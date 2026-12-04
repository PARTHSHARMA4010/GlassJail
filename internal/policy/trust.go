package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// TrustStore records the policy files the user has reviewed, by content
// hash. A sandboxed command can usually edit files in its project,
// including the project's policy, so GlassJail refuses to use a policy file
// whose exact content the user hasn't approved (the same model as direnv's
// "allow").
type TrustStore struct {
	Path string
}

type trustFile struct {
	Version  int               `json:"version"`
	Policies map[string]string `json:"policies"` // absolute path -> digest
}

// DefaultTrustStore is $XDG_CONFIG_HOME/glassjail/trusted.json (usually
// ~/.config/glassjail/trusted.json).
func DefaultTrustStore() (*TrustStore, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("policy: locate config directory: %w", err)
	}
	return &TrustStore{Path: filepath.Join(dir, "glassjail", "trusted.json")}, nil
}

// Dir is the directory holding the store. Policies must not grant write
// access to it, or a sandboxed command could approve its own policy edits.
func (s *TrustStore) Dir() string { return filepath.Dir(s.Path) }

// Digest identifies policy content.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (s *TrustStore) load() (*trustFile, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return &trustFile{Version: 1, Policies: map[string]string{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("policy: read trust store: %w", err)
	}
	var f trustFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("policy: trust store %s: %w", s.Path, err)
	}
	if f.Policies == nil {
		f.Policies = map[string]string{}
	}
	return &f, nil
}

// Trusted reports whether data is the approved content of the policy file
// at path (an absolute, canonical path).
func (s *TrustStore) Trusted(path string, data []byte) (bool, error) {
	f, err := s.load()
	if err != nil {
		return false, err
	}
	return f.Policies[path] == Digest(data), nil
}

// Trust approves data as the content of the policy file at path.
func (s *TrustStore) Trust(path string, data []byte) error {
	f, err := s.load()
	if err != nil {
		return err
	}
	f.Policies[path] = Digest(data)
	return s.save(f)
}

func (s *TrustStore) save(f *trustFile) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir(), 0o700); err != nil {
		return fmt.Errorf("policy: create trust store directory: %w", err)
	}
	tmp, err := os.CreateTemp(s.Dir(), "trusted-*.json") // created with mode 0600
	if err != nil {
		return fmt.Errorf("policy: write trust store: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("policy: write trust store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("policy: write trust store: %w", err)
	}
	return os.Rename(tmp.Name(), s.Path)
}

// AmendProxy adds pattern to the allow list (or, when allow is false, the
// deny list) of the policy file at path, and trusts the result. It refuses
// unless the file still has the content identified by wantDigest, so edits
// a sandboxed command made to its own policy are never approved by accident.
// It returns the digest of the new content.
func (s *TrustStore) AmendProxy(path, wantDigest, pattern string, allow bool) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	if Digest(data) != wantDigest {
		return "", errors.New("the policy file changed since this session started; review it with 'glassjail policy show' and approve it with 'glassjail policy trust' first")
	}
	p, err := Parse(data)
	if err != nil {
		return "", err
	}
	if p.Network == nil || p.Network.Proxy == nil {
		return "", errors.New("the policy has no network.proxy section")
	}
	list := &p.Network.Proxy.Deny
	if allow {
		list = &p.Network.Proxy.Allow
	}
	if !slices.Contains(*list, pattern) {
		*list = append(*list, pattern)
	}
	if p.Network.Connect == nil {
		p.Network.Connect = []uint16{}
	}
	if p.Network.Bind == nil {
		p.Network.Bind = []uint16{}
	}
	out, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if _, err := Parse(out); err != nil {
		return "", fmt.Errorf("pattern %q makes the policy invalid: %w", pattern, err)
	}

	if err := writeFileKeepingMode(path, out); err != nil {
		return "", err
	}
	if err := s.Trust(path, out); err != nil {
		return "", err
	}
	return Digest(out), nil
}

// Replace writes content as the policy file at path and trusts it,
// refusing unless the file still holds the content wantDigest identifies.
// It returns the digest of what it wrote.
func (s *TrustStore) Replace(path, wantDigest string, content []byte) (string, error) {
	current, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	if Digest(current) != wantDigest {
		return "", errors.New("the policy file changed since it was read; review it with 'glassjail policy show' and try again")
	}
	if _, err := Parse(content); err != nil {
		return "", err
	}
	if err := writeFileKeepingMode(path, content); err != nil {
		return "", err
	}
	if err := s.Trust(path, content); err != nil {
		return "", err
	}
	return Digest(content), nil
}

// writeFileKeepingMode replaces a file's contents without changing its
// permissions, by writing beside it and renaming into place.
func writeFileKeepingMode(path string, content []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".glassjail-policy-*")
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	return nil
}

// Has reports whether the store has an entry for path.
func (s *TrustStore) Has(path string) (bool, error) {
	f, err := s.load()
	if err != nil {
		return false, err
	}
	_, ok := f.Policies[path]
	return ok, nil
}

// Forget removes path's entry, if any.
func (s *TrustStore) Forget(path string) error {
	f, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := f.Policies[path]; !ok {
		return nil
	}
	delete(f.Policies, path)
	return s.save(f)
}

// Canonical returns the absolute, symlink-free form of path, the key under
// which a policy file is trusted. The file itself need not exist, but its
// directory must.
func Canonical(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// Source describes where a loaded policy came from.
type Source struct {
	Path string // empty for the built-in default
	Data []byte
}

func (s Source) String() string {
	if s.Path == "" {
		return "built-in default"
	}
	return s.Path
}

// UntrustedError reports a policy file whose current content was never approved.
type UntrustedError struct {
	Path string
}

func (e *UntrustedError) Error() string {
	return fmt.Sprintf("policy %s is new or has changed since it was last trusted", e.Path)
}

// MissingError reports a trusted project policy file that has disappeared.
// Falling back to the built-in policy could loosen the project's walls, so
// the user must restore the file or explicitly forget it.
type MissingError struct {
	Path string
}

func (e *MissingError) Error() string {
	return fmt.Sprintf("trusted policy %s is missing", e.Path)
}

// Load selects the policy for a run: the explicit file if given, else the
// project's .glassjail.json if it exists, else the built-in default.
// Policy files must be trusted; otherwise Load returns *UntrustedError. A
// trusted project policy that has been deleted yields *MissingError.
func Load(explicit, project string, store *TrustStore) (*Policy, Source, error) {
	path := explicit
	if path == "" {
		candidate := filepath.Join(project, FileName)
		switch _, err := os.Stat(candidate); {
		case err == nil:
			path = candidate
		case !errors.Is(err, fs.ErrNotExist):
			return nil, Source{}, fmt.Errorf("policy: %w", err)
		default:
			key, err := Canonical(candidate)
			if err != nil {
				return nil, Source{}, fmt.Errorf("policy: %w", err)
			}
			known, err := store.Has(key)
			if err != nil {
				return nil, Source{}, err
			}
			if known {
				return nil, Source{Path: key}, &MissingError{Path: key}
			}
		}
	}
	if path == "" {
		return Default(), Source{Data: DefaultJSON()}, nil
	}

	abs, err := Canonical(path)
	if err != nil {
		return nil, Source{}, fmt.Errorf("policy: %w", err)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, Source{}, fmt.Errorf("policy: %w", err)
	}
	src := Source{Path: abs, Data: data}
	ok, err := store.Trusted(abs, data)
	if err != nil {
		return nil, src, err
	}
	if !ok {
		return nil, src, &UntrustedError{Path: abs}
	}
	p, err := Parse(data)
	return p, src, err
}
