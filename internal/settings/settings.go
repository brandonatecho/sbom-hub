// Package settings lets the configuration that normally comes from environment variables
// also be set in the web UI.
//
// Precedence: a real environment variable (from .envrc, a shell profile, `docker run -e`, a
// service manager) always wins. A value saved here is used only for variables the environment
// leaves unset. Saved values are applied to this process's own environment, so everything that
// reads configuration (including child processes such as Maven, which resolve
// SBOMHUB_ECHO_LIBRARIES_KEY from their environment) sees them with no further plumbing.
//
// Values are stored in settings.json (mode 0600) in the data directory. Secret values are never
// returned by Status.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Def describes one setting.
type Def struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Group  string `json:"group"`
	Help   string `json:"help"`
	Secret bool   `json:"secret"`
	// Kind drives validation and the input type: "url", "name" or "secret".
	Kind string `json:"kind"`
}

// Defs is every setting, in display order.
var Defs = []Def{
	{Key: "SBOMHUB_DTRACK_URL", Label: "API server URL", Group: "Dependency-Track", Kind: "url",
		Help: "The Dependency-Track API server (port 8080 in the compose stack), not its web UI."},
	{Key: "SBOMHUB_DTRACK_API_KEY", Label: "API key", Group: "Dependency-Track", Kind: "secret", Secret: true,
		Help: "From Administration → Access Management → Teams → Automation."},
	{Key: "SBOMHUB_GITHUB_TOKEN", Label: "Token", Group: "GitHub", Kind: "secret", Secret: true,
		Help: "Lets github sources read each repository's dependency-graph SBOM."},
	{Key: "SBOMHUB_GITHUB_API", Label: "API URL (GitHub Enterprise Server)", Group: "GitHub", Kind: "url",
		Help: "Leave empty for github.com. For GitHub Enterprise Server use https://HOST/api/v3."},
	{Key: "SBOMHUB_ECHO_KEY_NAME", Label: "Key name", Group: "Echo platform key", Kind: "name",
		Help: "Your account email or the access key name. Used for Echo image SBOMs and coverage lookups."},
	{Key: "SBOMHUB_ECHO_KEY", Label: "Key", Group: "Echo platform key", Kind: "secret", Secret: true,
		Help: "Created in the Echo platform under Settings → Keys."},
	{Key: "SBOMHUB_ECHO_LIBRARIES_KEY_NAME", Label: "Key name (et-N)", Group: "Echo Libraries key", Kind: "name",
		Help: "The token username of a Libraries key. Lets Prefer Echo build against Echo's libraries."},
	{Key: "SBOMHUB_ECHO_LIBRARIES_KEY", Label: "Key", Group: "Echo Libraries key", Kind: "secret", Secret: true,
		Help: "A Libraries key from the Echo platform (Settings → Keys)."},
}

func def(key string) (Def, bool) {
	for _, d := range Defs {
		if d.Key == key {
			return d, true
		}
	}
	return Def{}, false
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9@._+\-]{1,200}$`)

// Validate checks a value for a key. An empty value is always valid (it clears the setting).
func Validate(key, value string) error {
	d, ok := def(key)
	if !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	if value == "" {
		return nil
	}
	if len(value) > 4096 {
		return fmt.Errorf("%s is too long", d.Label)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", d.Label)
		}
	}
	switch d.Kind {
	case "url":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s must be an http:// or https:// URL", d.Label)
		}
	case "name":
		if !nameRe.MatchString(value) {
			return fmt.Errorf("%s may only contain letters, digits and @ . _ + -", d.Label)
		}
	case "secret":
		if strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t") {
			return fmt.Errorf("%s must not contain spaces", d.Label)
		}
	}
	return nil
}

// Store holds the saved values and remembers which variables the real environment owns.
type Store struct {
	mu       sync.Mutex
	path     string
	saved    map[string]string
	external map[string]bool // set (non-empty) in the environment before we touched anything
	applied  map[string]bool // keys whose current process value came from us
}

// Load reads <dir>/settings.json (absent is fine) and records which variables the
// environment already sets. Call it before Apply, once, at startup.
func Load(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "settings.json"), saved: map[string]string{}, external: map[string]bool{}, applied: map[string]bool{}}
	for _, d := range Defs {
		if os.Getenv(d.Key) != "" {
			s.external[d.Key] = true
		}
	}
	b, err := os.ReadFile(s.path) //nolint:gosec // operator-controlled data directory
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return s, err
	}
	var raw map[string]string
	if err := json.Unmarshal(b, &raw); err != nil {
		return s, fmt.Errorf("%s is not valid JSON: %w", s.path, err)
	}
	for k, v := range raw { // keep only keys we know and values that still validate
		if _, ok := def(k); ok && v != "" && Validate(k, v) == nil {
			s.saved[k] = v
		}
	}
	return s, nil
}

// Apply puts saved values into the process environment for every variable the real
// environment does not own, and removes values we previously applied that are no longer saved.
func (s *Store) Apply() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyLocked()
}

func (s *Store) applyLocked() {
	for _, d := range Defs {
		if s.external[d.Key] {
			continue // the environment wins
		}
		if v, ok := s.saved[d.Key]; ok {
			_ = os.Setenv(d.Key, v)
			s.applied[d.Key] = true
		} else if s.applied[d.Key] {
			_ = os.Unsetenv(d.Key)
			delete(s.applied, d.Key)
		}
	}
}

// Source says where a setting's effective value comes from.
type Source string

const (
	FromEnv   Source = "env"
	FromSaved Source = "saved"
	Unset     Source = "unset"
)

// Status is one setting as the UI shows it. Secret values are never included.
type Status struct {
	Def
	Source Source `json:"source"`
	// Value is the effective value for non-secret settings; empty for secrets.
	Value string `json:"value,omitempty"`
	// Shadowed is true when a value is saved here but the environment overrides it.
	Shadowed bool `json:"shadowed,omitempty"`
}

// Status lists every setting with its effective source.
func (s *Store) Status() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(Defs))
	for _, d := range Defs {
		st := Status{Def: d, Source: Unset}
		_, hasSaved := s.saved[d.Key]
		switch {
		case s.external[d.Key]:
			st.Source, st.Shadowed = FromEnv, hasSaved
		case hasSaved:
			st.Source = FromSaved
		}
		if !d.Secret && st.Source != Unset {
			st.Value = os.Getenv(d.Key)
		}
		out = append(out, st)
	}
	return out
}

// ErrEnvOwned is returned when asked to set a variable the environment already sets.
var ErrEnvOwned = errors.New("set by the environment")

// Set saves or clears values. A nil pointer or empty string clears the saved value.
// Setting a variable the environment owns is refused (clearing the saved value is allowed).
// Nothing is changed unless every entry is valid.
func (s *Store) Set(values map[string]*string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]string, len(s.saved))
	for k, v := range s.saved {
		next[k] = v
	}
	for k, p := range values {
		if _, ok := def(k); !ok {
			return fmt.Errorf("unknown setting %q", k)
		}
		v := ""
		if p != nil {
			v = *p
		}
		if err := Validate(k, v); err != nil {
			return err
		}
		if v == "" {
			delete(next, k)
			continue
		}
		if s.external[k] {
			return fmt.Errorf("%s: %w; change it where it is set (.envrc, shell profile, service config) and restart", k, ErrEnvOwned)
		}
		next[k] = v
	}
	if err := s.persist(next); err != nil {
		return err
	}
	s.saved = next
	s.applyLocked()
	return nil
}

func (s *Store) persist(m map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
