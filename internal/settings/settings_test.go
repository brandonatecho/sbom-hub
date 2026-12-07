package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	kURL    = "SBOMHUB_DTRACK_URL"
	kAPIKey = "SBOMHUB_DTRACK_API_KEY"
	kLib    = "SBOMHUB_ECHO_LIBRARIES_KEY"
)

// clean registers cleanup for every setting so tests never leak into each other.
func clean(t *testing.T) {
	t.Helper()
	for _, d := range Defs {
		t.Setenv(d.Key, "") // restored automatically; empty counts as unset
	}
}

func ptr(s string) *string { return &s }

func TestSavedValuesAreAppliedToTheEnvironment(t *testing.T) {
	clean(t)
	dir := t.TempDir()
	s, _ := Load(dir)
	if err := s.Set(map[string]*string{kURL: ptr("http://localhost:8080"), kLib: ptr("lib-secret")}); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(kURL) != "http://localhost:8080" || os.Getenv(kLib) != "lib-secret" {
		t.Fatal("saved values must be visible to everything that reads the environment, child processes included")
	}
	// a new process (Load + Apply) picks them up from disk
	_ = os.Setenv(kURL, "")
	_ = os.Setenv(kLib, "")
	s2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s2.Apply()
	if os.Getenv(kURL) != "http://localhost:8080" {
		t.Fatal("not restored from settings.json")
	}
}

func TestTheEnvironmentAlwaysWins(t *testing.T) {
	clean(t)
	dir := t.TempDir()
	first, _ := Load(dir)
	if err := first.Set(map[string]*string{kURL: ptr("http://saved.example:8080")}); err != nil {
		t.Fatal(err)
	}
	// later, .envrc / the shell profile starts setting it
	t.Setenv(kURL, "http://from-env.example:8080")
	s, _ := Load(dir)
	s.Apply()
	if got := os.Getenv(kURL); got != "http://from-env.example:8080" {
		t.Fatalf("a saved value must never override the environment, got %q", got)
	}
	st := statusOf(s, kURL)
	if st.Source != FromEnv || !st.Shadowed || st.Value != "http://from-env.example:8080" {
		t.Fatalf("the UI must say the environment wins and that a saved value is shadowed: %+v", st)
	}
	// it cannot be set over the environment...
	if err := s.Set(map[string]*string{kURL: ptr("http://other.example")}); !errors.Is(err, ErrEnvOwned) {
		t.Fatalf("want ErrEnvOwned, got %v", err)
	}
	// ...but the shadowed saved value can be cleared, and the environment value is untouched
	if err := s.Set(map[string]*string{kURL: nil}); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(kURL) != "http://from-env.example:8080" || statusOf(s, kURL).Shadowed {
		t.Fatal("clearing the shadowed value must not touch the environment")
	}
}

func TestClearingOnlyUnsetsWhatWeApplied(t *testing.T) {
	clean(t)
	s, _ := Load(t.TempDir())
	if err := s.Set(map[string]*string{kURL: ptr("http://a.example")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(map[string]*string{kURL: ptr("")}); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(kURL) != "" || statusOf(s, kURL).Source != Unset {
		t.Fatalf("a cleared value must disappear from the environment: %q", os.Getenv(kURL))
	}
}

func TestSecretsAreNeverReturned(t *testing.T) {
	clean(t)
	s, _ := Load(t.TempDir())
	if err := s.Set(map[string]*string{kAPIKey: ptr("TOP-SECRET-VALUE"), kURL: ptr("http://x.example")}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s.Status())
	if strings.Contains(string(b), "TOP-SECRET-VALUE") {
		t.Fatalf("a secret leaked into Status: %s", b)
	}
	if st := statusOf(s, kAPIKey); st.Source != FromSaved || st.Value != "" {
		t.Fatalf("secret should report that it is set, without a value: %+v", st)
	}
	if st := statusOf(s, kURL); st.Value != "http://x.example" {
		t.Fatalf("non-secret values are shown: %+v", st)
	}
}

func TestFileIsPrivateAndAtomic(t *testing.T) {
	clean(t)
	dir := filepath.Join(t.TempDir(), "data")
	s, _ := Load(dir)
	if err := s.Set(map[string]*string{kAPIKey: ptr("k")}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("settings.json holds secrets and must be 0600: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "settings.json.tmp")); err == nil {
		t.Fatal("temp file left behind")
	}
}

func TestValidationRejectsBadInputAndChangesNothing(t *testing.T) {
	clean(t)
	s, _ := Load(t.TempDir())
	bad := map[string]string{
		kURL:                              "not a url",
		"SBOMHUB_GITHUB_API":              "ftp://x.example",
		"SBOMHUB_ECHO_KEY_NAME":           "bad name!",
		kAPIKey:                           "has space",
		"SBOMHUB_GITHUB_TOKEN":            "line\nbreak",
		"SOMETHING_ELSE":                  "x",
		"SBOMHUB_ECHO_LIBRARIES_KEY_NAME": strings.Repeat("a", 300),
	}
	for k, v := range bad {
		if err := s.Set(map[string]*string{k: ptr(v)}); err == nil {
			t.Errorf("%s=%q should be rejected", k, v)
		}
	}
	// one bad entry means none are saved
	if err := s.Set(map[string]*string{kURL: ptr("http://ok.example"), kAPIKey: ptr("bad key")}); err == nil {
		t.Fatal("expected an error")
	}
	if os.Getenv(kURL) != "" || statusOf(s, kURL).Source != Unset {
		t.Fatal("a failed save must change nothing")
	}
}

func TestCorruptFileDoesNotBlockStartup(t *testing.T) {
	clean(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err == nil || s == nil {
		t.Fatalf("expected an error and a usable store, got %v %v", s, err)
	}
	s.Apply() // must not panic
	if err := s.Set(map[string]*string{kURL: ptr("http://x.example")}); err != nil {
		t.Fatalf("a corrupt file must be replaceable: %v", err)
	}
}

func TestUnknownAndStaleKeysInTheFileAreIgnored(t *testing.T) {
	clean(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"PATH":"/evil","SBOMHUB_DTRACK_URL":"javascript:alert(1)","SBOMHUB_GITHUB_API":"https://ok.example/api/v3"}`), 0o600)
	s, _ := Load(dir)
	s.Apply()
	if os.Getenv("PATH") == "/evil" {
		t.Fatal("only known settings may ever be applied to the environment")
	}
	if os.Getenv("SBOMHUB_DTRACK_URL") != "" {
		t.Fatal("a value that no longer validates must not be applied")
	}
	if os.Getenv("SBOMHUB_GITHUB_API") != "https://ok.example/api/v3" {
		t.Fatal("valid values still apply")
	}
}

func statusOf(s *Store, key string) Status {
	for _, st := range s.Status() {
		if st.Key == key {
			return st
		}
	}
	panic("no such key " + key)
}
