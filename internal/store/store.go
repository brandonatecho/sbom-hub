// Package store persists sources and runs in a single JSON file.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Source types.
const (
	TypeAuto   = "auto"   // detect from a local directory
	TypeMaven  = "maven"  // local dir or git repo with pom.xml
	TypeDotnet = "dotnet" // local dir or git repo with .sln/.csproj/packages.config
	TypeGitHub = "github" // GitHub dependency-graph export, by owner/name
	TypeEcho   = "echo-image"
	TypeSyft   = "syft"  // deployed folder or archive, scanned by Syft
	TypeImage  = "image" // container image from a registry, scanned by Syft
)

// Source is something that can produce a BOM.
type Source struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`    // Dependency-Track project name
	Version string   `json:"version"` // Dependency-Track project version
	Type    string   `json:"type"`
	Path    string   `json:"path,omitempty"`   // local directory
	GitURL  string   `json:"gitUrl,omitempty"` // https/ssh git remote
	Repo    string   `json:"repo,omitempty"`   // github: owner/name
	Digest  string   `json:"digest,omitempty"` // echo-image: sha256:...
	Image   string   `json:"image,omitempty"`  // image: registry reference
	Parent  string   `json:"parent,omitempty"` // portfolio parent project
	Tags    []string `json:"tags,omitempty"`   // e.g. team:payments, appid:APP-1, risk:high
	// PreferEcho resolves dependencies through Echo when building the BOM and reports Echo coverage.
	PreferEcho bool      `json:"preferEcho,omitempty"`
	Created    time.Time `json:"created"`
}

// Run is one execution of a source.
type Run struct {
	ID          string       `json:"id"`
	SourceID    string       `json:"sourceId"`
	SourceName  string       `json:"sourceName"`
	Status      string       `json:"status"` // running | succeeded | failed
	Started     time.Time    `json:"started"`
	Finished    time.Time    `json:"finished,omitempty"`
	Components  int          `json:"components"`
	ProjectUUID string       `json:"projectUuid,omitempty"`
	Error       string       `json:"error,omitempty"`
	Echo        *EchoSummary `json:"echo,omitempty"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// EchoSummary is the Echo coverage of a run's components.
type EchoSummary struct {
	Status    string   `json:"status"` // full | partial | none | unknown
	Eligible  int      `json:"eligible"`
	Covered   int      `json:"covered"`
	Unknown   int      `json:"unknown"`
	Uncovered []string `json:"uncovered,omitempty"` // first few, as ecosystem:name@version
}

// Result is what a finished run reports.
type Result struct {
	Components  int
	ProjectUUID string
	Echo        *EchoSummary
	Warnings    []string
}

type data struct {
	Sources []Source `json:"sources"`
	Runs    []Run    `json:"runs"`
}

// Store is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	d    data
}

const maxRuns = 500

// Open loads (or creates) the store file.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied state file
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.d); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s.d, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// NewID returns a short random id.
func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) AddSource(src Source) (Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src.ID, src.Created = NewID(), time.Now().UTC()
	s.d.Sources = append(s.d.Sources, src)
	return src, s.save()
}

func (s *Store) Sources() []Source {
	s.mu.Lock()
	defer s.mu.Unlock()
	// never nil: an empty list must encode as [] (not null) or clients that call .map/.find on it crash
	out := make([]Source, len(s.d.Sources))
	copy(out, s.d.Sources)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) Source(id string) (Source, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.d.Sources {
		if x.ID == id {
			return x, true
		}
	}
	return Source{}, false
}

// SetSourceTags replaces a source's tags.
func (s *Store) SetSourceTags(id string, tags []string) (Source, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Sources {
		if s.d.Sources[i].ID == id {
			s.d.Sources[i].Tags = append([]string(nil), tags...)
			_ = s.save()
			return s.d.Sources[i], true
		}
	}
	return Source{}, false
}

func (s *Store) DeleteSource(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.d.Sources {
		if x.ID == id {
			s.d.Sources = append(s.d.Sources[:i], s.d.Sources[i+1:]...)
			_ = s.save()
			return true
		}
	}
	return false
}

func (s *Store) StartRun(src Source) Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := Run{ID: NewID(), SourceID: src.ID, SourceName: src.Name, Status: "running", Started: time.Now().UTC()}
	s.d.Runs = append(s.d.Runs, r)
	if len(s.d.Runs) > maxRuns {
		s.d.Runs = s.d.Runs[len(s.d.Runs)-maxRuns:]
	}
	_ = s.save()
	return r
}

// FinishRun records the outcome of a run.
func (s *Store) FinishRun(id string, res Result, runErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Runs {
		if s.d.Runs[i].ID != id {
			continue
		}
		r := &s.d.Runs[i]
		r.Finished = time.Now().UTC()
		r.Components, r.ProjectUUID, r.Echo, r.Warnings = res.Components, res.ProjectUUID, res.Echo, res.Warnings
		if runErr != nil {
			r.Status, r.Error = "failed", runErr.Error()
		} else {
			r.Status = "succeeded"
		}
		_ = s.save()
		return
	}
}

// Runs returns runs newest first.
func (s *Store) Runs() []Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Run, len(s.d.Runs))
	for i, r := range s.d.Runs {
		out[len(out)-1-i] = r
	}
	return out
}
