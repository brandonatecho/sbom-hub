// Package hub orchestrates: produce a BOM from a source, then upload it.
package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/buildecho/sbom-hub/internal/dtrack"
	"github.com/buildecho/sbom-hub/internal/echoapi"
	"github.com/buildecho/sbom-hub/internal/generate"
	"github.com/buildecho/sbom-hub/internal/runner"
	"github.com/buildecho/sbom-hub/internal/store"
)

// Config carries connection settings. Secrets come from the environment only.
type Config struct {
	DataDir      string
	DTrackURL    string
	DTrackAPIKey string
	GitHubAPI    string // default https://api.github.com
	GitHubToken  string
	EchoKeyName  string
	EchoKey      string
	EchoAPI      string // default https://api.echohq.com
}

// Hub ties generators, the store and Dependency-Track together.
type Hub struct {
	Cfg   Config
	Gens  *generate.Registry
	Store *store.Store
	Run   runner.Func
}

func New(cfg Config, st *store.Store) *Hub {
	return &Hub{Cfg: cfg, Gens: generate.NewRegistry(), Store: st, Run: runner.Exec}
}

// DT returns a Dependency-Track client or an error if it is not configured.
func (h *Hub) DT() (*dtrack.Client, error) {
	if h.Cfg.DTrackURL == "" {
		return nil, fmt.Errorf("dependency-track is not configured (set SBOMHUB_DTRACK_URL and SBOMHUB_DTRACK_API_KEY)")
	}
	return dtrack.New(h.Cfg.DTrackURL, h.Cfg.DTrackAPIKey), nil
}

var gitURLRe = regexp.MustCompile(`^(https://[^\s]+|ssh://[^\s]+|git@[A-Za-z0-9.-]+:[^\s]+)$`)

// ValidateSource rejects malformed sources before they are stored.
func ValidateSource(s store.Source) error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if s.Version == "" {
		return fmt.Errorf("version is required")
	}
	switch s.Type {
	case store.TypeAuto, store.TypeMaven, store.TypeDotnet:
		if s.Path == "" && s.GitURL == "" {
			return fmt.Errorf("a local path or git URL is required")
		}
		if s.GitURL != "" && !gitURLRe.MatchString(s.GitURL) {
			return fmt.Errorf("git URL must be https://, ssh:// or git@host:path")
		}
		if u, err := url.Parse(s.GitURL); err == nil && u.User != nil && u.Scheme == "https" {
			return fmt.Errorf("do not embed credentials in git URLs; use a credential helper or SSH keys")
		}
	case store.TypeGitHub:
		if !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(s.Repo) {
			return fmt.Errorf("repo must look like owner/name")
		}
	case store.TypeEcho:
		if !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(s.Digest) {
			return fmt.Errorf("digest must look like sha256:<64 hex>")
		}
	default:
		return fmt.Errorf("unknown source type %q", s.Type)
	}
	return nil
}

// BOM produces CycloneDX JSON for a source.
func (h *Hub) BOM(ctx context.Context, s store.Source) ([]byte, error) {
	switch s.Type {
	case store.TypeGitHub:
		api := h.Cfg.GitHubAPI
		if api == "" {
			api = "https://api.github.com"
		}
		b, _, _, err := generate.GitHubSBOM(ctx, http.DefaultClient, api, h.Cfg.GitHubToken, s.Repo)
		return b, err
	case store.TypeEcho:
		if h.Cfg.EchoKey == "" {
			return nil, fmt.Errorf("echo access key not configured (set SBOMHUB_ECHO_KEY_NAME and SBOMHUB_ECHO_KEY)")
		}
		c := echoapi.New(h.Cfg.EchoKeyName, h.Cfg.EchoKey)
		if h.Cfg.EchoAPI != "" {
			c.Base = h.Cfg.EchoAPI
		}
		return c.ImageSBOM(ctx, s.Digest)
	}

	dir := s.Path
	if s.GitURL != "" {
		tmp, err := os.MkdirTemp(h.Cfg.DataDir, "clone-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		// "--" stops option injection; the URL was validated on creation.
		if _, err := h.Run(ctx, "", "git", "clone", "--depth", "1", "--", s.GitURL, tmp); err != nil {
			return nil, fmt.Errorf("clone: %w", err)
		}
		dir = tmp
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var g generate.Generator
	if s.Type == store.TypeAuto {
		g, err = h.Gens.Detect(dir)
	} else {
		g, err = h.Gens.Get(s.Type)
	}
	if err != nil {
		return nil, err
	}
	return g.Generate(ctx, dir)
}

// Execute generates the BOM for s and uploads it to Dependency-Track.
func (h *Hub) Execute(ctx context.Context, s store.Source) (components int, projectUUID string, err error) {
	dt, err := h.DT()
	if err != nil {
		return 0, "", err
	}
	bom, err := h.BOM(ctx, s)
	if err != nil {
		return 0, "", err
	}
	var probe struct {
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(bom, &probe); err != nil {
		return 0, "", fmt.Errorf("generated BOM is not valid JSON: %w", err)
	}
	if s.Parent != "" {
		if err := dt.EnsureParent(ctx, s.Parent, "1"); err != nil {
			return 0, "", fmt.Errorf("ensure parent: %w", err)
		}
	}
	res, err := dt.UploadBOM(ctx, dtrack.Upload{
		ProjectName: s.Name, ProjectVersion: s.Version,
		ParentName: s.Parent, ParentVersion: "1", Tags: s.Tags, BOM: bom,
	})
	if err != nil {
		return 0, "", err
	}
	return len(probe.Components), res.ProjectUUID, nil
}

// SanitizeURL hides credentials in URLs before they are logged or returned.
func SanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	return u.String()
}
