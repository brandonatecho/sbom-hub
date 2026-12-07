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
	"sync"
	"time"

	"github.com/brandonatecho/echo-requests/check"
	"github.com/brandonatecho/echo-requests/cover"
	"github.com/brandonatecho/echo-requests/echoreq"
	"github.com/brandonatecho/echo-requests/manifest"
	"github.com/brandonatecho/echo-requests/resolve"
	"github.com/brandonatecho/sbom-hub/internal/dtrack"
	"github.com/brandonatecho/sbom-hub/internal/echoapi"
	"github.com/brandonatecho/sbom-hub/internal/generate"
	"github.com/brandonatecho/sbom-hub/internal/runner"
	"github.com/brandonatecho/sbom-hub/internal/store"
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
	// EchoLibrariesKeyName is the token username (et-N) of the Libraries key. The key itself is read
	// from the SBOMHUB_ECHO_LIBRARIES_KEY environment variable by the generated Maven/NuGet config.
	EchoLibrariesKeyName string
	EchoAPI              string // default https://api.echohq.com
	// NoRegistryCheck skips confirming on the public registries that a version Echo is missing is
	// published, so nothing about missing packages (including private ones) is sent there.
	NoRegistryCheck bool
}

// Hub ties generators, the store and Dependency-Track together.
type Hub struct {
	Cfg Config
	// CfgFn, when set, supplies the configuration on every use, so settings changed at runtime
	// (the web UI's Settings sheet) take effect without a restart. Cfg is used otherwise.
	CfgFn func() Config
	Gens  *generate.Registry
	Store *store.Store
	Run   runner.Func

	vulnMu sync.Mutex
	vulnAt time.Time
	vuln   VulnData
}

// Config returns the current configuration.
func (h *Hub) Config() Config {
	if h.CfgFn != nil {
		return h.CfgFn()
	}
	return h.Cfg
}

// ResetCaches forgets cached answers that depend on configuration (after a settings change).
func (h *Hub) ResetCaches() {
	h.vulnMu.Lock()
	h.vulnAt = time.Time{}
	h.vulnMu.Unlock()
}

func New(cfg Config, st *store.Store) *Hub {
	return &Hub{Cfg: cfg, Gens: generate.NewRegistry(), Store: st, Run: runner.Exec}
}

// DT returns a Dependency-Track client or an error if it is not configured.
func (h *Hub) DT() (*dtrack.Client, error) {
	if h.Config().DTrackURL == "" {
		return nil, fmt.Errorf("dependency-track is not configured (set SBOMHUB_DTRACK_URL and SBOMHUB_DTRACK_API_KEY)")
	}
	return dtrack.New(h.Config().DTrackURL, h.Config().DTrackAPIKey), nil
}

var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)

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
	case store.TypeImage:
		if !imageRefRe.MatchString(s.Image) {
			return fmt.Errorf("image must be a registry reference such as ghcr.io/org/app:1.2")
		}
	case store.TypeAuto, store.TypeMaven, store.TypeDotnet, store.TypeSyft:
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
		api := h.Config().GitHubAPI
		if api == "" {
			api = "https://api.github.com"
		}
		b, _, _, err := generate.GitHubSBOM(ctx, http.DefaultClient, api, h.Config().GitHubToken, s.Repo)
		return b, err
	case store.TypeEcho:
		if h.Config().EchoKey == "" {
			return nil, fmt.Errorf("echo access key not configured (set SBOMHUB_ECHO_KEY_NAME and SBOMHUB_ECHO_KEY)")
		}
		c := echoapi.New(h.Config().EchoKeyName, h.Config().EchoKey)
		if h.Config().EchoAPI != "" {
			c.Base = h.Config().EchoAPI
		}
		return c.ImageSBOM(ctx, s.Digest)
	}

	if s.Type == store.TypeImage {
		g, err := h.Gens.Get("syft")
		if err != nil {
			return nil, err
		}
		return g.(*generate.Syft).ScanImage(ctx, s.Image)
	}

	dir := s.Path
	if s.GitURL != "" {
		tmp, err := os.MkdirTemp(h.Config().DataDir, "clone-")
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
	if fi, err := os.Stat(dir); err != nil || (!fi.IsDir() && s.Type != store.TypeSyft) {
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

// echoCatalog returns a catalog client when the platform key is configured.
func (h *Hub) echoCatalog() *echoapi.Client {
	if h.Config().EchoKey == "" {
		return nil
	}
	c := echoapi.New(h.Config().EchoKeyName, h.Config().EchoKey)
	if h.Config().EchoAPI != "" {
		c.Base = h.Config().EchoAPI
	}
	return c
}

// Coverage checks a BOM's components against the Echo catalog.
func (h *Hub) Coverage(ctx context.Context, bom []byte) (*cover.Report, error) {
	c := h.echoCatalog()
	if c == nil {
		return nil, fmt.Errorf("echo access key not configured (set SBOMHUB_ECHO_KEY_NAME and SBOMHUB_ECHO_KEY)")
	}
	return cover.Analyze(ctx, bom, c.Package, 8)
}

// Summarize condenses a coverage report for storage and display.
func Summarize(r *cover.Report) *store.EchoSummary {
	s := &store.EchoSummary{Status: r.Status(), Eligible: r.Eligible, Covered: r.Covered, Unknown: r.Unknown}
	for _, it := range r.Items {
		if it.Covered || it.Error != "" || len(s.Uncovered) >= 25 {
			continue
		}
		s.Uncovered = append(s.Uncovered, fmt.Sprintf("%s:%s@%s", it.Source, it.Name, it.Version))
	}
	return s
}

// Execute generates the BOM for s and uploads it to Dependency-Track. With
// s.PreferEcho, dependency resolution is routed through Echo where the
// generator supports it and the BOM's components are checked against Echo's catalog.
func (h *Hub) Execute(ctx context.Context, s store.Source) (store.Result, error) {
	var res store.Result
	warn := func(m string) { res.Warnings = append(res.Warnings, m) }
	dt, err := h.DT()
	if err != nil {
		return res, err
	}
	if s.PreferEcho {
		if h.Config().EchoLibrariesKeyName != "" {
			ctx = generate.WithEchoRouting(ctx, generate.EchoRouting{Username: h.Config().EchoLibrariesKeyName})
		} else {
			warn("prefer-echo: SBOMHUB_ECHO_LIBRARIES_KEY_NAME is not set, so the build was not routed through Echo")
		}
		ctx = generate.WithWarn(ctx, warn)
	}
	bom, err := h.BOM(ctx, s)
	if err != nil {
		return res, err
	}
	var probe struct {
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(bom, &probe); err != nil {
		return res, fmt.Errorf("generated BOM is not valid JSON: %w", err)
	}
	res.Components = len(probe.Components)
	if res.Components == 0 {
		// Generators can exit 0 with an empty BOM when dependency restore failed (seen with dotnet-cyclonedx).
		warn("the generated SBOM has no components; if the project has dependencies, its restore probably failed")
	}
	tags := append([]string(nil), s.Tags...)
	if s.PreferEcho {
		if rep, err := h.Coverage(ctx, bom); err != nil {
			warn("prefer-echo: coverage not checked: " + err.Error())
		} else {
			res.Echo = Summarize(rep)
			tags = append(tags, "echo:"+res.Echo.Status)
		}
	}
	if s.Parent != "" {
		if err := dt.EnsureParent(ctx, s.Parent, "1"); err != nil {
			return res, fmt.Errorf("ensure parent: %w", err)
		}
	}
	up, err := dt.UploadBOM(ctx, dtrack.Upload{
		ProjectName: s.Name, ProjectVersion: s.Version,
		ParentName: s.Parent, ParentVersion: "1", Tags: tags, BOM: bom,
	})
	if err != nil {
		return res, err
	}
	res.ProjectUUID = up.ProjectUUID
	return res, nil
}

// VulnData says whether Dependency-Track has vulnerability data for the ecosystems SBOM Hub
// scans most. NuGet and Maven advisories come from the OSV data source; Dependency-Track's
// default NVD data matches them poorly, so without OSV their findings are missing or incomplete.
type VulnData struct {
	Checked bool `json:"checked"` // false when the check could not be made (no access, unreachable)
	NuGet   bool `json:"nuget"`
	Maven   bool `json:"maven"`
}

// Well-known advisories used as canaries: Newtonsoft.Json (NuGet) and Log4Shell (Maven).
const (
	canaryNuGet = "GHSA-5crp-9r3c-p9vr"
	canaryMaven = "GHSA-jfh8-c2jp-5v3q"
)

// CheckVulnData looks for the canary advisories, caching the answer briefly.
func (h *Hub) CheckVulnData(ctx context.Context) VulnData {
	h.vulnMu.Lock()
	defer h.vulnMu.Unlock()
	if time.Since(h.vulnAt) < time.Minute && h.vulnAt != (time.Time{}) {
		return h.vuln
	}
	var v VulnData
	if dt, err := h.DT(); err == nil {
		n, e1 := dt.HasAdvisory(ctx, "GITHUB", canaryNuGet)
		m, e2 := dt.HasAdvisory(ctx, "GITHUB", canaryMaven)
		if e1 == nil && e2 == nil {
			v = VulnData{Checked: true, NuGet: n, Maven: m}
		}
	}
	h.vuln, h.vulnAt = v, time.Now()
	return v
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

// RequestOutcome is what checking a project's packages against Echo found, and what asking Echo
// for the missing ones did (or, without submit, would do).
type RequestOutcome struct {
	Report *check.Report `json:"report"`
	Filing *check.Filing `json:"filing"`
	// FilingAs says who a request is filed for (the access key's owner); empty when there is nothing to file.
	FilingAs string `json:"filingAs,omitempty"`
}

// RequestUncovered checks each library in purls, at the version the SBOM records, against Echo's
// catalog, and asks Echo to add the versions it does not have, leaving out anything already
// requested. Versions Echo is reviewing or blocks, and lookups that failed, are never requested.
// Without submit it only reports what it would file.
func (h *Hub) RequestUncovered(ctx context.Context, purls []string, submit bool) (*RequestOutcome, error) {
	c := h.echoCatalog()
	if c == nil {
		return nil, fmt.Errorf("echo access key not configured (set SBOMHUB_ECHO_KEY_NAME and SBOMHUB_ECHO_KEY)")
	}
	res := &manifest.Result{File: "SBOM", Format: "CycloneDX SBOM"}
	seen := map[cover.Ref]bool{}
	for _, p := range purls {
		if r, ok := cover.ParsePurl(p); ok && !seen[r] {
			seen[r] = true
			res.Deps = append(res.Deps, manifest.Dep{Source: r.Source, Name: r.Name, Version: r.Version, File: "SBOM"})
		}
	}
	noLatest := func(context.Context, string, string) (string, error) {
		return "", fmt.Errorf("the SBOM records no version for it")
	}
	chk := &check.Checker{Echo: c.Client, Latest: noLatest}
	if !h.Config().NoRegistryCheck {
		chk.Upstream = resolve.New().Exists // Echo only builds public packages: confirm the version is published
	}
	rep := chk.Check(ctx, []*manifest.Result{res})
	filing, err := check.Request(ctx, c.Client, rep, submit)
	out := &RequestOutcome{Report: rep, Filing: filing}
	if filing != nil && (len(filing.ToFile) > 0 || len(filing.Filed) > 0) {
		out.FilingAs = echoreq.FilingAs(ctx, c.Client)
	}
	return out, err
}

// RequestUncoveredProject is RequestUncovered for the components of a Dependency-Track project.
func (h *Hub) RequestUncoveredProject(ctx context.Context, projectUUID string, submit bool) (*RequestOutcome, error) {
	if !uuidRe.MatchString(projectUUID) {
		return nil, fmt.Errorf("invalid project id")
	}
	dt, err := h.DT()
	if err != nil {
		return nil, err
	}
	comps, err := dt.Components(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	purls := make([]string, len(comps))
	for i, c := range comps {
		purls[i] = c.Purl
	}
	return h.RequestUncovered(ctx, purls, submit)
}
