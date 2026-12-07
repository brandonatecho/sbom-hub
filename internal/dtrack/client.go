// Package dtrack is a minimal OWASP Dependency-Track API client.
package dtrack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Client talks to a Dependency-Track API server using a team API key.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
}

// New returns a client. baseURL is the API server root, e.g. http://localhost:8080.
func New(baseURL, apiKey string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey, HTTP: http.DefaultClient}
}

// Upload describes one BOM submission.
type Upload struct {
	ProjectName    string
	ProjectVersion string
	ParentName     string // optional portfolio parent
	ParentVersion  string
	Tags           []string
	BOM            []byte
}

// UploadResult is Dependency-Track's processing token and project id.
type UploadResult struct {
	Token       string `json:"token"`
	ProjectUUID string `json:"projectUuid"`
}

// UploadBOM creates the project if needed and submits the BOM.
func (c *Client) UploadBOM(ctx context.Context, u Upload) (*UploadResult, error) {
	type tag struct {
		Name string `json:"name"`
	}
	payload := map[string]any{
		"projectName":    u.ProjectName,
		"projectVersion": u.ProjectVersion,
		"autoCreate":     true,
		"bom":            base64.StdEncoding.EncodeToString(u.BOM),
	}
	if u.ParentName != "" {
		payload["parentName"] = u.ParentName
		payload["parentVersion"] = u.ParentVersion
	}
	if len(u.Tags) > 0 {
		tags := make([]tag, len(u.Tags))
		for i, t := range u.Tags {
			tags[i] = tag{t}
		}
		payload["projectTags"] = tags
	}
	var res UploadResult
	if err := c.do(ctx, http.MethodPut, "/api/v1/bom", payload, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// EnsureParent creates a parent portfolio project if it does not exist.
func (c *Client) EnsureParent(ctx context.Context, name, version string) error {
	q := url.Values{"name": {name}, "version": {version}}
	err := c.do(ctx, http.MethodGet, "/api/v1/project/lookup?"+q.Encode(), nil, nil)
	if err == nil {
		return nil
	}
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusNotFound {
		return err
	}
	return c.do(ctx, http.MethodPut, "/api/v1/project",
		map[string]any{"name": name, "version": version, "classifier": "APPLICATION", "active": true}, nil)
}

// Version returns the server version; it also validates URL and key.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct {
		Version string `json:"version"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/version", nil, &v); err != nil {
		return "", err
	}
	return v.Version, nil
}

// GetProject fetches one project, including its tags.
func (c *Client) GetProject(ctx context.Context, uuid string) (*Project, error) {
	var p Project
	if err := c.do(ctx, http.MethodGet, "/api/v1/project/"+url.PathEscape(uuid), nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// LookupProject finds a project by name and version, or returns nil when there is none.
func (c *Client) LookupProject(ctx context.Context, name, version string) (*Project, error) {
	q := url.Values{"name": {name}, "version": {version}}
	var p Project
	err := c.do(ctx, http.MethodGet, "/api/v1/project/lookup?"+q.Encode(), nil, &p)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// SetProjectTags replaces a project's tags (a partial update: other fields are untouched).
// It needs the PORTFOLIO_MANAGEMENT permission.
func (c *Client) SetProjectTags(ctx context.Context, uuid string, tags []string) error {
	type tag struct {
		Name string `json:"name"`
	}
	ts := make([]tag, len(tags))
	for i, t := range tags {
		ts[i] = tag{t}
	}
	return c.do(ctx, http.MethodPatch, "/api/v1/project/"+url.PathEscape(uuid), map[string]any{"tags": ts}, nil)
}

// Project is the subset of a Dependency-Track project the UI shows.
type Project struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Tags    []struct {
		Name string `json:"name"`
	} `json:"tags"`
	// Parent is the portfolio project this one is grouped under, if any.
	Parent *struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"parent"`
	Metrics *struct {
		Components      int `json:"components"`
		Vulnerabilities int `json:"vulnerabilities"`
		Critical        int `json:"critical"`
		High            int `json:"high"`
		Medium          int `json:"medium"`
		Low             int `json:"low"`
	} `json:"metrics"`
}

// Projects lists projects (first page, up to 100).
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	var ps []Project
	if err := c.do(ctx, http.MethodGet, "/api/v1/project?pageSize=100", nil, &ps); err != nil {
		return nil, err
	}
	return ps, nil
}

// Component is one component of a project's SBOM as Dependency-Track stores it.
type Component struct {
	UUID            string `json:"uuid"`
	Group           string `json:"group"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Purl            string `json:"purl"`
	License         string `json:"license"`
	ResolvedLicense *struct {
		LicenseID string `json:"licenseId"`
		Name      string `json:"name"`
	} `json:"resolvedLicense"`
	IsInternal bool `json:"isInternal"`
}

// LicenseName returns the best available license label, or "" when unknown.
func (c Component) LicenseName() string {
	switch {
	case c.ResolvedLicense != nil && c.ResolvedLicense.LicenseID != "":
		return c.ResolvedLicense.LicenseID
	case c.ResolvedLicense != nil:
		return c.ResolvedLicense.Name
	case strings.HasPrefix(c.License, "Unknown"):
		return ""
	}
	return c.License
}

// Finding is one vulnerability matched to one component.
type Finding struct {
	Component struct {
		UUID string `json:"uuid"`
	} `json:"component"`
	Vulnerability struct {
		VulnID   string  `json:"vulnId"`
		Source   string  `json:"source"`
		Severity string  `json:"severity"`
		CVSS     float64 `json:"cvssV3BaseScore"`
		Aliases  []struct {
			CveID  string `json:"cveId"`
			GhsaID string `json:"ghsaId"`
		} `json:"aliases"`
	} `json:"vulnerability"`
	Analysis struct {
		IsSuppressed bool `json:"isSuppressed"`
	} `json:"analysis"`
}

// pages fetches every page of a paginated list endpoint (Dependency-Track reports the total in
// the X-Total-Count header).
func (c *Client) pages(ctx context.Context, path string) ([]json.RawMessage, error) {
	const size = 200
	var all []json.RawMessage
	for page := 1; page <= 500; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%s%spageSize=%d&pageNumber=%d", c.BaseURL, path, sep, size, page), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Api-Key", c.APIKey)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		_ = resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return nil, &HTTPError{Status: resp.StatusCode, Body: string(data[:min(len(data), 300)])}
		}
		var batch []json.RawMessage
		if err := json.Unmarshal(data, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		total, _ := strconv.Atoi(resp.Header.Get("X-Total-Count"))
		if len(batch) < size || (total > 0 && len(all) >= total) {
			break
		}
	}
	return all, nil
}

// Components lists every component of a project.
func (c *Client) Components(ctx context.Context, projectUUID string) ([]Component, error) {
	raw, err := c.pages(ctx, "/api/v1/component/project/"+url.PathEscape(projectUUID))
	if err != nil {
		return nil, err
	}
	out := make([]Component, 0, len(raw))
	for _, r := range raw {
		var comp Component
		if err := json.Unmarshal(r, &comp); err != nil {
			return nil, err
		}
		out = append(out, comp)
	}
	return out, nil
}

// Findings lists the unsuppressed vulnerabilities of a project. It needs the
// VIEW_VULNERABILITY permission; without it Dependency-Track answers 403.
func (c *Client) Findings(ctx context.Context, projectUUID string) ([]Finding, error) {
	var fs []Finding
	if err := c.do(ctx, http.MethodGet, "/api/v1/finding/project/"+url.PathEscape(projectUUID)+"?suppressed=false", nil, &fs); err != nil {
		return nil, err
	}
	out := fs[:0]
	for _, f := range fs {
		if !f.Analysis.IsSuppressed {
			out = append(out, f)
		}
	}
	return out, nil
}

// HasAdvisory reports whether Dependency-Track holds the advisory source/id (for example
// GITHUB/GHSA-...). It is used as a canary for whether a vulnerability data source such as OSV
// has been mirrored, because the settings themselves need admin rights that SBOM Hub's key lacks.
func (c *Client) HasAdvisory(ctx context.Context, source, id string) (bool, error) {
	err := c.do(ctx, http.MethodGet, "/api/v1/vulnerability/source/"+url.PathEscape(source)+"/vuln/"+url.PathEscape(id), nil, nil)
	if err == nil {
		return true, nil
	}
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return false, nil
	}
	return false, err
}

// HTTPError is a non-2xx response from Dependency-Track.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("dependency-track: HTTP %d: %s", e.Status, e.Body)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.APIKey != "" {
		req.Header.Set("X-Api-Key", c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return &HTTPError{Status: resp.StatusCode, Body: msg}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
