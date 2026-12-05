package echoapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// ErrNotInCatalog means Echo has no record of the package.
var ErrNotInCatalog = errors.New("package not in Echo catalog")

// Package is the subset of Echo's package record used for coverage reporting.
type Package struct {
	Name                 string
	Source               string
	IsVetted             bool
	IsEchoBuilt          bool
	HasMaliciousHistory  bool
	LatestPatchedVersion string
}

// Covered reports whether Echo vets or builds this package. A package can still resolve
// through Echo's index as an upstream passthrough without being covered.
func (p *Package) Covered() bool { return p.IsVetted || p.IsEchoBuilt }

// token returns a cached JWT, exchanging the access key on first use.
func (c *Client) token(ctx context.Context, refresh bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && !refresh {
		return c.jwt, nil
	}
	tb, err := c.get(ctx, "/api/v2/auth/token", true, "")
	if err != nil {
		return "", fmt.Errorf("token exchange: %w", err)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tb, &tok); err != nil || tok.Token == "" {
		return "", errors.New("token exchange returned no token")
	}
	c.jwt = tok.Token
	return c.jwt, nil
}

// Package looks one package up in the Echo catalog. source is one of
// npm, pypi, maven, golang, nuget. A package Echo does not know returns ErrNotInCatalog.
func (c *Client) Package(ctx context.Context, source, name string) (*Package, error) {
	switch source {
	case "npm", "pypi", "maven", "golang", "nuget":
	default:
		return nil, fmt.Errorf("unsupported source %q", source)
	}
	path := "/api/v2/packages/" + source + "/" + url.PathEscape(name)
	for attempt := 0; ; attempt++ {
		tok, err := c.token(ctx, attempt > 0)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		var body struct {
			Name                 string          `json:"name"`
			Source               string          `json:"source"`
			IsVetted             bool            `json:"isVetted"`
			IsEchoBuilt          bool            `json:"isEchoBuilt"`
			HasMaliciousHistory  bool            `json:"hasMaliciousHistory"`
			LatestPatchedVersion json.RawMessage `json:"latestPatchedVersion"`
		}
		code := resp.StatusCode
		if code == http.StatusOK {
			err = json.NewDecoder(resp.Body).Decode(&body)
		}
		_ = resp.Body.Close()
		switch {
		case code == http.StatusUnauthorized && attempt == 0:
			continue // expired JWT: exchange again once
		case code == http.StatusNotFound:
			return nil, ErrNotInCatalog
		case code != http.StatusOK:
			return nil, fmt.Errorf("echo catalog %s/%s: HTTP %d", source, name, code)
		case err != nil:
			return nil, fmt.Errorf("echo catalog %s/%s: %w", source, name, err)
		}
		return &Package{
			Name: body.Name, Source: body.Source, IsVetted: body.IsVetted, IsEchoBuilt: body.IsEchoBuilt,
			HasMaliciousHistory: body.HasMaliciousHistory, LatestPatchedVersion: firstString(body.LatestPatchedVersion),
		}, nil
	}
}

// firstString accepts the API's string-or-array encoding of latestPatchedVersion.
func firstString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var a []string
	if json.Unmarshal(raw, &a) == nil && len(a) > 0 {
		return a[0]
	}
	return ""
}
