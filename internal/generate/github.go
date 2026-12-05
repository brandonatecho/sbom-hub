package generate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
)

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// GitHubSBOM fetches GitHub's dependency-graph SBOM export (SPDX) for a repo
// and returns it as CycloneDX. apiBase is "https://api.github.com" for
// github.com or "https://HOST/api/v3" for GitHub Enterprise Server.
func GitHubSBOM(ctx context.Context, hc *http.Client, apiBase, token, repo string) ([]byte, int, int, error) {
	if !repoRe.MatchString(repo) {
		return nil, 0, 0, fmt.Errorf("repo must look like owner/name")
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	u, err := url.JoinPath(apiBase, "repos", repo, "dependency-graph", "sbom")
	if err != nil {
		return nil, 0, 0, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, 0, fmt.Errorf("github sbom export for %s: HTTP %d", repo, resp.StatusCode)
	}
	var env struct {
		SBOM json.RawMessage `json:"sbom"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.SBOM) == 0 {
		return nil, 0, 0, fmt.Errorf("unexpected github sbom response")
	}
	return SPDXToCycloneDX(env.SBOM, repo)
}
