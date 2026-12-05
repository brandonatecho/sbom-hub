// Package echoapi fetches SBOMs for Echo-served container images.
package echoapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const defaultBase = "https://api.echohq.com"

var digestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// Client authenticates with an Echo access key (key name + secret).
type Client struct {
	Base    string
	KeyName string
	Key     string
	HTTP    *http.Client
}

func New(keyName, key string) *Client {
	return &Client{Base: defaultBase, KeyName: keyName, Key: key, HTTP: http.DefaultClient}
}

func (c *Client) get(ctx context.Context, path string, basic bool, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	if basic {
		req.SetBasicAuth(c.KeyName, c.Key)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("echo api %s: HTTP %d", path, resp.StatusCode)
	}
	return b, nil
}

// ImageSBOM returns the CycloneDX SBOM for an image digest (sha256:...).
func (c *Client) ImageSBOM(ctx context.Context, digest string) ([]byte, error) {
	if !digestRe.MatchString(digest) {
		return nil, fmt.Errorf("digest must look like sha256:<64 hex>")
	}
	tb, err := c.get(ctx, "/api/v2/auth/token", true, "")
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tb, &tok); err != nil || tok.Token == "" {
		return nil, fmt.Errorf("token exchange returned no token")
	}
	lb, err := c.get(ctx, "/api/v2/images/"+url.PathEscape(digest)+"/sboms", false, tok.Token)
	if err != nil {
		return nil, err
	}
	var refs []struct {
		SBOMType   []string        `json:"-"`
		RawType    json.RawMessage `json:"sbomType"`
		SBOMDigest string          `json:"sbomDigest"`
	}
	if err := json.Unmarshal(lb, &refs); err != nil {
		return nil, fmt.Errorf("parse sbom list: %w", err)
	}
	for _, r := range refs {
		if strings.Contains(string(r.RawType), "cyclonedx") {
			return c.get(ctx, "/api/v2/images/"+url.PathEscape(digest)+"/sbom/"+url.PathEscape(r.SBOMDigest)+"/download", false, tok.Token)
		}
	}
	return nil, fmt.Errorf("no CycloneDX SBOM published for %s", digest)
}
