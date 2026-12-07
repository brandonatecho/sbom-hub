// Package echoapi fetches SBOMs for Echo-served container images. Authentication, the catalog and
// artifact requests live in github.com/brandonatecho/echo-requests/echoreq, which this wraps.
package echoapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/brandonatecho/echo-requests/echoreq"
)

var digestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// ErrNotInCatalog means Echo has no record of the package.
var ErrNotInCatalog = echoreq.ErrNotInCatalog

// Package is the subset of Echo's package record used for coverage reporting.
type Package = echoreq.Package

// Client authenticates with an Echo access key (key name + secret). The embedded echoreq.Client
// provides the catalog lookups and artifact requests (and the Base, KeyName, Key and HTTP fields).
type Client struct {
	*echoreq.Client
}

func New(keyName, key string) *Client { return &Client{echoreq.New(keyName, key)} }

// ImageSBOM returns the CycloneDX SBOM for an image digest (sha256:...).
func (c *Client) ImageSBOM(ctx context.Context, digest string) ([]byte, error) {
	if !digestRe.MatchString(digest) {
		return nil, fmt.Errorf("digest must look like sha256:<64 hex>")
	}
	lb, err := c.Do(ctx, http.MethodGet, "/api/v2/images/"+url.PathEscape(digest)+"/sboms", nil)
	if err != nil {
		return nil, err
	}
	var refs []struct {
		RawType    json.RawMessage `json:"sbomType"`
		SBOMDigest string          `json:"sbomDigest"`
	}
	if err := json.Unmarshal(lb, &refs); err != nil {
		return nil, fmt.Errorf("parse sbom list: %w", err)
	}
	for _, r := range refs {
		if strings.Contains(string(r.RawType), "cyclonedx") {
			return c.Do(ctx, http.MethodGet, "/api/v2/images/"+url.PathEscape(digest)+"/sbom/"+url.PathEscape(r.SBOMDigest)+"/download", nil)
		}
	}
	return nil, fmt.Errorf("no CycloneDX SBOM published for %s", digest)
}
