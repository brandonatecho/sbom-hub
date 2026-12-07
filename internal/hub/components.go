package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/brandonatecho/sbom-hub/internal/dtrack"
	"github.com/brandonatecho/sbom-hub/internal/echocover"
)

// ValidUUID reports whether s looks like a Dependency-Track project id.
func ValidUUID(s string) bool { return uuidRe.MatchString(s) }

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// VulnItem is one vulnerability on one component.
type VulnItem struct {
	ID       string  `json:"id"`
	Source   string  `json:"source"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score,omitempty"`
	CVE      string  `json:"cve,omitempty"` // a CVE alias, when the advisory has one
}

// EchoView is how Echo relates to one component.
type EchoView struct {
	Status        string `json:"status"` // covered | not-covered | unknown
	EchoBuilt     bool   `json:"echoBuilt,omitempty"`
	LatestPatched string `json:"latestPatched,omitempty"`
}

// ComponentView is one row of the per-component UI.
type ComponentView struct {
	Name      string     `json:"name"`
	Group     string     `json:"group,omitempty"`
	Version   string     `json:"version"`
	Purl      string     `json:"purl,omitempty"`
	Ecosystem string     `json:"ecosystem"`
	License   string     `json:"license,omitempty"`
	Vulns     []VulnItem `json:"vulns"`
	Echo      *EchoView  `json:"echo,omitempty"`
}

// ComponentsResult is the per-component view of a project.
type ComponentsResult struct {
	Components []ComponentView `json:"components"`
	// VulnAccess is false when Dependency-Track refused to list findings (the API key lacks
	// VIEW_VULNERABILITY); the vulnerability columns are then unknown, not empty.
	VulnAccess  bool     `json:"vulnAccess"`
	EchoChecked bool     `json:"echoChecked"`
	Warnings    []string `json:"warnings,omitempty"`
}

var sevRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

func rank(s string) int {
	if r, ok := sevRank[strings.ToUpper(s)]; ok {
		return r
	}
	return 4
}

func ecosystem(purl string) string {
	if r, ok := echocover.ParsePurl(purl); ok {
		return r.Source
	}
	if t, ok := strings.CutPrefix(purl, "pkg:"); ok {
		t, _, _ = strings.Cut(t, "/")
		return t
	}
	return "other"
}

// ProjectComponents joins a project's components with its vulnerability findings and,
// when withEcho is set and an Echo key is configured, Echo catalog coverage.
func (h *Hub) ProjectComponents(ctx context.Context, projectUUID string, withEcho bool) (*ComponentsResult, error) {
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
	res := &ComponentsResult{VulnAccess: true, Components: make([]ComponentView, 0, len(comps))}

	byComp := map[string][]VulnItem{}
	findings, ferr := dt.Findings(ctx, projectUUID)
	var he *dtrack.HTTPError
	switch {
	case errors.As(ferr, &he) && he.Status == http.StatusForbidden:
		res.VulnAccess = false
		res.Warnings = append(res.Warnings, "Vulnerabilities are hidden: give the Dependency-Track API key's team the VIEW_VULNERABILITY permission.")
	case ferr != nil:
		res.VulnAccess = false
		res.Warnings = append(res.Warnings, "Could not read vulnerabilities: "+ferr.Error())
	default:
		for _, f := range findings {
			v := VulnItem{ID: f.Vulnerability.VulnID, Source: f.Vulnerability.Source, Severity: strings.ToUpper(f.Vulnerability.Severity), Score: f.Vulnerability.CVSS}
			for _, a := range f.Vulnerability.Aliases {
				if a.CveID != "" {
					v.CVE = a.CveID
					break
				}
			}
			byComp[f.Component.UUID] = append(byComp[f.Component.UUID], v)
		}
	}

	var echo map[string]echocover.Item
	if withEcho {
		if c := h.echoCatalog(); c == nil {
			res.Warnings = append(res.Warnings, "Echo coverage not shown: Echo access key is not configured.")
		} else {
			purls := make([]string, len(comps))
			for i, c := range comps {
				purls[i] = c.Purl
			}
			rep, err := echocover.AnalyzePurls(ctx, purls, c.Package, 8)
			if err != nil {
				res.Warnings = append(res.Warnings, "Echo coverage not shown: "+err.Error())
			} else {
				res.EchoChecked = true
				echo = map[string]echocover.Item{}
				for _, it := range rep.Items {
					echo[it.Source+"\x00"+it.Name+"\x00"+it.Version] = it
				}
			}
		}
	}

	for _, c := range comps {
		cv := ComponentView{Name: c.Name, Group: c.Group, Version: c.Version, Purl: c.Purl, Ecosystem: ecosystem(c.Purl), License: c.LicenseName()}
		cv.Vulns = byComp[c.UUID]
		if cv.Vulns == nil {
			cv.Vulns = []VulnItem{}
		}
		sort.SliceStable(cv.Vulns, func(i, j int) bool {
			if ri, rj := rank(cv.Vulns[i].Severity), rank(cv.Vulns[j].Severity); ri != rj {
				return ri < rj
			}
			return cv.Vulns[i].Score > cv.Vulns[j].Score
		})
		if res.EchoChecked {
			if r, ok := echocover.ParsePurl(c.Purl); ok {
				it := echo[r.Source+"\x00"+r.Name+"\x00"+r.Version]
				ev := &EchoView{Status: "not-covered", EchoBuilt: it.EchoBuilt, LatestPatched: it.LatestPatched}
				switch {
				case it.Error != "":
					ev.Status = "unknown"
				case it.Covered:
					ev.Status = "covered"
				}
				cv.Echo = ev
			}
		}
		res.Components = append(res.Components, cv)
	}
	// worst first, then name
	sort.SliceStable(res.Components, func(i, j int) bool {
		a, b := res.Components[i], res.Components[j]
		ra, rb := 5, 5
		if len(a.Vulns) > 0 {
			ra = rank(a.Vulns[0].Severity)
		}
		if len(b.Vulns) > 0 {
			rb = rank(b.Vulns[0].Severity)
		}
		if ra != rb {
			return ra < rb
		}
		if len(a.Vulns) != len(b.Vulns) {
			return len(a.Vulns) > len(b.Vulns)
		}
		return strings.ToLower(a.Group+a.Name) < strings.ToLower(b.Group+b.Name)
	})
	return res, nil
}
