package generate

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
)

type spdxDoc struct {
	SPDXVersion string `json:"spdxVersion"`
	Packages    []struct {
		Name             string `json:"name"`
		VersionInfo      string `json:"versionInfo"`
		LicenseConcluded string `json:"licenseConcluded"`
		ExternalRefs     []struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

// SPDXToCycloneDX converts an SPDX 2.x JSON document (such as GitHub's
// dependency-graph SBOM export) into a CycloneDX 1.5 BOM. Dependency-Track
// only ingests CycloneDX. Packages without a purl cannot be matched against
// vulnerability data and are skipped; the skipped count is returned.
func SPDXToCycloneDX(spdx []byte, appName string) (bom []byte, components, skipped int, err error) {
	var in spdxDoc
	if err = json.Unmarshal(spdx, &in); err != nil {
		return nil, 0, 0, fmt.Errorf("parse spdx: %w", err)
	}
	if in.SPDXVersion == "" {
		return nil, 0, 0, fmt.Errorf("not an SPDX document (spdxVersion missing)")
	}
	comps := make([]map[string]any, 0, len(in.Packages))
	for _, p := range in.Packages {
		purl := ""
		for _, r := range p.ExternalRefs {
			if r.ReferenceType == "purl" {
				purl = r.ReferenceLocator
				break
			}
		}
		if purl == "" {
			skipped++
			continue
		}
		c := map[string]any{"type": "library", "bom-ref": purl, "name": p.Name, "purl": purl}
		if p.VersionInfo != "" {
			c["version"] = p.VersionInfo
		}
		if l := p.LicenseConcluded; l != "" && l != "NOASSERTION" && l != "NONE" {
			c["licenses"] = []map[string]string{{"expression": l}}
		}
		comps = append(comps, c)
	}
	var u [16]byte
	if _, err = rand.Read(u[:]); err != nil {
		return nil, 0, 0, err
	}
	u[6], u[8] = (u[6]&0x0f)|0x40, (u[8]&0x3f)|0x80
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:]),
		"version":      1,
		"metadata":     map[string]any{"component": map[string]any{"type": "application", "name": appName}},
		"components":   comps,
	}
	bom, err = json.Marshal(doc)
	return bom, len(comps), skipped, err
}
