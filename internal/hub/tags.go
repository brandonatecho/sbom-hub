package hub

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/brandonatecho/sbom-hub/internal/store"
)

// autoTagPrefix marks tags SBOM Hub sets itself (the Echo coverage tags); users cannot edit them
// and they survive a tag edit.
const autoTagPrefix = "echo:"

// NormalizeTags trims, drops blanks, removes case-insensitive duplicates and rejects tags that
// cannot be stored safely. Dependency-Track lower-cases tags, so "Team:X" and "team:x" are one tag.
func NormalizeTags(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if len(t) > 100 {
			return nil, fmt.Errorf("tag %q is longer than 100 characters", t[:20]+"…")
		}
		for _, r := range t {
			if unicode.IsControl(r) || r == ',' {
				return nil, fmt.Errorf("tag %q contains a comma or control character", t)
			}
		}
		if strings.HasPrefix(strings.ToLower(t), autoTagPrefix) {
			return nil, fmt.Errorf("tags starting with %q are set automatically from Echo coverage and cannot be edited", autoTagPrefix)
		}
		if k := strings.ToLower(t); !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("at most 50 tags")
	}
	return out, nil
}

// TagsResult says what a tag edit changed.
type TagsResult struct {
	Tags           []string `json:"tags"`
	SourceUpdated  bool     `json:"sourceUpdated"`
	ProjectUpdated bool     `json:"projectUpdated"`
	Note           string   `json:"note,omitempty"`
}

// SetTags replaces the editable tags of a source and of its Dependency-Track project, so the two
// stay in step: tags on a source are re-applied on every run, so editing only the project would
// be undone by the next run. Either id may be empty; the other is looked up. Tags that SBOM Hub
// manages itself (echo:*) are preserved on the project.
func (h *Hub) SetTags(ctx context.Context, sourceID, projectUUID string, tags []string) (*TagsResult, error) {
	tags, err := NormalizeTags(tags)
	if err != nil {
		return nil, err
	}
	res := &TagsResult{Tags: tags}
	dt, dtErr := h.DT()

	var src *store.Source
	if sourceID != "" && h.Store != nil {
		s, ok := h.Store.Source(sourceID)
		if !ok {
			return nil, fmt.Errorf("source not found")
		}
		src = &s
	}

	// Find the project from the source's newest successful run, or by name and version.
	if projectUUID == "" && src != nil {
		for _, r := range h.Store.Runs() { // newest first
			if r.SourceID == src.ID && r.Status == "succeeded" && r.ProjectUUID != "" {
				projectUUID = r.ProjectUUID
				break
			}
		}
		if projectUUID == "" && dtErr == nil {
			if p, err := dt.LookupProject(ctx, src.Name, src.Version); err == nil && p != nil {
				projectUUID = p.UUID
			}
		}
	}

	// Find the source for a project (edits from the Inventory tab).
	if src == nil && projectUUID != "" && h.Store != nil {
		for _, r := range h.Store.Runs() {
			if r.ProjectUUID == projectUUID {
				if s, ok := h.Store.Source(r.SourceID); ok {
					src = &s
					break
				}
			}
		}
		if src == nil && dtErr == nil {
			if p, err := dt.GetProject(ctx, projectUUID); err == nil {
				for _, s := range h.Store.Sources() {
					if s.Name == p.Name && s.Version == p.Version {
						s := s
						src = &s
						break
					}
				}
			}
		}
	}

	if src != nil && h.Store != nil {
		if _, ok := h.Store.SetSourceTags(src.ID, tags); ok {
			res.SourceUpdated = true
		}
	}

	switch {
	case projectUUID == "":
		res.Note = "Saved on the source. It has not been uploaded yet; the tags are applied on its next run."
	case dtErr != nil:
		res.Note = "Saved on the source, but Dependency-Track is not configured, so its project was not updated."
	default:
		p, err := dt.GetProject(ctx, projectUUID)
		if err != nil {
			return res, fmt.Errorf("read project: %w", err)
		}
		final := append([]string(nil), tags...)
		for _, t := range p.Tags {
			if strings.HasPrefix(strings.ToLower(t.Name), autoTagPrefix) {
				final = append(final, t.Name)
			}
		}
		if err := dt.SetProjectTags(ctx, projectUUID, final); err != nil {
			return res, fmt.Errorf("update project tags: %w", err)
		}
		res.ProjectUpdated = true
	}
	return res, nil
}
