package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID     string `json:"cveID"`
		DateAdded string `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

// ParseKEV extracts CVE entries from the CISA KEV JSON catalog.
func ParseKEV(b []byte) ([]store.KEVEntry, error) {
	var cat kevCatalog
	if err := json.Unmarshal(b, &cat); err != nil {
		return nil, fmt.Errorf("decode kev catalog: %w", err)
	}
	if cat.Vulnerabilities == nil {
		return nil, fmt.Errorf("kev catalog has no vulnerabilities list")
	}
	out := make([]store.KEVEntry, 0, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CVEID == "" {
			continue
		}
		out = append(out, store.KEVEntry{CVEID: v.CVEID, DateAdded: v.DateAdded})
	}
	return out, nil
}

func (s *Syncer) syncKEV(ctx context.Context, now time.Time) error {
	b, err := s.fetch(ctx, "GET", s.opts.KEVURL, nil, maxKEVBytes)
	if err != nil {
		return err
	}
	entries, err := ParseKEV(b)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("kev catalog is empty")
	}
	return s.st.ReplaceKEV(ctx, entries, now)
}
