package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/report"
)

// HostView is one enrolled host and its current pending packages.
type HostView struct {
	Name         string
	Hostname     string
	OS           string
	Arch         string
	AgentVersion string
	LastSeen     time.Time
	Reported     bool
	Reboot       bool
	Packages     []report.Package
	UUKnown      bool
	UUInstalled  bool
	UUEnabled    bool
	UUReboot     bool
	UUOrigins    string
	OSInfo
}

// HostViewByName returns a host that still has an active token.
// Unknown and revoked hosts are ErrNotFound.
func (s *Store) HostViewByName(ctx context.Context, name string) (HostView, error) {
	var v HostView
	var id int64
	var last sql.NullInt64
	var osID, osVer string
	var uuKnown, uuInst, uuEn, uuReboot int
	err := s.db.QueryRowContext(ctx, `
		SELECT h.id, h.name, h.hostname, h.agent_version, h.os_id, h.os_version_id, h.arch, h.last_seen,
		       h.uu_known, h.uu_installed, h.uu_enabled, h.uu_reboot, h.uu_origins,
		       h.os_id, h.os_version_codename, h.os_pretty_name, h.host_environment, h.host_virtualization
		FROM hosts h
		WHERE h.name = ? AND EXISTS (
			SELECT 1 FROM host_tokens t
			WHERE t.host_id = h.id AND t.revoked_at IS NULL
		)`, name).Scan(&id, &v.Name, &v.Hostname, &v.AgentVersion, &osID, &osVer, &v.Arch, &last,
		&uuKnown, &uuInst, &uuEn, &uuReboot, &v.UUOrigins,
		&v.OSID, &v.OSCodename, &v.OSPretty, &v.Environment, &v.Virtualization)
	v.UUKnown = uuKnown != 0
	v.UUInstalled = uuInst != 0
	v.UUEnabled = uuEn != 0
	v.UUReboot = uuReboot != 0
	if errors.Is(err, sql.ErrNoRows) {
		return HostView{}, ErrNotFound
	}
	if err != nil {
		return HostView{}, err
	}
	if last.Valid {
		v.LastSeen = time.UnixMilli(last.Int64).UTC()
		v.Reported = true
	}
	v.OSVersionID = osVer
	v.OS = stringsTrim(osID, osVer)
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, installed, candidate, security
		FROM packages WHERE host_id = ?
		ORDER BY security DESC, name, arch`, id)
	if err != nil {
		return HostView{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var p report.Package
		var sec int
		if err := rows.Scan(&p.Name, &p.Installed, &p.Candidate, &sec); err != nil {
			return HostView{}, err
		}
		p.Security = sec != 0
		v.Packages = append(v.Packages, p)
	}
	if err := rows.Err(); err != nil {
		return HostView{}, err
	}
	if v.Packages == nil {
		v.Packages = []report.Package{}
	}
	var body string
	err = s.db.QueryRowContext(ctx, `
		SELECT body FROM reports WHERE host_id = ? ORDER BY id DESC LIMIT 1`, id).Scan(&body)
	if err == nil {
		var doc struct {
			RebootRequired struct {
				Required bool `json:"required"`
			} `json:"reboot_required"`
			Host struct {
				OS struct {
					Pretty string `json:"pretty_name"`
				} `json:"os"`
			} `json:"host"`
		}
		if json.Unmarshal([]byte(body), &doc) == nil {
			v.Reboot = doc.RebootRequired.Required
			if doc.Host.OS.Pretty != "" {
				v.OS = doc.Host.OS.Pretty
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return HostView{}, err
	}
	if v.OSPretty != "" {
		v.OS = v.OSPretty
	}
	return v, nil
}

func stringsTrim(id, ver string) string {
	if id == "" {
		return ver
	}
	if ver == "" {
		return id
	}
	return id + " " + ver
}

// OSInfo is the OS release and host environment from the latest report.
// Fields are empty for hosts whose agent predates them or that never reported.
type OSInfo struct {
	OSID           string
	OSVersionID    string
	OSCodename     string
	OSPretty       string
	Environment    string
	Virtualization string
}
