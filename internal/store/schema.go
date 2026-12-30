package store

// migrations are applied in order. Each statement runs inside one transaction
// together with the schema_migrations insert. Version numbers are 1-based
// indexes into this slice.
var migrations = []string{
	`
CREATE TABLE hosts (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	agent_version TEXT NOT NULL DEFAULT '',
	os_id TEXT NOT NULL DEFAULT '',
	os_version_id TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	machine_id_hash TEXT NOT NULL DEFAULT '',
	last_seen INTEGER,
	created_at INTEGER NOT NULL
);

CREATE TABLE host_tokens (
	id INTEGER PRIMARY KEY,
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	token_hash TEXT NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
);

CREATE TABLE reports (
	id INTEGER PRIMARY KEY,
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	reported_at INTEGER NOT NULL,
	received_at INTEGER NOT NULL,
	agent_version TEXT NOT NULL,
	schema_version INTEGER NOT NULL,
	body TEXT NOT NULL
);

CREATE INDEX reports_host_reported ON reports(host_id, reported_at);

CREATE TABLE packages (
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	arch TEXT NOT NULL,
	installed TEXT NOT NULL,
	candidate TEXT NOT NULL,
	security INTEGER NOT NULL,
	held_back INTEGER NOT NULL,
	origin TEXT NOT NULL,
	PRIMARY KEY (host_id, name, arch)
);

CREATE TABLE enroll_codes (
	code_hash TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL,
	used_at INTEGER
);
`,
	`
CREATE TABLE users (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE user_tokens (
	token_hash TEXT PRIMARY KEY,
	purpose TEXT NOT NULL,
	user_name TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL,
	used_at INTEGER
);
`,
	`
CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
`,
	`ALTER TABLE sessions ADD COLUMN csrf TEXT NOT NULL DEFAULT '';`,
	`ALTER TABLE users ADD COLUMN login_clear INTEGER NOT NULL DEFAULT 0;`,
	`
ALTER TABLE packages ADD COLUMN first_seen INTEGER NOT NULL DEFAULT 0;

CREATE TABLE alert_state (
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	kind TEXT NOT NULL,
	firing INTEGER NOT NULL,
	PRIMARY KEY (host_id, kind)
);
`,
	`
CREATE TABLE host_daily (
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	day TEXT NOT NULL,
	pending_count INTEGER NOT NULL,
	security_count INTEGER NOT NULL,
	reboot_required INTEGER NOT NULL,
	stale INTEGER NOT NULL,
	lists_age_hours INTEGER,
	PRIMARY KEY (host_id, day)
);

CREATE TABLE update_lifecycle (
	host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	package TEXT NOT NULL,
	candidate_version TEXT NOT NULL,
	security INTEGER NOT NULL,
	first_seen_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	resolved_at INTEGER,
	UNIQUE (host_id, package, candidate_version)
);
`,
	`
ALTER TABLE hosts ADD COLUMN uu_known INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN uu_installed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN uu_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN uu_reboot INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN uu_origins TEXT NOT NULL DEFAULT '';
`,
	`
ALTER TABLE hosts ADD COLUMN host_environment TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN host_virtualization TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN os_version_codename TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN os_pretty_name TEXT NOT NULL DEFAULT '';
`,
	`
CREATE TABLE IF NOT EXISTS kev_cves (
	cve_id TEXT PRIMARY KEY,
	date_added TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pkg_vulns (
	ecosystem TEXT NOT NULL,
	pkg_name TEXT NOT NULL,
	installed_version TEXT NOT NULL,
	max_severity TEXT NOT NULL,
	kev INTEGER NOT NULL DEFAULT 0,
	cves_json TEXT NOT NULL,
	fetched_at INTEGER NOT NULL,
	PRIMARY KEY (ecosystem, pkg_name, installed_version)
);

CREATE TABLE IF NOT EXISTS pkg_sources (
	ecosystem TEXT NOT NULL,
	pkg_name TEXT NOT NULL,
	source TEXT NOT NULL,
	fetched_at INTEGER NOT NULL,
	PRIMARY KEY (ecosystem, pkg_name)
);

CREATE TABLE IF NOT EXISTS vuln_sync (
	name TEXT PRIMARY KEY,
	synced_at INTEGER NOT NULL
);
`,
	`
CREATE TABLE IF NOT EXISTS api_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	scope TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	last_used_at INTEGER,
	revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS api_audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	occurred_at INTEGER NOT NULL,
	token_id INTEGER,
	token_name TEXT NOT NULL,
	surface TEXT NOT NULL,
	action TEXT NOT NULL,
	status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS api_audit_log_occurred ON api_audit_log(occurred_at);
`,
	`
ALTER TABLE packages ADD COLUMN hold_reason TEXT NOT NULL DEFAULT '';
UPDATE packages SET hold_reason = 'new_dep' WHERE installed = '' AND hold_reason = '';
`,
	`
ALTER TABLE enroll_codes ADD COLUMN bound_name TEXT NOT NULL DEFAULT '';
`,
}
