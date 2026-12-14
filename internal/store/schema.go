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
ALTER TABLE hosts ADD COLUMN pretty_name TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN pending_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN security_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN reboot_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN kernel_running TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN kernel_newest TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN lists_updated_at INTEGER;

ALTER TABLE enroll_codes ADD COLUMN label TEXT NOT NULL DEFAULT '';

CREATE TABLE users (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE user_tokens (
	token_hash TEXT PRIMARY KEY,
	purpose TEXT NOT NULL,
	user_name TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL,
	used_at INTEGER
);

CREATE TABLE login_failures (
	id INTEGER PRIMARY KEY,
	username TEXT NOT NULL,
	at INTEGER NOT NULL
);

CREATE INDEX login_failures_user ON login_failures(username, at);
`,
}
