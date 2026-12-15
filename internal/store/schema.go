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
}
