CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  login         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash       TEXT NOT NULL,
  pw_salt       TEXT NOT NULL,
  pw_iter       INTEGER NOT NULL,
  nick          TEXT UNIQUE COLLATE NOCASE,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','mod','owner')),
  links_allowed INTEGER NOT NULL DEFAULT 0,
  mute_until    INTEGER NOT NULL DEFAULT 0,
  ban_until     INTEGER NOT NULL DEFAULT 0,
  created       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  expires    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS threads (
  id          TEXT PRIMARY KEY,
  section     TEXT NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  author_id   INTEGER NOT NULL REFERENCES users(id),
  author_name TEXT,
  body_hash   TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','queued','hidden')),
  created     INTEGER NOT NULL,
  edited      INTEGER
);
CREATE INDEX IF NOT EXISTS threads_section ON threads(section, created);
CREATE INDEX IF NOT EXISTS threads_author  ON threads(author_id, body_hash, created);
CREATE INDEX IF NOT EXISTS threads_status  ON threads(status, created);

CREATE TABLE IF NOT EXISTS replies (
  id          TEXT PRIMARY KEY,
  thread_id   TEXT NOT NULL REFERENCES threads(id),
  author_id   INTEGER NOT NULL REFERENCES users(id),
  author_name TEXT,
  body        TEXT NOT NULL,
  body_hash   TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','queued','hidden')),
  created     INTEGER NOT NULL,
  edited      INTEGER
);
CREATE INDEX IF NOT EXISTS replies_thread ON replies(thread_id, created);
CREATE INDEX IF NOT EXISTS replies_author ON replies(author_id, body_hash, created);

CREATE TABLE IF NOT EXISTS reports (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT NOT NULL CHECK (kind IN ('thread','reply')),
  target_id   TEXT NOT NULL,
  reporter_id INTEGER NOT NULL REFERENCES users(id),
  reason      TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','dismissed','actioned')),
  created     INTEGER NOT NULL,
  UNIQUE (kind, target_id, reporter_id)
);

CREATE TABLE IF NOT EXISTS sanctions (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id  INTEGER NOT NULL REFERENCES users(id),
  kind     TEXT NOT NULL CHECK (kind IN ('mute','ban')),
  reason   TEXT NOT NULL,
  until    INTEGER NOT NULL,
  actor_id INTEGER NOT NULL REFERENCES users(id),
  created  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS appeals (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  ref        TEXT NOT NULL,
  text       TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','rejected')),
  decided_by INTEGER REFERENCES users(id),
  created    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist_requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  reason     TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  decided_by INTEGER REFERENCES users(id),
  created    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id INTEGER REFERENCES users(id),
  action   TEXT NOT NULL,
  target   TEXT NOT NULL,
  details  TEXT NOT NULL DEFAULT '{}',
  created  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_counters (
  k       TEXT PRIMARY KEY,
  n       INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
