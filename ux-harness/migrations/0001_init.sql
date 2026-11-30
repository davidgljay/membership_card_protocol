-- UX test harness schema. Recordings live in R2 (bucket ux-sessions); this holds who, when and answers.
CREATE TABLE IF NOT EXISTS participants (
  token       TEXT PRIMARY KEY,          -- random, appears in the participant's link /t/<token>
  name        TEXT NOT NULL,
  email       TEXT,
  community   TEXT,
  note        TEXT,
  created_at  INTEGER NOT NULL           -- ms since epoch
);

CREATE TABLE IF NOT EXISTS sessions (
  id            TEXT PRIMARY KEY,        -- random; also the upload credential for this session
  token         TEXT NOT NULL REFERENCES participants(token),
  started_at    INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  task_at       INTEGER,                 -- when they signed up for the shift
  done_at       INTEGER,                 -- when they pressed Done
  finished_at   INTEGER,                 -- when they submitted the survey
  recording     TEXT NOT NULL DEFAULT 'none',  -- none | camera | camera-stopped | unavailable
  device        TEXT,                    -- user agent and screen size
  event_chunks  INTEGER NOT NULL DEFAULT 0,
  screens       TEXT                     -- JSON list of [ms, screenId]
);
CREATE INDEX IF NOT EXISTS sessions_token ON sessions(token);

CREATE TABLE IF NOT EXISTS media (
  session_id  TEXT NOT NULL REFERENCES sessions(id),
  seq         INTEGER NOT NULL,
  key         TEXT NOT NULL,             -- R2 key
  start_ms    INTEGER NOT NULL,          -- recorder start time (ms since epoch), same for every chunk
  mime        TEXT NOT NULL,
  bytes       INTEGER NOT NULL,
  PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS answers (
  session_id  TEXT PRIMARY KEY REFERENCES sessions(id),
  q1 TEXT, q2 TEXT, q3 TEXT, q4 TEXT, q5 TEXT,
  saved_at    INTEGER NOT NULL
);
