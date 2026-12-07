CREATE TABLE public_links (
    id INTEGER PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    csrf TEXT NOT NULL,
    group_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    -- UTC, always formatted as YYYY-MM-DDTHH:MM:SSZ so that text comparison orders correctly.
    expires_at TEXT,
    max_files INTEGER,
    max_bytes INTEGER,
    used_files INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0
);

ALTER TABLE files ADD COLUMN public_link_id INTEGER REFERENCES public_links(id) ON DELETE SET NULL;
