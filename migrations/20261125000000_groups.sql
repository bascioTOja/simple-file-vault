CREATE TABLE file_groups (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    position INTEGER NOT NULL
);

ALTER TABLE files ADD COLUMN group_id INTEGER REFERENCES file_groups(id) ON DELETE SET NULL;
ALTER TABLE files ADD COLUMN position INTEGER NOT NULL DEFAULT 0;

-- Keep the previous order: newest files first.
UPDATE files SET position = (
    SELECT COUNT(*) FROM files AS other
    WHERE other.uploaded_at > files.uploaded_at
       OR (other.uploaded_at = files.uploaded_at AND other.id > files.id)
);
