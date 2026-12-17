-- No row: legacy absolute quota. NULL cursors: reset committed without a complete sample.
CREATE TABLE IF NOT EXISTS quota_period (
    email TEXT PRIMARY KEY REFERENCES clients(email) ON DELETE CASCADE,
    generation INTEGER NOT NULL,
    up INTEGER,
    down INTEGER
);
