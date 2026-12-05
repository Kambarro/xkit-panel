-- At most three paired observations per minute: RX peak, TX peak, and latest.
-- Each observation retains its actual timestamp and measurement duration.
CREATE TABLE IF NOT EXISTS network_samples (
    bucket  INTEGER NOT NULL,
    kind    INTEGER NOT NULL,
    ts      INTEGER NOT NULL,
    seconds REAL NOT NULL,
    rx_bps  REAL NOT NULL,
    tx_bps  REAL NOT NULL,
    PRIMARY KEY (bucket, kind)
) WITHOUT ROWID;
