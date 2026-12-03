-- Per-client ad-block preset: 0=off, 1=ads, 2=ads+trackers.
ALTER TABLE clients ADD COLUMN ads_block INTEGER NOT NULL DEFAULT 0;
