-- 040_node_ssh_port.sql — SSH-порт управления нодой (tunnel port хранится отдельно в port).
ALTER TABLE nodes ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 22;
