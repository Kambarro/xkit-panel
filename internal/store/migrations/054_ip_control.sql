-- Legacy policy reads ask whether any client has a positive limit, including disabled clients.
CREATE INDEX IF NOT EXISTS idx_clients_ip_limit ON clients(ip_limit) WHERE ip_limit>0;
