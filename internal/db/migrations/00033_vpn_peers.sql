-- Devices allowed into the panel's embedded WireGuard network. Only public
-- keys are stored; the server's own key is sealed in settings (vpn.wireguard).

-- +goose Up
CREATE TABLE vpn_peers (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL,
    public_key TEXT    NOT NULL UNIQUE,
    address    TEXT    NOT NULL UNIQUE,
    created_by INTEGER NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);

-- +goose Down
DROP TABLE vpn_peers;
