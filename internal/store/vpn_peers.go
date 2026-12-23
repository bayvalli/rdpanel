package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/bropines/rdpanel/internal/db"
)

// VPNPeer is a device allowed into the panel's WireGuard network. Its private
// key never reaches the server.
type VPNPeer struct {
	ID        int64
	Name      string
	PublicKey string
	// Address is the device's only address in the tunnel.
	Address   string
	CreatedBy *int64
	CreatedAt time.Time
}

// VPNPeers is the vpn_peers repository.
type VPNPeers struct {
	q   db.Querier
	now func() time.Time
}

// List returns every device, oldest first.
func (r *VPNPeers) List(ctx context.Context) ([]*VPNPeer, error) {
	rows, err := r.q.QueryContext(ctx, `SELECT id, name, public_key, address, created_by, created_at FROM vpn_peers ORDER BY id`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*VPNPeer{}
	for rows.Next() {
		var (
			p       VPNPeer
			by      sql.NullInt64
			created int64
		)
		if err := rows.Scan(&p.ID, &p.Name, &p.PublicKey, &p.Address, &by, &created); err != nil {
			return nil, mapErr(err)
		}
		if by.Valid {
			p.CreatedBy = &by.Int64
		}
		p.CreatedAt = fromMs(created)
		out = append(out, &p)
	}
	return out, mapErr(rows.Err())
}

// Create inserts p; ID and CreatedAt are set.
func (r *VPNPeers) Create(ctx context.Context, p *VPNPeer) error {
	p.CreatedAt = r.now()
	return mapErr(r.q.QueryRowContext(ctx, `INSERT INTO vpn_peers (name, public_key, address, created_by, created_at)
		VALUES (?, ?, ?, ?, ?) RETURNING id`, p.Name, p.PublicKey, p.Address, nullID(p.CreatedBy), toMs(p.CreatedAt)).Scan(&p.ID))
}

// Delete removes a device; unknown ids return ErrNotFound.
func (r *VPNPeers) Delete(ctx context.Context, id int64) error {
	return expectOne(r.q.ExecContext(ctx, `DELETE FROM vpn_peers WHERE id = ?`, id))
}
