package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/vpn"
)

// vpnPeerDTO is components.schemas.VPNPeer.
type vpnPeerDTO struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	PublicKey       string     `json:"public_key"`
	Address         string     `json:"address"`
	Endpoint        *string    `json:"endpoint"`
	LastHandshakeAt *time.Time `json:"last_handshake_at"`
	RxBytes         int64      `json:"rx_bytes"`
	TxBytes         int64      `json:"tx_bytes"`
	Current         bool       `json:"current"`
	CreatedAt       time.Time  `json:"created_at"`
}

// vpnStatusDTO is components.schemas.VPNStatus.
type vpnStatusDTO struct {
	HTTPPort  int             `json:"http_port"`
	HTTPS     *vpnHTTPSDTO    `json:"https"`
	Via       *string         `json:"via"`
	WireGuard vpnWireGuardDTO `json:"wireguard"`
	Tailscale vpnTailscaleDTO `json:"tailscale"`
}

type vpnHTTPSDTO struct {
	Host      string     `json:"host"`
	ExpiresAt *time.Time `json:"expires_at"`
	Error     *string    `json:"error"`
}

type vpnWireGuardDTO struct {
	Enabled        bool         `json:"enabled"`
	Running        bool         `json:"running"`
	Error          *string      `json:"error"`
	Diagnosis      *string      `json:"diagnosis"`
	Endpoint       string       `json:"endpoint"`
	ClientEndpoint string       `json:"client_endpoint"`
	ListenPort     int          `json:"listen_port"`
	Address        string       `json:"address"`
	PublicKey      *string      `json:"public_key"`
	Peers          []vpnPeerDTO `json:"peers"`
}

type vpnTailscaleDTO struct {
	Enabled  bool     `json:"enabled"`
	Running  bool     `json:"running"`
	Error    *string  `json:"error"`
	Hostname string   `json:"hostname"`
	State    *string  `json:"state"`
	LoginURL *string  `json:"login_url"`
	DNSName  *string  `json:"dns_name"`
	IPs      []string `json:"ips"`
}

func orNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (a *resources) writeVPNStatus(w http.ResponseWriter, r *http.Request, code int) {
	st, err := a.d.VPN.Status(r.Context())
	if err != nil {
		a.fail500(w, r, "vpn status", err)
		return
	}
	via, client := vpn.RequestVia(r.Context()), httpx.ClientIP(r)
	wg, ts := st.WireGuard, st.Tailscale
	out := vpnStatusDTO{HTTPPort: st.HTTPPort, Via: orNil(string(via)),
		WireGuard: vpnWireGuardDTO{Enabled: wg.Enabled, Running: wg.Running, Error: orNil(wg.Error),
			Diagnosis: orNil(string(wg.Diagnosis)), Endpoint: wg.Endpoint, ClientEndpoint: wg.EndpointWithPort(),
			ListenPort: wg.ListenPort, Address: wg.Address, PublicKey: orNil(wg.PublicKey), Peers: []vpnPeerDTO{}},
		Tailscale: vpnTailscaleDTO{Enabled: ts.Enabled, Running: ts.Running, Error: orNil(ts.Error), Hostname: ts.Hostname,
			State: orNil(ts.State), DNSName: orNil(ts.DNSName), IPs: ts.IPs},
	}
	if h := st.HTTPS; h != nil {
		out.HTTPS = &vpnHTTPSDTO{Host: h.Host, Error: orNil(h.Error)}
		if !h.ExpiresAt.IsZero() {
			out.HTTPS.ExpiresAt = new(h.ExpiresAt.UTC())
		}
	}
	// Whoever opens the link owns the node: people in the panel only, not the
	// holders of (possibly read-only) API tokens.
	if CurrentSession(r.Context()).APIToken == nil {
		out.Tailscale.LoginURL = orNil(ts.LoginURL)
	}
	if out.Tailscale.IPs == nil {
		out.Tailscale.IPs = []string{}
	}
	for _, p := range wg.Peers {
		d := vpnPeerDTO{ID: p.ID, Name: p.Name, PublicKey: p.PublicKey, Address: p.Address, Endpoint: orNil(p.Endpoint),
			RxBytes: p.RxBytes, TxBytes: p.TxBytes, CreatedAt: p.CreatedAt,
			Current: via == vpn.ViaWireGuard && isAddr(p.Address, client)}
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake.UTC()
			d.LastHandshakeAt = &t
		}
		out.WireGuard.Peers = append(out.WireGuard.Peers, d)
	}
	httpx.WriteJSON(w, code, out)
}

func isAddr(s string, a netip.Addr) bool {
	p, err := netip.ParseAddr(s)
	return err == nil && p == a
}

// selfLockout refuses a change that would cut the connection it came through.
func selfLockout(w http.ResponseWriter) {
	conflict(w, "vpn_self_lockout", "you are connected through this VPN; make this change from another connection")
}

func (a *resources) vpnFail(w http.ResponseWriter, r *http.Request, what string, err error) {
	var fe *vpn.FieldError
	switch {
	case errors.As(err, &fe):
		validationFailed(w, "invalid VPN settings", map[string]string{fe.Field: fe.Message})
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w, r)
	case errors.Is(err, store.ErrConflict):
		conflict(w, "conflict", "already exists")
	default:
		a.fail500(w, r, what, err)
	}
}

// vpnReady answers 503 when the process has no VPN service (tests, tools).
// Changes run to the end, audit entry included, when the client hangs up.
func (a *resources) vpnReady(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.d.VPN == nil {
			httpx.WriteError(w, http.StatusServiceUnavailable, "service_unavailable", "the VPN service is not available")
			return
		}
		if r.Method != http.MethodGet {
			r = r.WithContext(context.WithoutCancel(r.Context()))
		}
		next(w, r)
	}
}

func (a *resources) handleGetVPN(w http.ResponseWriter, r *http.Request) {
	a.writeVPNStatus(w, r, http.StatusOK)
}

type vpnWireGuardInput struct {
	Enabled    *bool   `json:"enabled"`
	Endpoint   *string `json:"endpoint"`
	ListenPort *int    `json:"listen_port"`
	Address    *string `json:"address"`
}

func (a *resources) handleUpdateVPNWireGuard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in vpnWireGuardInput
	if !decodeJSON(w, r, &in) {
		return
	}
	old, err := a.d.VPN.WireGuard(ctx)
	if err != nil {
		a.fail500(w, r, "vpn settings", err)
		return
	}
	if vpn.RequestVia(ctx) == vpn.ViaWireGuard && ((in.Enabled != nil && !*in.Enabled) ||
		(in.ListenPort != nil && *in.ListenPort != old.ListenPort) || (in.Address != nil && *in.Address != old.Address)) {
		selfLockout(w)
		return
	}
	cfg, err := a.d.VPN.UpdateWireGuard(ctx, vpn.WireGuardInput{Enabled: in.Enabled, Endpoint: in.Endpoint,
		ListenPort: in.ListenPort, Address: in.Address}, &CurrentSession(ctx).User.ID)
	if err != nil {
		a.vpnFail(w, r, "update wireguard", err)
		return
	}
	d := diff{}
	d.val("enabled", old.Enabled, cfg.Enabled)
	d.val("endpoint", old.Endpoint, cfg.Endpoint)
	d.val("listen_port", old.ListenPort, cfg.ListenPort)
	d.val("address", old.Address, cfg.Address)
	a.audit(ctx, r, "vpn.wireguard_update", "vpn", "wireguard", d)
	a.writeVPNStatus(w, r, http.StatusOK)
}

type vpnPeerInput struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
}

func (a *resources) handleCreateVPNPeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in vpnPeerInput
	if !decodeJSON(w, r, &in) {
		return
	}
	p, err := a.d.VPN.AddPeer(ctx, in.Name, in.PublicKey, in.Address, &CurrentSession(ctx).User.ID)
	if err != nil {
		a.vpnFail(w, r, "add vpn device", err)
		return
	}
	a.audit(ctx, r, "vpn.peer_create", "vpn_peer", idStr(p.ID), map[string]any{"name": p.Name, "address": p.Address})
	httpx.WriteJSON(w, http.StatusCreated, vpnPeerDTO{ID: p.ID, Name: p.Name, PublicKey: p.PublicKey, Address: p.Address, CreatedAt: p.CreatedAt})
}

func (a *resources) handleDeleteVPNPeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, ok := pathID(w, r, "peer_id")
	if !ok {
		return
	}
	peers, err := a.d.VPN.Peers(ctx)
	if err != nil {
		a.fail500(w, r, "list vpn devices", err)
		return
	}
	var name string
	for _, p := range peers {
		if p.ID != id {
			continue
		}
		name = p.Name
		if vpn.RequestVia(ctx) == vpn.ViaWireGuard && isAddr(p.Address, httpx.ClientIP(r)) {
			selfLockout(w)
			return
		}
	}
	if err := a.d.VPN.RemovePeer(ctx, id); err != nil {
		a.vpnFail(w, r, "remove vpn device", err)
		return
	}
	a.audit(ctx, r, "vpn.peer_delete", "vpn_peer", idStr(id), map[string]any{"name": name})
	w.WriteHeader(http.StatusNoContent)
}

type vpnTailscaleInput struct {
	Enabled  *bool   `json:"enabled"`
	Hostname *string `json:"hostname"`
}

func (a *resources) handleUpdateVPNTailscale(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in vpnTailscaleInput
	if !decodeJSON(w, r, &in) {
		return
	}
	old, err := a.d.VPN.Tailscale(ctx)
	if err != nil {
		a.fail500(w, r, "vpn settings", err)
		return
	}
	if vpn.RequestVia(ctx) == vpn.ViaTailscale &&
		((in.Enabled != nil && !*in.Enabled) || (in.Hostname != nil && *in.Hostname != old.Hostname)) {
		selfLockout(w)
		return
	}
	cfg, err := a.d.VPN.UpdateTailscale(ctx, in.Enabled, in.Hostname, &CurrentSession(ctx).User.ID)
	if err != nil {
		a.vpnFail(w, r, "update tailscale", err)
		return
	}
	d := diff{}
	d.val("enabled", old.Enabled, cfg.Enabled)
	d.val("hostname", old.Hostname, cfg.Hostname)
	a.audit(ctx, r, "vpn.tailscale_update", "vpn", "tailscale", d)
	a.writeVPNStatus(w, r, http.StatusOK)
}

func (a *resources) handleLogoutVPNTailscale(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if vpn.RequestVia(ctx) == vpn.ViaTailscale {
		selfLockout(w)
		return
	}
	err := a.d.VPN.LogoutTailscale(ctx, &CurrentSession(ctx).User.ID)
	incomplete := errors.Is(err, vpn.ErrLogoutIncomplete)
	if err != nil && !incomplete {
		a.vpnFail(w, r, "tailscale logout", err)
		return
	}
	a.audit(ctx, r, "vpn.tailscale_logout", "vpn", "tailscale", map[string]any{"complete": !incomplete})
	if incomplete {
		httpx.WriteError(w, http.StatusBadGateway, "vpn_logout_incomplete",
			"Tailscale is off, but could not be reached; remove the machine in the Tailscale admin console")
		return
	}
	a.writeVPNStatus(w, r, http.StatusOK)
}
