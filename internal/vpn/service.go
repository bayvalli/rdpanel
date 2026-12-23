// Package vpn serves the panel and the RustDesk client API inside WireGuard and
// Tailscale networks. Both run in this process on a userspace network stack:
// they need no privileges, no kernel interface and no host configuration, and
// a connected device can reach the panel's HTTP port and nothing else.
//
// The database holds the desired state. Run compares it with what is running
// every few seconds, so changes made by the command line take effect too.
package vpn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdpanel/internal/acmedns"
	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/store"
)

// Settings keys.
const (
	settingWireGuard = "vpn.wireguard"
	settingTailscale = "vpn.tailscale"
)

// Defaults of a new installation.
const (
	DefaultWireGuardPort    = 51820
	DefaultWireGuardAddress = "10.66.66.1/24"
	DefaultTailscaleName    = "rdpanel"
)

const reconcileInterval = 10 * time.Second

// Via names the VPN a request came in through.
type Via string

// VPN kinds.
const (
	ViaWireGuard Via = "wireguard"
	ViaTailscale Via = "tailscale"
)

type viaKey struct{}

// RequestVia returns the VPN the request came in through ("" for none).
func RequestVia(ctx context.Context) Via {
	v, _ := ctx.Value(viaKey{}).(Via)
	return v
}

// Handler marks requests of h as coming in through via. VPN devices connect
// directly, so forwarding headers are forged: they are dropped before the
// trusted-proxy check can see them.
func Handler(h http.Handler, via Via, realIPHeader string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), viaKey{}, via))
		for _, name := range []string{realIPHeader, "X-Forwarded-For", "X-Real-IP", "Forwarded"} {
			r.Header.Del(name)
		}
		h.ServeHTTP(w, r)
	})
}

// WireGuardSettings is the stored WireGuard configuration.
type WireGuardSettings struct {
	Enabled bool `json:"enabled"`
	// Endpoint is the public host[:port] devices connect to.
	Endpoint   string `json:"endpoint"`
	ListenPort int    `json:"listen_port"`
	// Address is the server's address and the network, e.g. 10.66.66.1/24.
	Address       string `json:"address"`
	PublicKey     string `json:"public_key"`
	PrivateKeyEnc []byte `json:"private_key_enc"`
}

// TailscaleSettings is the stored Tailscale configuration.
type TailscaleSettings struct {
	Enabled  bool   `json:"enabled"`
	Hostname string `json:"hostname"`
}

// FieldError is a validation error of one input field.
type FieldError struct{ Field, Message string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

func invalid(field, format string, args ...any) error {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// Service runs the VPNs.
type Service struct {
	st   *store.Store
	aead *crypto.AEAD
	cfg  *config.Config
	log  *slog.Logger
	wake chan struct{}
	// Certs adds HTTPS on port 443 of the WireGuard address (nil: none). Set
	// before Run.
	Certs *acmedns.Manager

	mu        sync.Mutex
	newServer func(Via) *http.Server // nil until Run: nothing is started
	wg        *wgTunnel
	wgErr     string
	ts        *tsNode
	tsErr     string
	// tsLogout is set while a node is signing out without mu held: no other
	// node may start on its state meanwhile.
	tsLogout bool
}

// New returns a Service; Run starts it.
func New(st *store.Store, aead *crypto.AEAD, cfg *config.Config, log *slog.Logger) *Service {
	return &Service{st: st, aead: aead, cfg: cfg, log: log, wake: make(chan struct{}, 1)}
}

// Run keeps the VPNs in the configured state until ctx ends. newServer builds
// the HTTP server for requests coming in through a VPN.
func (s *Service) Run(ctx context.Context, newServer func(Via) *http.Server) {
	s.mu.Lock()
	s.newServer = newServer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.newServer = nil
		s.stopWireGuard()
		s.stopTailscale()
	}()
	t := time.NewTicker(reconcileInterval)
	defer t.Stop()
	for {
		_ = s.reconcile(ctx) // reported in the status and the log
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// reconcile returns an error when WireGuard still runs in an outdated state.
func (s *Service) reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.newServer == nil || ctx.Err() != nil {
		return nil
	}
	err := s.applyWireGuard(ctx)
	s.wgErr = s.report("wireguard", s.wgErr, err)
	s.tsErr = s.report("tailscale", s.tsErr, s.applyTailscale(ctx))
	if s.wg == nil {
		return nil
	}
	return err
}

// report logs a new error once, not on every pass.
func (s *Service) report(kind, prev string, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if msg != prev {
		s.log.Warn("vpn: "+kind+" is not running", slog.String("err", msg))
	}
	return msg
}

// applyWireGuard brings the tunnel to the stored state. When that state is
// unusable the tunnel stops: it must not go on with devices that may have been
// removed.
func (s *Service) applyWireGuard(ctx context.Context) error {
	cfg, err := s.WireGuard(ctx)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		s.stopWireGuard()
		return nil
	}
	rows, err := s.st.VPNPeers.List(ctx)
	if err != nil {
		return err
	}
	spec, err := s.spec(cfg)
	if err != nil {
		s.stopWireGuard()
		return err
	}
	peers, err := parsePeers(rows)
	if err != nil {
		s.stopWireGuard()
		return err
	}
	if s.wg != nil && s.wg.spec == spec {
		if err := s.wg.sync(peers); err != nil {
			s.stopWireGuard()
			return err
		}
		return nil
	}
	s.stopWireGuard()
	servers := map[int]*http.Server{s.httpPort(): s.newServer(ViaWireGuard)}
	if s.Certs != nil {
		secure := s.newServer(ViaWireGuard)
		secure.TLSConfig = s.Certs.TLSConfig()
		servers[443] = secure
		plain := s.newServer(ViaWireGuard)
		plain.Handler = s.toHTTPS()
		servers[80] = plain
	}
	s.wg, err = startWireGuard(spec, peers, servers, s.log)
	if err != nil {
		s.wg = nil
		return err
	}
	s.log.Info("vpn: wireguard started", slog.Int("udp_port", spec.port), slog.String("address", spec.address.String()),
		slog.Int("devices", len(peers)))
	return nil
}

// toHTTPS sends browsers on port 80 to the HTTPS address, or to the plain HTTP
// port while there is no certificate.
func (s *Service) toHTTPS() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Opaque != "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		st := s.Certs.Status()
		target := "https://" + st.Host
		if st.ExpiresAt.IsZero() {
			target = "http://" + net.JoinHostPort(st.Host, strconv.Itoa(s.httpPort()))
		}
		http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	})
}

func parsePeers(rows []*store.VPNPeer) ([]wgPeer, error) {
	peers := make([]wgPeer, 0, len(rows))
	for _, p := range rows {
		k, err := ParseKey(p.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("device %q: %w", p.Name, err)
		}
		a, err := netip.ParseAddr(p.Address)
		if err != nil {
			return nil, fmt.Errorf("device %q: %w", p.Name, err)
		}
		peers = append(peers, wgPeer{key: k, addr: a})
	}
	return peers, nil
}

func (s *Service) spec(cfg WireGuardSettings) (wgSpec, error) {
	raw, err := s.aead.Open(cfg.PrivateKeyEnc, []byte(crypto.WireGuardKeyAD()))
	if err != nil || len(raw) != len(Key{}) {
		return wgSpec{}, errors.New("the stored server key cannot be read (was the panel's secret key replaced?)")
	}
	p, err := netip.ParsePrefix(cfg.Address)
	if err != nil {
		return wgSpec{}, err
	}
	return wgSpec{key: Key(raw), address: p.Addr(), port: cfg.ListenPort}, nil
}

func (s *Service) stopWireGuard() {
	if s.wg != nil {
		s.wg.close()
		s.wg = nil
		s.log.Info("vpn: wireguard stopped")
	}
}

func (s *Service) applyTailscale(ctx context.Context) error {
	cfg, err := s.Tailscale(ctx)
	if err != nil {
		return err
	}
	if s.ts != nil && (!cfg.Enabled || s.ts.hostname != cfg.Hostname) {
		s.stopTailscale()
	}
	if !cfg.Enabled || s.ts != nil || s.tsLogout {
		return nil
	}
	state, err := newSealedStore(ctx, s.st, s.aead)
	if err != nil {
		return err
	}
	s.ts, err = startTailscale(cfg.Hostname, filepath.Join(s.cfg.DataDir, "tailscale"), state, s.httpPort(), s.newServer(ViaTailscale), s.log)
	if err != nil {
		s.ts = nil
		return err
	}
	s.log.Info("vpn: tailscale started", slog.String("hostname", cfg.Hostname))
	return nil
}

func (s *Service) stopTailscale() {
	if s.ts != nil {
		s.ts.close()
		s.ts = nil
		s.log.Info("vpn: tailscale stopped")
	}
}

// httpPort is the port inside the VPN: the one the panel listens on.
func (s *Service) httpPort() int {
	if _, p, err := net.SplitHostPort(s.cfg.Listen); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			return n
		}
	}
	return 21114
}

// apply runs a pass now, so that a change is live when the request returns.
func (s *Service) apply(ctx context.Context) error {
	return s.reconcile(context.WithoutCancel(ctx))
}

// ---- WireGuard configuration ----

// WireGuard returns the stored settings, with defaults for a new installation.
func (s *Service) WireGuard(ctx context.Context) (WireGuardSettings, error) {
	return s.wireGuard(ctx, s.st)
}

func (s *Service) wireGuard(ctx context.Context, st *store.Store) (WireGuardSettings, error) {
	return store.GetOr(ctx, st.Settings, settingWireGuard, WireGuardSettings{
		Endpoint: s.cfg.PublicHost(), ListenPort: DefaultWireGuardPort, Address: DefaultWireGuardAddress,
	})
}

// WireGuardInput changes the WireGuard settings; nil fields stay.
type WireGuardInput struct {
	Enabled    *bool
	Endpoint   *string
	ListenPort *int
	Address    *string
	// PrivateKey replaces the server key (migration from another server).
	PrivateKey *Key
}

// UpdateWireGuard validates and stores in, creating the server key on first use.
func (s *Service) UpdateWireGuard(ctx context.Context, in WireGuardInput, by *int64) (cfg WireGuardSettings, err error) {
	// Store transactions are serialized, also against other processes.
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		cfg, err = s.updateWireGuard(ctx, tx, in, by)
		return err
	})
	if err != nil {
		return cfg, err
	}
	return cfg, s.apply(ctx)
}

func (s *Service) updateWireGuard(ctx context.Context, tx *store.Store, in WireGuardInput, by *int64) (WireGuardSettings, error) {
	cfg, err := s.wireGuard(ctx, tx)
	if err != nil {
		return cfg, err
	}
	if in.Enabled != nil {
		cfg.Enabled = *in.Enabled
	}
	if in.Endpoint != nil {
		cfg.Endpoint = strings.TrimSpace(*in.Endpoint)
	}
	if in.ListenPort != nil {
		cfg.ListenPort = *in.ListenPort
	}
	if in.Address != nil {
		cfg.Address = strings.TrimSpace(*in.Address)
	}
	if cfg.ListenPort < 1 || cfg.ListenPort > 65535 {
		return cfg, invalid("listen_port", "must be between 1 and 65535")
	}
	if cfg.Endpoint != "" || cfg.Enabled {
		if !validEndpoint(cfg.Endpoint) {
			return cfg, invalid("endpoint", "must be a host name or IP address, optionally with a port")
		}
	}
	network, err := parseNetwork(cfg.Address)
	if err != nil {
		return cfg, err
	}
	cfg.Address = network.String()
	peers, err := tx.VPNPeers.List(ctx)
	if err != nil {
		return cfg, err
	}
	for _, p := range peers {
		a, err := netip.ParseAddr(p.Address)
		if err != nil || !network.Contains(a) || a == network.Addr() {
			return cfg, invalid("address", "device %q uses %s, which does not fit this network; remove the device first", p.Name, p.Address)
		}
	}
	key := in.PrivateKey
	if key == nil && len(cfg.PrivateKeyEnc) == 0 {
		k, err := NewPrivateKey()
		if err != nil {
			return cfg, err
		}
		key = &k
	}
	if key != nil {
		pub, err := key.Public()
		if err != nil {
			return cfg, err
		}
		if cfg.PrivateKeyEnc, err = s.aead.Seal(key[:], []byte(crypto.WireGuardKeyAD())); err != nil {
			return cfg, err
		}
		cfg.PublicKey = pub.String()
	}
	return cfg, tx.Settings.Set(ctx, settingWireGuard, cfg, by)
}

// parseNetwork accepts a private IPv4 network of /16 to /30, written as the
// server's address in it.
func parseNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil || !p.Addr().Is4():
		return p, invalid("address", "must be an IPv4 address with a prefix, such as %s", DefaultWireGuardAddress)
	case !p.Addr().IsPrivate():
		return p, invalid("address", "must be in a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)")
	case p.Bits() < 16 || p.Bits() > 30:
		return p, invalid("address", "the prefix must be between /16 and /30")
	case p.Addr() == p.Masked().Addr() || p.Addr() == broadcast(p):
		return p, invalid("address", "must be a host address, not the network or broadcast address")
	}
	return p, nil
}

func broadcast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		a[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(a)
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// validEndpoint accepts host, host:port, IPv4, [IPv6] and [IPv6]:port. It ends
// up in configuration files, so nothing else may pass.
func validEndpoint(s string) bool {
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return false
		}
		host = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == ""
	}
	return hostRe.MatchString(host)
}

// EndpointWithPort is the endpoint as WireGuard clients need it.
func (c WireGuardSettings) EndpointWithPort() string {
	if c.Endpoint == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(c.Endpoint); err == nil {
		return c.Endpoint
	}
	return net.JoinHostPort(strings.Trim(c.Endpoint, "[]"), strconv.Itoa(c.ListenPort))
}

// ServerAddress is the server's address in the tunnel, without the prefix.
func (c WireGuardSettings) ServerAddress() string {
	addr, _, _ := strings.Cut(c.Address, "/")
	return addr
}

// ClientConfig renders the WireGuard configuration of a device. Only the
// panel's address goes through the tunnel.
func (c WireGuardSettings) ClientConfig(privateKey, address string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s/32
PersistentKeepalive = 25
`, privateKey, address, c.PublicKey, c.EndpointWithPort(), c.ServerAddress())
}

const maxPeerName = 64

// AddPeer allows a device in. address may be empty: the next free one is used.
func (s *Service) AddPeer(ctx context.Context, name, publicKey, address string, by *int64) (*store.VPNPeer, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > maxPeerName || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		return nil, invalid("name", "must be 1 to %d characters", maxPeerName)
	}
	key, err := ParseKey(publicKey)
	if err != nil {
		return nil, invalid("public_key", "%v", err)
	}
	p := &store.VPNPeer{Name: name, PublicKey: key.String(), CreatedBy: by}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		cfg, err := s.wireGuard(ctx, tx)
		if err != nil {
			return err
		}
		if cfg.PublicKey == "" {
			return invalid("name", "turn WireGuard on first")
		}
		if p.PublicKey == cfg.PublicKey {
			return invalid("public_key", "this is the server's key; use the device's own public key")
		}
		network, err := parseNetwork(cfg.Address)
		if err != nil {
			return err
		}
		peers, err := tx.VPNPeers.List(ctx)
		if err != nil {
			return err
		}
		used := map[netip.Addr]bool{network.Addr(): true, network.Masked().Addr(): true, broadcast(network): true}
		for _, o := range peers {
			if o.PublicKey == p.PublicKey {
				return invalid("public_key", "device %q already uses this key", o.Name)
			}
			if a, err := netip.ParseAddr(o.Address); err == nil {
				used[a] = true
			}
		}
		if address = strings.TrimSpace(address); address != "" {
			a, err := netip.ParseAddr(address)
			if err != nil || !network.Contains(a) || used[a] {
				return invalid("address", "must be a free address in %s", network.Masked())
			}
			p.Address = a.String()
			return tx.VPNPeers.Create(ctx, p)
		}
		for a := network.Masked().Addr(); network.Contains(a); a = a.Next() {
			if !used[a] {
				p.Address = a.String()
				return tx.VPNPeers.Create(ctx, p)
			}
		}
		return invalid("name", "the network has no free address left")
	})
	if err != nil {
		return nil, err
	}
	return p, s.apply(ctx)
}

// RemovePeer cuts a device off; an error means that it may still have access.
func (s *Service) RemovePeer(ctx context.Context, id int64) error {
	if err := s.st.VPNPeers.Delete(ctx, id); err != nil {
		return err
	}
	return s.apply(ctx)
}

// Peers lists the allowed devices.
func (s *Service) Peers(ctx context.Context) ([]*store.VPNPeer, error) {
	return s.st.VPNPeers.List(ctx)
}

// ---- Tailscale configuration ----

// Tailscale returns the stored settings.
func (s *Service) Tailscale(ctx context.Context) (TailscaleSettings, error) {
	return tailscale(ctx, s.st)
}

func tailscale(ctx context.Context, st *store.Store) (TailscaleSettings, error) {
	return store.GetOr(ctx, st.Settings, settingTailscale, TailscaleSettings{Hostname: DefaultTailscaleName})
}

var tsNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// UpdateTailscale stores the settings; nil fields stay.
func (s *Service) UpdateTailscale(ctx context.Context, enabled *bool, hostname *string, by *int64) (TailscaleSettings, error) {
	cfg, err := s.storeTailscale(ctx, enabled, hostname, by)
	if err != nil {
		return cfg, err
	}
	return cfg, s.apply(ctx)
}

func (s *Service) storeTailscale(ctx context.Context, enabled *bool, hostname *string, by *int64) (cfg TailscaleSettings, err error) {
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if cfg, err = tailscale(ctx, tx); err != nil {
			return err
		}
		if enabled != nil {
			cfg.Enabled = *enabled
		}
		if hostname != nil {
			cfg.Hostname = strings.ToLower(strings.TrimSpace(*hostname))
		}
		if !tsNameRe.MatchString(cfg.Hostname) {
			return invalid("hostname", "may contain letters, digits and hyphens (at most 63)")
		}
		return tx.Settings.Set(ctx, settingTailscale, cfg, by)
	})
	return cfg, err
}

// ErrLogoutIncomplete means that the node is off and its identity deleted
// here, but Tailscale could not be told: the owner has to remove the machine
// from the tailnet.
var ErrLogoutIncomplete = errors.New("vpn: the node is still listed in the tailnet")

// LogoutTailscale turns Tailscale off and forgets the node's identity. It runs
// to the end when ctx is cancelled.
func (s *Service) LogoutTailscale(ctx context.Context, by *int64) error {
	ctx = context.WithoutCancel(ctx)
	// Off first: whatever happens next, the node does not come back.
	if _, err := s.storeTailscale(ctx, new(false), nil, by); err != nil {
		return err
	}
	s.mu.Lock()
	if s.tsLogout {
		s.mu.Unlock()
		return nil
	}
	node := s.ts
	s.ts, s.tsLogout = nil, true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.tsLogout = false
		s.mu.Unlock()
	}()

	var remote error
	if node != nil {
		remote = node.logout(ctx)
		node.close()
	}
	if err := s.st.Settings.Delete(ctx, settingTailscaleState); err != nil {
		return err
	}
	if remote != nil {
		s.log.Warn("vpn: tailscale logout", slog.Any("err", remote))
		return ErrLogoutIncomplete
	}
	return nil
}

// ---- status ----

// PeerStatus is a device with its live counters.
type PeerStatus struct {
	*store.VPNPeer
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Status is the state shown in the panel.
type Status struct {
	HTTPPort int
	// HTTPS is nil when it is not configured.
	HTTPS     *acmedns.Status
	WireGuard struct {
		WireGuardSettings
		Running   bool
		Error     string
		Diagnosis Diagnosis
		Peers     []PeerStatus
	}
	Tailscale struct {
		TailscaleSettings
		Running  bool
		Error    string
		State    string
		LoginURL string
		DNSName  string
		IPs      []string
	}
}

// Status reads the settings and the live state.
func (s *Service) Status(ctx context.Context) (*Status, error) {
	out := &Status{HTTPPort: s.httpPort()}
	if s.Certs != nil {
		out.HTTPS = new(s.Certs.Status())
	}
	var err error
	if out.WireGuard.WireGuardSettings, err = s.WireGuard(ctx); err != nil {
		return nil, err
	}
	if out.Tailscale.TailscaleSettings, err = s.Tailscale(ctx); err != nil {
		return nil, err
	}
	peers, err := s.st.VPNPeers.List(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	wg, ts := s.wg, s.ts
	out.WireGuard.Running, out.WireGuard.Error = wg != nil, s.wgErr
	out.Tailscale.Running, out.Tailscale.Error = ts != nil, s.tsErr
	var stats map[Key]peerStats
	if wg != nil {
		stats, err = wg.stats()
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var latest time.Time
	out.WireGuard.Peers = make([]PeerStatus, 0, len(peers))
	for _, p := range peers {
		ps := PeerStatus{VPNPeer: p}
		if k, err := ParseKey(p.PublicKey); err == nil {
			st := stats[k]
			ps.Endpoint, ps.LastHandshake, ps.RxBytes, ps.TxBytes = st.Endpoint, st.LastHandshake, st.RxBytes, st.TxBytes
			if st.LastHandshake.After(latest) {
				latest = st.LastHandshake
			}
		}
		out.WireGuard.Peers = append(out.WireGuard.Peers, ps)
	}
	if wg != nil {
		out.WireGuard.Diagnosis = wg.meter.diagnose(time.Now(), latest)
	}
	if ts != nil {
		st, err := ts.status(ctx)
		if err != nil {
			// Starting up or shutting down; the next poll shows the state.
			out.Tailscale.State = "NoState"
			return out, nil
		}
		out.Tailscale.State, out.Tailscale.LoginURL = st.State, st.LoginURL
		out.Tailscale.DNSName, out.Tailscale.IPs = st.DNSName, st.IPs
	}
	return out, nil
}
