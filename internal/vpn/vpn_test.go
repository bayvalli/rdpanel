package vpn

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"tailscale.com/ipn"

	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/db"
	"github.com/bropines/rdpanel/internal/store"
)

func newService(t *testing.T) *Service {
	t.Helper()
	d, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "panel.db"), db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	aead, err := crypto.NewAEAD(bytes.Repeat([]byte{7}, crypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return New(store.New(d, store.WithSecrets(aead)), aead,
		&config.Config{Listen: ":21114", PublicURL: "https://rd.example.org", DataDir: t.TempDir()}, slog.New(slog.DiscardHandler))
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func keyPair(t *testing.T) (private, public Key) {
	t.Helper()
	private, err := NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if public, err = private.Public(); err != nil {
		t.Fatal(err)
	}
	return private, public
}

// dial returns an HTTP client of a WireGuard device with the given keys.
func dial(t *testing.T, private Key, server string, address string, port int) *http.Client {
	t.Helper()
	sk, err := ParseKey(server)
	if err != nil {
		t.Fatal(err)
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(address)}, nil, tunnelMTU)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=10.66.66.0/24\n",
		hex.EncodeToString(private[:]), hex.EncodeToString(sk[:]), port)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: stack.DialContext, DisableKeepAlives: true}}
}

func get(c *http.Client, url string) (string, error) {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	res, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

func run(t *testing.T, s *Service) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, func(via Via) *http.Server {
			return &http.Server{Handler: Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _, _ := net.SplitHostPort(r.RemoteAddr)
				fmt.Fprintf(w, "%s %s xff=%q", RequestVia(r.Context()), host, r.Header.Get("X-Forwarded-For"))
			}), via, "X-Forwarded-For")}
		})
	}()
	t.Cleanup(func() { stop(); <-done })
}

func waitDiagnosis(t *testing.T, s *Service, want Diagnosis) {
	t.Helper()
	var got Diagnosis
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		st, err := s.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got = st.WireGuard.Diagnosis; got == want {
			return
		}
	}
	t.Fatalf("diagnosis = %q, want %q", got, want)
}

func TestWireGuardAccess(t *testing.T) {
	s, port := newService(t), freeUDPPort(t)
	run(t, s)
	cfg, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Endpoint: new("127.0.0.1"), ListenPort: &port}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitDiagnosis(t, s, DiagnosisNoPackets)

	aPriv, aPub := keyPair(t)
	a, err := s.AddPeer(t.Context(), "Mac", aPub.String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Address != "10.66.66.2" {
		t.Fatalf("address = %s", a.Address)
	}
	client := dial(t, aPriv, cfg.PublicKey, a.Address, port)
	got, err := get(client, "http://10.66.66.1:21114/")
	if err != nil {
		t.Fatal(err)
	}
	if want := `wireguard 10.66.66.2 xff=""`; got != want {
		t.Fatalf("response = %q, want %q", got, want)
	}

	// Nothing but the panel's port is reachable.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := client.Transport.(*http.Transport).DialContext(t.Context(), "tcp",
		fmt.Sprintf("10.66.66.1:%d", ln.Addr().(*net.TCPAddr).Port)); err == nil {
		c.Close()
		t.Fatal("a host port is reachable through the tunnel")
	}

	// A second device does not interrupt the first; removing it cuts only it.
	bPriv, bPub := keyPair(t)
	b, err := s.AddPeer(t.Context(), "PC", bPub.String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	other := dial(t, bPriv, cfg.PublicKey, b.Address, port)
	if _, err := get(other, "http://10.66.66.1:21114/"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePeer(t.Context(), b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := get(other, "http://10.66.66.1:21114/"); err == nil {
		t.Fatal("a removed device still has access")
	}
	if _, err := get(client, "http://10.66.66.1:21114/"); err != nil {
		t.Fatalf("the other device lost access: %v", err)
	}
	st, err := s.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if p := st.WireGuard.Peers; len(p) != 1 || p[0].LastHandshake.IsZero() || p[0].RxBytes == 0 {
		t.Fatalf("peers = %+v", p)
	}

	if _, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(false)}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := get(client, "http://10.66.66.1:21114/"); err == nil {
		t.Fatal("access after WireGuard was turned off")
	}
}

func TestWireGuardDiagnosis(t *testing.T) {
	for _, tc := range []struct {
		name string
		// wrongServer gives the device another server key.
		wrongServer bool
		want        Diagnosis
	}{
		{"wrong server key", true, DiagnosisWrongServerKey},
		{"device not in the list", false, DiagnosisUnknownDevice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, port := newService(t), freeUDPPort(t)
			run(t, s)
			cfg, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Endpoint: new("127.0.0.1"), ListenPort: &port}, nil)
			if err != nil {
				t.Fatal(err)
			}
			server := cfg.PublicKey
			if tc.wrongServer {
				_, other := keyPair(t)
				server = other.String()
			}
			private, _ := keyPair(t)
			if _, err := get(dial(t, private, server, "10.66.66.9", port), "http://10.66.66.1:21114/"); err == nil {
				t.Fatal("connected with a wrong key")
			}
			waitDiagnosis(t, s, tc.want)
		})
	}
}

// A device that was removed and added again connects without a new
// configuration, once its old session is given up.
func TestWireGuardPeerAddedAgain(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a WireGuard rekey")
	}
	t.Parallel()
	s, port := newService(t), freeUDPPort(t)
	run(t, s)
	cfg, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Endpoint: new("127.0.0.1"), ListenPort: &port}, nil)
	if err != nil {
		t.Fatal(err)
	}
	private, public := keyPair(t)
	p, err := s.AddPeer(t.Context(), "Mac", public.String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := dial(t, private, cfg.PublicKey, p.Address, port)
	if _, err := get(client, "http://10.66.66.1:21114/"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePeer(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPeer(t.Context(), "Mac", public.String(), p.Address, nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for time.Since(start) < time.Minute {
		if _, err = get(client, "http://10.66.66.1:21114/"); err == nil {
			t.Logf("reconnected after %s", time.Since(start).Round(time.Second))
			return
		}
	}
	t.Fatalf("no reconnect within a minute: %v", err)
}

// The command line works on the same database in another process.
func TestRunPicksUpChangesOfAnotherProcess(t *testing.T) {
	server, port := newService(t), freeUDPPort(t)
	cli := New(server.st, server.aead, server.cfg, server.log)
	cfg, err := cli.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Endpoint: new("127.0.0.1"), ListenPort: &port}, nil)
	if err != nil {
		t.Fatal(err)
	}
	private, public := keyPair(t)
	p, err := cli.AddPeer(t.Context(), "Mac", public.String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	run(t, server)
	client := dial(t, private, cfg.PublicKey, p.Address, port)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
		if _, err = get(client, "http://10.66.66.1:21114/"); err == nil {
			return
		}
	}
	t.Fatal(err)
}

func TestImportedServerKeyKeepsDevicesWorking(t *testing.T) {
	s := newService(t)
	private, public := keyPair(t)
	cfg, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), PrivateKey: &private}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicKey != public.String() {
		t.Fatal("the imported key was not used")
	}
	raw, err := s.st.Settings.GetRaw(t.Context(), settingWireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), private.String()) {
		t.Fatal("the server key is stored in the clear")
	}
	if _, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Endpoint: new("vpn.example.org")}, nil); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = s.WireGuard(t.Context()); cfg.PublicKey != public.String() {
		t.Fatal("another change replaced the server key")
	}
}

func TestValidation(t *testing.T) {
	s := newService(t)
	field := func(err error) string {
		var fe *FieldError
		if errors.As(err, &fe) {
			return fe.Field
		}
		return fmt.Sprintf("unexpected: %v", err)
	}
	for _, tc := range []struct {
		in   WireGuardInput
		want string
	}{
		{WireGuardInput{ListenPort: new(0)}, "listen_port"},
		{WireGuardInput{ListenPort: new(65536)}, "listen_port"},
		{WireGuardInput{Enabled: new(true), Endpoint: new("")}, "endpoint"},
		{WireGuardInput{Endpoint: new("host\nAllowedIPs = 0.0.0.0/0")}, "endpoint"},
		{WireGuardInput{Endpoint: new("host:99999")}, "endpoint"},
		{WireGuardInput{Address: new("8.8.8.8/24")}, "address"},
		{WireGuardInput{Address: new("10.0.0.0/24")}, "address"},
		{WireGuardInput{Address: new("10.0.0.255/24")}, "address"},
		{WireGuardInput{Address: new("10.0.0.1/8")}, "address"},
		{WireGuardInput{Address: new("fd00::1/64")}, "address"},
	} {
		if _, err := s.UpdateWireGuard(t.Context(), tc.in, nil); err == nil || field(err) != tc.want {
			t.Errorf("%+v: %v, want a %s error", tc.in, err, tc.want)
		}
	}

	_, pub := keyPair(t)
	if _, err := s.AddPeer(t.Context(), "Mac", pub.String(), "", nil); field(err) != "name" {
		t.Errorf("device before setup: %v", err)
	}
	// 10.0.0.0/30 has two host addresses: the server and one device.
	cfg, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Address: new("10.0.0.1/30")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EndpointWithPort() != "rd.example.org:51820" {
		t.Errorf("default endpoint = %q", cfg.EndpointWithPort())
	}
	for name, tc := range map[string]struct{ name, key, address, want string }{
		"no name":       {" ", pub.String(), "", "name"},
		"control chars": {"a\nb", pub.String(), "", "name"},
		"bad key":       {"Mac", "abc", "", "public_key"},
		"server key":    {"Mac", cfg.PublicKey, "", "public_key"},
		"server addr":   {"Mac", pub.String(), "10.0.0.1", "address"},
		"other network": {"Mac", pub.String(), "10.0.1.2", "address"},
	} {
		if _, err := s.AddPeer(t.Context(), tc.name, tc.key, tc.address, nil); err == nil || field(err) != tc.want {
			t.Errorf("%s: %v, want a %s error", name, err, tc.want)
		}
	}
	if _, err := s.AddPeer(t.Context(), "Mac", pub.String(), "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPeer(t.Context(), "Again", pub.String(), "", nil); field(err) != "public_key" {
		t.Errorf("duplicate key: %v", err)
	}
	_, pub2 := keyPair(t)
	if _, err := s.AddPeer(t.Context(), "PC", pub2.String(), "", nil); field(err) != "name" {
		t.Errorf("full network: %v", err)
	}
	if _, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Address: new("10.9.0.1/24")}, nil); field(err) != "address" {
		t.Errorf("network change with devices: %v", err)
	}
	if _, err := s.UpdateTailscale(t.Context(), nil, new("a b"), nil); field(err) != "hostname" {
		t.Errorf("hostname: %v", err)
	}
}

// When the stored state cannot be read, a removed device must not stay in.
func TestUnreadableServerKeyStopsTheTunnel(t *testing.T) {
	s, port := newService(t), freeUDPPort(t)
	run(t, s)
	if _, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true), Endpoint: new("127.0.0.1"), ListenPort: &port}, nil); err != nil {
		t.Fatal(err)
	}
	waitDiagnosis(t, s, DiagnosisNoPackets)
	other, err := crypto.NewAEAD(bytes.Repeat([]byte{8}, crypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	private, _ := keyPair(t)
	if _, err := New(s.st, other, s.cfg, s.log).UpdateWireGuard(t.Context(), WireGuardInput{PrivateKey: &private}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	st, err := s.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.WireGuard.Running || st.WireGuard.Error == "" {
		t.Fatalf("running = %v, error = %q", st.WireGuard.Running, st.WireGuard.Error)
	}
}

// Two changes at once must not undo each other.
func TestConcurrentChanges(t *testing.T) {
	s := newService(t)
	if _, err := s.UpdateWireGuard(t.Context(), WireGuardInput{Enabled: new(true)}, nil); err != nil {
		t.Fatal(err)
	}
	private, public := keyPair(t)
	done := make(chan error, 2)
	go func() {
		_, err := s.UpdateWireGuard(t.Context(), WireGuardInput{PrivateKey: &private}, nil)
		done <- err
	}()
	go func() {
		var err error
		for i := range 20 {
			if _, err = s.UpdateWireGuard(t.Context(), WireGuardInput{Endpoint: new(fmt.Sprintf("h%d.example.org", i))}, nil); err != nil {
				break
			}
		}
		done <- err
	}()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := s.WireGuard(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicKey != public.String() || cfg.Endpoint != "h19.example.org" {
		t.Fatalf("lost a change: key imported = %v, endpoint = %s", cfg.PublicKey == public.String(), cfg.Endpoint)
	}
}

func TestLogoutForgetsTheNode(t *testing.T) {
	s := newService(t)
	st, err := newSealedStore(t.Context(), s.st, s.aead)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState("k", []byte("node-private-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTailscale(t.Context(), new(true), nil, nil); err != nil {
		t.Fatal(err)
	}
	// The browser tab is closed right away.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.LogoutTailscale(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if cfg, err := s.Tailscale(t.Context()); err != nil || cfg.Enabled {
		t.Fatalf("enabled = %v, %v", cfg.Enabled, err)
	}
	if _, err := s.st.Settings.GetRaw(t.Context(), settingTailscaleState); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the node state is still stored: %v", err)
	}
	st.close()
	if err := st.WriteState("k", []byte("late")); err == nil {
		t.Fatal("a stopped node wrote its state")
	}
}

func TestTailscaleStateIsSealed(t *testing.T) {
	s := newService(t)
	st, err := newSealedStore(t.Context(), s.st, s.aead)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReadState("k"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatalf("missing key: %v", err)
	}
	if err := st.WriteState("k", []byte("node-private-key")); err != nil {
		t.Fatal(err)
	}
	again, err := newSealedStore(t.Context(), s.st, s.aead)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := again.ReadState("k"); err != nil || string(b) != "node-private-key" {
		t.Fatalf("read back %q, %v", b, err)
	}
	raw, err := s.st.Settings.GetRaw(t.Context(), settingTailscaleState)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("node-private-key")) || bytes.Contains(raw, []byte("bm9kZS1wcml2YXRlLWtleQ")) {
		t.Fatal("the node state is stored in the clear")
	}
}
