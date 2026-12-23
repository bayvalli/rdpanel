package vpn

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// tunnelMTU is the usual WireGuard MTU (1500 minus the IPv6 overhead).
const tunnelMTU = 1420

// wgSpec is what a running tunnel was started with; a change restarts it.
type wgSpec struct {
	key     Key
	address netip.Addr
	port    int
}

// wgPeer is a device allowed into the tunnel, bound to one address.
type wgPeer struct {
	key  Key
	addr netip.Addr
}

// peerStats are the live counters of one peer.
type peerStats struct {
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// wgTunnel is a WireGuard device on a userspace network stack: no kernel
// interface, no privileges, and peers can reach nothing but the listener.
type wgTunnel struct {
	spec  wgSpec
	dev   *device.Device
	srvs  map[int]*http.Server
	meter *packetMeter
	peers map[Key]netip.Addr
}

// startWireGuard serves srvs by TCP port inside the tunnel, with TLS where a
// server has a TLSConfig.
func startWireGuard(spec wgSpec, peers []wgPeer, srvs map[int]*http.Server, log *slog.Logger) (*wgTunnel, error) {
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{spec.address}, nil, tunnelMTU)
	if err != nil {
		return nil, fmt.Errorf("network stack: %w", err)
	}
	pub, err := spec.key.Public()
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	meter := newPacketMeter(pub)
	dev := device.NewDevice(tun, &meteredBind{Bind: conn.NewDefaultBind(), meter: meter}, &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { log.Warn("wireguard: " + fmt.Sprintf(format, args...)) },
	})
	t := &wgTunnel{spec: spec, dev: dev, srvs: srvs, meter: meter, peers: map[Key]netip.Addr{}}
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(spec.key[:]), spec.port)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure: %w", err)
	}
	if err := t.sync(peers); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("listen on UDP %d: %w", spec.port, err)
	}
	for port, srv := range srvs {
		ln, err := stack.ListenTCP(&net.TCPAddr{Port: port})
		if err != nil {
			t.close()
			return nil, fmt.Errorf("listen in tunnel: %w", err)
		}
		serve := srv.Serve
		if srv.TLSConfig != nil {
			serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
		}
		go func() {
			if err := serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warn("wireguard: http server stopped", slog.Int("port", port), slog.Any("err", err))
			}
		}()
	}
	return t, nil
}

// sync applies the difference to the running peers, so that sessions of
// unchanged peers survive.
func (t *wgTunnel) sync(want []wgPeer) error {
	next := make(map[Key]netip.Addr, len(want))
	var b strings.Builder
	for _, p := range want {
		next[p.key] = p.addr
		if cur, ok := t.peers[p.key]; !ok || cur != p.addr {
			fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/%d\n",
				hex.EncodeToString(p.key[:]), p.addr, p.addr.BitLen())
		}
	}
	// Removals go first: a new peer may take over a freed address.
	var rm strings.Builder
	for k := range t.peers {
		if _, ok := next[k]; !ok {
			fmt.Fprintf(&rm, "public_key=%s\nremove=true\n", hex.EncodeToString(k[:]))
		}
	}
	if rm.Len()+b.Len() == 0 {
		return nil
	}
	if err := t.dev.IpcSet(rm.String() + b.String()); err != nil {
		return fmt.Errorf("configure peers: %w", err)
	}
	t.peers = next
	return nil
}

func (t *wgTunnel) close() {
	for _, srv := range t.srvs {
		_ = srv.Close()
	}
	t.dev.Close()
}

// stats reads the live counters by public key.
func (t *wgTunnel) stats() (map[Key]peerStats, error) {
	raw, err := t.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	out := map[Key]peerStats{}
	var (
		cur  Key
		have bool
		s    peerStats
		sec  int64
	)
	flush := func() {
		if have {
			out[cur] = s
		}
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "public_key":
			flush()
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != len(cur) {
				return nil, errors.New("vpn: malformed device state")
			}
			copy(cur[:], b)
			have, s, sec = true, peerStats{}, 0
		case "endpoint":
			s.Endpoint = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			if n, _ := strconv.ParseInt(v, 10, 64); sec > 0 {
				s.LastHandshake = time.Unix(sec, n)
			}
		case "rx_bytes":
			s.RxBytes, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			s.TxBytes, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return out, sc.Err()
}

// WireGuard handshake initiation: message type 1, always 148 bytes.
const (
	initiationType = 1
	initiationSize = 148
)

// packetMeter watches incoming packets so the panel can say why a device does
// not connect. WireGuard itself drops bad handshakes silently.
type packetMeter struct {
	checker device.CookieChecker
	packets atomic.Int64
	// Unix nanoseconds of the last handshake initiation made for this
	// server's public key, and for another key.
	lastForUs, lastForOther atomic.Int64
}

func newPacketMeter(pub Key) *packetMeter {
	m := &packetMeter{}
	m.checker.Init(device.NoisePublicKey(pub))
	return m
}

func (m *packetMeter) observe(p []byte) {
	m.packets.Add(1)
	if len(p) != initiationSize || binary.LittleEndian.Uint32(p) != initiationType {
		return
	}
	now := time.Now().UnixNano()
	if m.checker.CheckMAC1(p) {
		m.lastForUs.Store(now)
	} else {
		m.lastForOther.Store(now)
	}
}

// Diagnosis explains the state of the WireGuard port.
type Diagnosis string

const (
	// DiagnosisOK: nothing suspicious.
	DiagnosisOK Diagnosis = "ok"
	// DiagnosisNoPackets: nothing arrived since the start; usually a firewall
	// or an unpublished UDP port.
	DiagnosisNoPackets Diagnosis = "no_packets"
	// DiagnosisWrongServerKey: a device uses another server public key.
	DiagnosisWrongServerKey Diagnosis = "wrong_server_key"
	// DiagnosisUnknownDevice: a device has the right server key, but its own
	// key is not in the list.
	DiagnosisUnknownDevice Diagnosis = "unknown_device"
)

const (
	// problemWindow is how long a failed handshake is reported (clients retry
	// every 5 s).
	problemWindow = time.Minute
	// handshakeGrace is how long an initiation may take to complete.
	handshakeGrace = 5 * time.Second
)

func (m *packetMeter) diagnose(now, latestHandshake time.Time) Diagnosis {
	if m.packets.Load() == 0 {
		return DiagnosisNoPackets
	}
	if ns := m.lastForOther.Load(); ns > 0 && now.Sub(time.Unix(0, ns)) < problemWindow {
		return DiagnosisWrongServerKey
	}
	if ns := m.lastForUs.Load(); ns > 0 {
		at := time.Unix(0, ns)
		if now.Sub(at) < problemWindow && at.Sub(latestHandshake) > handshakeGrace && now.Sub(at) > 0 {
			return DiagnosisUnknownDevice
		}
	}
	return DiagnosisOK
}

// meteredBind passes every received packet by a packetMeter.
type meteredBind struct {
	conn.Bind
	meter *packetMeter
}

func (b *meteredBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	for i, receive := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := receive(bufs, sizes, eps)
			for j := range n {
				b.meter.observe(bufs[j][:sizes[j]])
			}
			return n, err
		}
	}
	return fns, actual, nil
}
