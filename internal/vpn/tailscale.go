package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"

	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/store"
)

// tsNode is an embedded Tailscale node that serves the panel in the tailnet.
type tsNode struct {
	hostname string
	node     *tsnet.Server
	srv      *http.Server
	state    *sealedStore
}

func startTailscale(hostname, dir string, state *sealedStore, httpPort int, srv *http.Server, log *slog.Logger) (*tsNode, error) {
	// The node must not upload its logs to Tailscale.
	envknob.SetNoLogsNoSupport()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	n := &tsNode{hostname: hostname, srv: srv, state: state, node: &tsnet.Server{
		Dir: dir, Store: state, Hostname: hostname,
		Logf: func(string, ...any) {},
		// UserLogf carries the login URL: the panel shows it, the log must not.
		UserLogf: func(string, ...any) {},
	}}
	ln, err := n.node.Listen("tcp", fmt.Sprintf(":%d", httpPort))
	if err != nil {
		_ = n.node.Close()
		return nil, err
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("tailscale: http server stopped", slog.Any("err", err))
		}
	}()
	return n, nil
}

func (n *tsNode) close() {
	_ = n.srv.Close()
	_ = n.node.Close()
	n.state.close()
}

// tsStatus is the live state of the node.
type tsStatus struct {
	State    string
	LoginURL string
	DNSName  string
	IPs      []string
}

func (n *tsNode) status(ctx context.Context) (tsStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	lc, err := n.node.LocalClient()
	if err != nil {
		return tsStatus{}, err
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return tsStatus{}, err
	}
	out := tsStatus{State: st.BackendState}
	// It becomes a link in the panel and comes from the control server.
	if strings.HasPrefix(st.AuthURL, "https://") {
		out.LoginURL = st.AuthURL
	}
	if st.Self != nil {
		out.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	for _, ip := range st.TailscaleIPs {
		out.IPs = append(out.IPs, ip.String())
	}
	return out, nil
}

func (n *tsNode) logout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	lc, err := n.node.LocalClient()
	if err != nil {
		return err
	}
	return lc.Logout(ctx)
}

// settingTailscaleState holds the node state (it contains the node's private
// key) as one sealed blob.
const settingTailscaleState = "vpn.tailscale.state"

type sealedState struct {
	StateEnc []byte `json:"state_enc"`
}

// sealedStore is an ipn.StateStore in the panel database, sealed with the
// panel AEAD.
type sealedStore struct {
	st   *store.Store
	aead *crypto.AEAD

	mu     sync.Mutex
	state  map[ipn.StateKey][]byte
	closed bool
}

// close drops later writes: a straggling goroutine of a stopped node must not
// bring back the state of a signed-out one.
func (s *sealedStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}

func newSealedStore(ctx context.Context, st *store.Store, aead *crypto.AEAD) (*sealedStore, error) {
	s := &sealedStore{st: st, aead: aead, state: map[ipn.StateKey][]byte{}}
	raw, err := store.GetOr(ctx, st.Settings, settingTailscaleState, sealedState{})
	if err != nil {
		return nil, err
	}
	if len(raw.StateEnc) == 0 {
		return s, nil
	}
	plain, err := aead.Open(raw.StateEnc, []byte(crypto.TailscaleStateAD()))
	if err != nil {
		return nil, fmt.Errorf("tailscale state: %w", err)
	}
	return s, json.Unmarshal(plain, &s.state)
}

// ReadState implements ipn.StateStore.
func (s *sealedStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.state[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return append([]byte(nil), b...), nil
}

// WriteState implements ipn.StateStore.
func (s *sealedStore) WriteState(id ipn.StateKey, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("vpn: tailscale node is stopped")
	}
	if b == nil {
		delete(s.state, id)
	} else {
		s.state[id] = append([]byte(nil), b...)
	}
	plain, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	enc, err := s.aead.Seal(plain, []byte(crypto.TailscaleStateAD()))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.st.Settings.Set(ctx, settingTailscaleState, sealedState{StateEnc: enc}, nil)
}
