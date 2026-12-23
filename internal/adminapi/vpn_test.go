package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/vpn"
)

// newVPNEnv serves the admin API with a VPN service that is configured but not
// run. While via is set, requests come in through that VPN from 10.66.66.2.
func newVPNEnv(t *testing.T) (*b2env, *atomic.Value) {
	t.Helper()
	e := newB2Env(t, b2opts{})
	e.deps.VPN = vpn.New(e.st, e.aead, e.deps.Config, e.deps.Log)
	via := &atomic.Value{}
	via.Store(vpn.Via(""))
	r := chi.NewRouter()
	r.Route("/api/v1/admin", func(r chi.Router) { Register(r, e.deps) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if v := via.Load().(vpn.Via); v != "" {
			req.RemoteAddr = "10.66.66.2:40000"
			vpn.Handler(r, v, "X-Forwarded-For").ServeHTTP(w, req)
			return
		}
		r.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	e.srv = srv
	return e, via
}

const (
	vpnKeyA = "pXGrS9gpX25duYTxGveCxVWTsOJrfTHaRnqKdYOvymM="
	vpnKeyB = "99wZ+dfXGcPLTrRxycetFH5aPwSn4rXCO7mYwNsnKEk="
)

func TestVPNRequiresAdmin(t *testing.T) {
	e, _ := newVPNEnv(t)
	user, _ := e.as("bob", store.RoleUser)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/vpn"},
		{"PUT", "/vpn/wireguard"},
		{"POST", "/vpn/wireguard/peers"},
		{"DELETE", "/vpn/wireguard/peers/1"},
		{"PUT", "/vpn/tailscale"},
		{"POST", "/vpn/tailscale/logout"},
	} {
		code, m, _ := user.do(tc.method, tc.path, map[string]any{})
		wantErr(t, tc.method+" "+tc.path, code, http.StatusForbidden, m, "forbidden")
	}
}

func TestVPNWireGuardAPI(t *testing.T) {
	e, _ := newVPNEnv(t)
	admin, _ := e.as("root", store.RoleAdmin)

	code, m, _ := admin.do("PUT", "/vpn/wireguard", map[string]any{"enabled": true, "endpoint": "bad host"})
	wantErr(t, "bad endpoint", code, http.StatusBadRequest, m, "validation_failed")

	code, body := admin.b2bRaw("PUT", "/vpn/wireguard", map[string]any{"enabled": true, "endpoint": "vpn.example.org"})
	if code != http.StatusOK {
		t.Fatalf("enable: %d %s", code, body)
	}
	if strings.Contains(body, "private") || !strings.Contains(body, `"client_endpoint":"vpn.example.org:51820"`) {
		t.Fatalf("unexpected state: %s", body)
	}

	code, m, _ = admin.do("POST", "/vpn/wireguard/peers", map[string]any{"name": "Mac", "public_key": vpnKeyA})
	want(t, "add device", code, http.StatusCreated, m)
	if m["address"] != "10.66.66.2" {
		t.Fatalf("address = %v", m["address"])
	}
	id := idOf(m)
	code, m, _ = admin.do("POST", "/vpn/wireguard/peers", map[string]any{"name": "Again", "public_key": vpnKeyA})
	wantErr(t, "same key", code, http.StatusBadRequest, m, "validation_failed")

	code, m, _ = admin.do("DELETE", "/vpn/wireguard/peers/"+id, nil)
	want(t, "remove device", code, http.StatusNoContent, m)
	code, m, _ = admin.do("DELETE", "/vpn/wireguard/peers/"+id, nil)
	wantErr(t, "remove twice", code, http.StatusNotFound, m, "not_found")
}

// A client that hangs up must not leave a change without its audit entry.
func TestVPNChangeIsAuditedAfterDisconnect(t *testing.T) {
	e, _ := newVPNEnv(t)
	_, u := e.as("root", store.RoleAdmin)
	a := &resources{authCore: newAuthCore(e.deps)}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), sessionCtxKey{}, &SessionInfo{User: u}))
	cancel()
	r := httptest.NewRequest("PUT", "/vpn/wireguard", strings.NewReader(`{"enabled":true,"endpoint":"vpn.example.org"}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.vpnReady(a.handleUpdateVPNWireGuard)(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var n int
	if err := e.st.Querier().QueryRowContext(t.Context(), `SELECT count(*) FROM admin_audit WHERE action = 'vpn.wireguard_update'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit entries = %d, %v", n, err)
	}
}

// A change that would cut the admin's own connection is refused.
func TestVPNSelfLockout(t *testing.T) {
	e, via := newVPNEnv(t)
	admin, _ := e.as("root", store.RoleAdmin)
	code, m, _ := admin.do("PUT", "/vpn/wireguard", map[string]any{"enabled": true, "endpoint": "vpn.example.org"})
	want(t, "enable", code, http.StatusOK, m)
	_, m, _ = admin.do("POST", "/vpn/wireguard/peers", map[string]any{"name": "Mac", "public_key": vpnKeyA})
	own := idOf(m)
	_, m, _ = admin.do("POST", "/vpn/wireguard/peers", map[string]any{"name": "PC", "public_key": vpnKeyB})
	other := idOf(m)

	via.Store(vpn.ViaWireGuard)
	for what, body := range map[string]map[string]any{
		"turn off":    {"enabled": false},
		"port":        {"listen_port": 51821},
		"own address": {"address": "10.66.66.9/24"},
	} {
		code, m, _ := admin.do("PUT", "/vpn/wireguard", body)
		wantErr(t, what, code, http.StatusConflict, m, "vpn_self_lockout")
	}
	code, m, _ = admin.do("DELETE", "/vpn/wireguard/peers/"+own, nil)
	wantErr(t, "own device", code, http.StatusConflict, m, "vpn_self_lockout")
	code, m, _ = admin.do("DELETE", "/vpn/wireguard/peers/"+other, nil)
	want(t, "other device", code, http.StatusNoContent, m)
	// Saving the form unchanged is no lockout.
	code, m, _ = admin.do("PUT", "/vpn/wireguard", map[string]any{"endpoint": "new.example.org", "listen_port": 51820, "address": "10.66.66.1/24"})
	want(t, "endpoint", code, http.StatusOK, m)

	via.Store(vpn.ViaTailscale)
	code, m, _ = admin.do("PUT", "/vpn/tailscale", map[string]any{"enabled": false})
	wantErr(t, "tailscale off", code, http.StatusConflict, m, "vpn_self_lockout")
	code, m, _ = admin.do("POST", "/vpn/tailscale/logout", nil)
	wantErr(t, "tailscale logout", code, http.StatusConflict, m, "vpn_self_lockout")
	code, m, _ = admin.do("DELETE", "/vpn/wireguard/peers/"+own, nil)
	want(t, "device while on tailscale", code, http.StatusNoContent, m)
}
