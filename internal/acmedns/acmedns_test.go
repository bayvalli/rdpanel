package acmedns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	panelcrypto "github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/db"
	"github.com/bropines/rdpanel/internal/store"
)

func TestResponder(t *testing.T) {
	r, err := startResponder(t.Context(), "127.0.0.1:0", "_acme-challenge.panel.example.org.", "token-value")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	addr := r.udp.LocalAddr().String()
	for _, network := range []string{"udp", "tcp"} {
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
		// Certificate authorities randomize the letter case.
		got, err := res.LookupTXT(t.Context(), "_aCmE-ChAlLeNgE.pAnEl.example.org.")
		if err != nil || len(got) != 1 || got[0] != "token-value" {
			t.Errorf("%s: %q, %v", network, got, err)
		}
	}

	ask := func(name string, typ dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(r.answer(raw)); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := ask("_acme-challenge.panel.example.org.", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 || len(m.Authorities) != 1 {
		t.Errorf("other type: %+v", m)
	}
	for _, name := range []string{"example.org.", "x._acme-challenge.panel.example.org.", "."} {
		if m := ask(name, dnsmessage.TypeTXT); m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Errorf("%s: %+v", name, m)
		}
	}
	for _, junk := range [][]byte{nil, {1}, bytes.Repeat([]byte{0xff}, 40)} {
		if out := r.answer(junk); out != nil {
			t.Errorf("answered junk %x", junk)
		}
	}
}

// newManager uses a certificate authority that cannot be reached and counts how
// often it is asked for.
func newManager(host string, s *store.Store, aead *panelcrypto.AEAD, orders *int) *Manager {
	return New(Config{Host: host, Directory: "https://127.0.0.1:1/dir", Store: s, AEAD: aead, Log: slog.New(slog.DiscardHandler),
		Needed: func(context.Context) bool { *orders++; return true }})
}

func newStore(t *testing.T) (*store.Store, *panelcrypto.AEAD) {
	t.Helper()
	d, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "panel.db"), db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return store.New(d), newAEAD(t, 7)
}

func newAEAD(t *testing.T, b byte) *panelcrypto.AEAD {
	t.Helper()
	aead, err := panelcrypto.NewAEAD(bytes.Repeat([]byte{b}, panelcrypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

func selfSigned(t *testing.T, host string, from, to time.Time) (key, cert []byte) {
	t.Helper()
	raw, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParseECPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return raw, der
}

func storeCert(t *testing.T, s *store.Store, aead *panelcrypto.AEAD, from, to time.Time) {
	t.Helper()
	key, cert := selfSigned(t, "panel.example.org", from, to)
	m := newManager("panel.example.org", s, aead, new(int))
	mat := &material{Host: m.cfg.Host, Directory: m.cfg.Directory, Key: key, Chain: [][]byte{cert}}
	if err := m.save(t.Context(), settingCertificate, panelcrypto.HTTPSCertificateAD(), mat); err != nil {
		t.Fatal(err)
	}
}

func TestStoredCertificate(t *testing.T) {
	s, aead := newStore(t)
	now := time.Now()
	storeCert(t, s, aead, now.Add(-time.Hour), now.Add(9*time.Hour))
	raw, err := s.Settings.GetRaw(t.Context(), settingCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("panel.example.org")) || bytes.Contains(raw, []byte("chain")) {
		t.Fatal("stored in the clear")
	}

	// The wrong secret key: nothing is ordered and nothing overwritten.
	var orders int
	if err := newManager("panel.example.org", s, newAEAD(t, 8), &orders).step(t.Context()); err == nil || orders != 0 {
		t.Fatalf("unreadable certificate: err %v, %d orders", err, orders)
	}
	m := newManager("panel.example.org", s, aead, &orders)
	if err := m.step(t.Context()); err != nil || orders != 0 {
		t.Fatalf("err %v, %d orders", err, orders)
	}
	got, err := m.TLSConfig().GetCertificate(nil)
	if err != nil || !got.PrivateKey.(*ecdsa.PrivateKey).PublicKey.Equal(got.Leaf.PublicKey) {
		t.Fatalf("certificate after a restart: %v", err)
	}
	// Another host name must not get this certificate.
	m = newManager("other.example.org", s, aead, &orders)
	if err := m.load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TLSConfig().GetCertificate(nil); err == nil {
		t.Fatal("served a certificate of another host")
	}
}

func TestExpiredCertificateIsNotServed(t *testing.T) {
	s, aead := newStore(t)
	now := time.Now()
	storeCert(t, s, aead, now.Add(-2*time.Hour), now.Add(-time.Hour))
	m := newManager("panel.example.org", s, aead, new(int))
	if err := m.load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.TLSConfig().GetCertificate(nil); err == nil || !m.Status().ExpiresAt.IsZero() {
		t.Fatal("an expired certificate is in use")
	}
}

// Failed attempts are counted across restarts, and leave a valid certificate in
// use.
func TestFailedRenewal(t *testing.T) {
	s, aead := newStore(t)
	now := time.Now()
	storeCert(t, s, aead, now.Add(-9*time.Hour), now.Add(time.Hour))
	var orders int
	for range 3 {
		m := newManager("panel.example.org", s, aead, &orders)
		if err := m.step(t.Context()); err == nil {
			t.Fatal("no error")
		}
		if _, err := m.TLSConfig().GetCertificate(nil); err != nil {
			t.Fatal(err)
		}
	}
	if orders != 1 {
		t.Fatalf("%d attempts in three starts, want 1", orders)
	}
	// Another host is not held back by it.
	_ = newManager("other.example.org", s, aead, &orders).step(t.Context())
	if orders != 2 {
		t.Fatal("no attempt for a new host")
	}
}

func TestRenewAt(t *testing.T) {
	from := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for days, want := range map[int]int{90: 60, 45: 30, 6: 4} {
		got := renewAt(&x509.Certificate{NotBefore: from, NotAfter: from.AddDate(0, 0, days)})
		if got != from.AddDate(0, 0, want) {
			t.Errorf("%d days: renewal on day %v", days, got.Sub(from).Hours()/24)
		}
	}
}
