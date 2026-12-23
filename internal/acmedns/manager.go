// Package acmedns gets and renews a TLS certificate for a panel that the
// internet cannot reach. The certificate authority checks one DNS record,
// _acme-challenge.<host>, whose name is delegated to this server with an NS
// record; the package answers that query itself. So no credentials of the DNS
// provider are needed.
package acmedns

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	panelcrypto "github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/store"
)

const (
	settingCertificate = "https.certificate"
	settingAccount     = "https.account"
)

const (
	obtainTimeout = 3 * time.Minute
	saveTimeout   = 10 * time.Second
	// Certificate authorities limit failed attempts per hour.
	firstRetry = 15 * time.Minute
	maxRetry   = 12 * time.Hour
	// afterSuccess is the least time between two certificates.
	afterSuccess  = 12 * time.Hour
	checkInterval = time.Minute
)

// Config configures a Manager.
type Config struct {
	Host      string
	DNSListen string
	// Directory is the ACME directory URL.
	Directory string
	// Needed reports whether a certificate has a use now; none is ordered
	// otherwise.
	Needed func(context.Context) bool
	Store  *store.Store
	AEAD   *panelcrypto.AEAD
	Log    *slog.Logger
}

// Manager holds the certificate of one host.
type Manager struct {
	cfg Config

	mu      sync.RWMutex
	cert    *tls.Certificate
	lastErr string

	// Used by Run only.
	loaded  bool
	account account
	// unsaved is a certificate in use that could not be stored yet.
	unsaved *material
}

// New returns a Manager; Run loads, issues and renews the certificate.
func New(cfg Config) *Manager { return &Manager{cfg: cfg} }

// Status is shown in the panel.
type Status struct {
	Host      string
	ExpiresAt time.Time // zero: no valid certificate
	Error     string    // of the last attempt
}

// current returns the certificate while it is valid, else nil.
func (m *Manager) current() *tls.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil || time.Now().After(m.cert.Leaf.NotAfter) {
		return nil
	}
	return m.cert
}

// Status returns the current state.
func (m *Manager) Status() Status {
	s := Status{Host: m.cfg.Host}
	if c := m.current(); c != nil {
		s.ExpiresAt = c.Leaf.NotAfter
	}
	m.mu.RLock()
	s.Error = m.lastErr
	m.mu.RUnlock()
	return s
}

// TLSConfig serves the current certificate.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := m.current(); c != nil {
			return c, nil
		}
		return nil, errors.New("no valid certificate")
	}}
}

// Run keeps the certificate valid until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(checkInterval)
	defer t.Stop()
	for {
		if err := m.step(ctx); ctx.Err() == nil {
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			m.mu.Lock()
			changed := msg != m.lastErr
			m.lastErr = msg
			m.mu.Unlock()
			if changed && err != nil {
				m.cfg.Log.Warn("https: certificate", slog.String("host", m.cfg.Host), slog.Any("err", err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step does what is due: load, store or renew.
func (m *Manager) step(ctx context.Context) error {
	if !m.loaded {
		// Nothing is ordered or written until the stored state is known: an
		// unreadable one may be fine again with the right secret key.
		if err := m.load(ctx); err != nil {
			return fmt.Errorf("the stored certificate cannot be read (was the panel's secret key replaced?): %w", err)
		}
		m.loaded = true
	}
	if m.unsaved != nil {
		if err := m.save(ctx, settingCertificate, panelcrypto.HTTPSCertificateAD(), m.unsaved); err != nil {
			return fmt.Errorf("the certificate is in use, but could not be stored: %w", err)
		}
		m.unsaved = nil
	}
	if c := m.current(); c != nil && time.Now().Before(renewAt(c.Leaf)) {
		return nil
	}
	if time.Now().Before(m.account.NextAttempt) {
		if m.account.LastError == "" {
			return nil
		}
		return errors.New(m.account.LastError)
	}
	if !m.cfg.Needed(ctx) {
		return nil
	}
	return m.renew(ctx)
}

// renewAt is after two thirds of the lifetime, whatever that is.
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
}

// account is the stored ACME account with the retry state, which has to survive
// restarts: the limits of certificate authorities do.
type account struct {
	Host        string        `json:"host"`
	Directory   string        `json:"directory"`
	Key         []byte        `json:"key"`
	NextAttempt time.Time     `json:"next_attempt"`
	Retry       time.Duration `json:"retry"`
	LastError   string        `json:"last_error"`
}

// material is a stored certificate with its private key.
type material struct {
	Host      string   `json:"host"`
	Directory string   `json:"directory"`
	Key       []byte   `json:"key"`
	Chain     [][]byte `json:"chain"`
}

type sealed struct {
	DataEnc []byte `json:"data_enc"`
}

func (m *Manager) load(ctx context.Context) error {
	var (
		acc account
		mat material
	)
	if err := m.read(ctx, settingAccount, panelcrypto.HTTPSAccountAD(), &acc); err != nil {
		return err
	}
	if err := m.read(ctx, settingCertificate, panelcrypto.HTTPSCertificateAD(), &mat); err != nil {
		return err
	}
	if acc.Directory != m.cfg.Directory {
		acc = account{}
	}
	if acc.Host != m.cfg.Host {
		// Another name has not failed yet.
		acc = account{Key: acc.Key}
	}
	acc.Host, acc.Directory = m.cfg.Host, m.cfg.Directory
	m.account = acc
	if mat.Host != m.cfg.Host || mat.Directory != m.cfg.Directory {
		return nil
	}
	cert, err := mat.certificate()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cert = cert
	m.mu.Unlock()
	return nil
}

// read leaves dst alone when key is unset.
func (m *Manager) read(ctx context.Context, key, ad string, dst any) error {
	raw, err := store.GetOr(ctx, m.cfg.Store.Settings, key, sealed{})
	if err != nil || len(raw.DataEnc) == 0 {
		return err
	}
	plain, err := m.cfg.AEAD.Open(raw.DataEnc, []byte(ad))
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

// save also runs to the end when ctx is cancelled: what it stores cannot be had
// again at will.
func (m *Manager) save(ctx context.Context, key, ad string, v any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	enc, err := m.cfg.AEAD.Seal(plain, []byte(ad))
	if err != nil {
		return err
	}
	return m.cfg.Store.Settings.Set(ctx, key, sealed{DataEnc: enc}, nil)
}

func (mat *material) certificate() (*tls.Certificate, error) {
	key, err := x509.ParseECPrivateKey(mat.Key)
	if err != nil {
		return nil, err
	}
	if len(mat.Chain) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(mat.Chain[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(mat.Host); err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("the certificate does not belong to the key")
	}
	return &tls.Certificate{Certificate: mat.Chain, PrivateKey: key, Leaf: leaf}, nil
}

// renew orders a certificate and serves it; step stores it.
func (m *Manager) renew(ctx context.Context) error {
	if len(m.account.Key) == 0 {
		k, err := newKey()
		if err != nil {
			return err
		}
		m.account.Key = k
	}
	m.account.Retry = min(max(2*m.account.Retry, firstRetry), maxRetry)
	m.account.NextAttempt = time.Now().Add(m.account.Retry)
	m.account.LastError = "the last attempt was interrupted"
	// Before the order: an attempt that cannot be counted is not made.
	if err := m.saveAccount(ctx); err != nil {
		return err
	}
	mat, err := m.obtain(ctx)
	if err != nil {
		m.account.LastError = err.Error()
		if d, limited := acme.RateLimit(err); limited && d > m.account.Retry {
			m.account.NextAttempt = time.Now().Add(d)
		}
		if saveErr := m.saveAccount(ctx); saveErr != nil {
			m.cfg.Log.Warn("https: retry state not stored", slog.Any("err", saveErr))
		}
		return err
	}
	cert, err := mat.certificate()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cert = cert
	m.mu.Unlock()
	m.unsaved = mat
	m.cfg.Log.Info("https: certificate issued", slog.String("host", m.cfg.Host), slog.Time("expires", cert.Leaf.NotAfter))
	m.account.Retry, m.account.LastError, m.account.NextAttempt = 0, "", time.Now().Add(afterSuccess)
	if err := m.saveAccount(ctx); err != nil {
		m.cfg.Log.Warn("https: retry state not stored", slog.Any("err", err))
	}
	return m.step(ctx) // stores it
}

func (m *Manager) saveAccount(ctx context.Context) error {
	return m.save(ctx, settingAccount, panelcrypto.HTTPSAccountAD(), m.account)
}

func (m *Manager) obtain(ctx context.Context) (*material, error) {
	ctx, cancel := context.WithTimeout(ctx, obtainTimeout)
	defer cancel()
	accountKey, err := x509.ParseECPrivateKey(m.account.Key)
	if err != nil {
		return nil, err
	}
	mat := &material{Host: m.cfg.Host, Directory: m.cfg.Directory}
	if mat.Key, err = newKey(); err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(mat.Key)
	if err != nil {
		return nil, err
	}
	mat.Chain, err = m.order(ctx, accountKey, key)
	return mat, err
}

func newKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return x509.MarshalECPrivateKey(k)
}

func (m *Manager) order(ctx context.Context, account, key crypto.Signer) ([][]byte, error) {
	c := &acme.Client{Key: account, DirectoryURL: m.cfg.Directory, UserAgent: "rdpanel"}
	if _, err := c.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("ACME account: %w", err)
	}
	o, err := c.AuthorizeOrder(ctx, acme.DomainIDs(m.cfg.Host))
	if err != nil {
		return nil, fmt.Errorf("ACME order: %w", err)
	}
	for _, u := range o.AuthzURLs {
		if err := m.authorize(ctx, c, u); err != nil {
			return nil, err
		}
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		return nil, fmt.Errorf("ACME order: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{m.cfg.Host}}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := c.CreateCertFromOrder(ctx, o, csr, true)
	if err != nil {
		return nil, fmt.Errorf("ACME certificate: %w", err)
	}
	return chain, nil
}

func (m *Manager) authorize(ctx context.Context, c *acme.Client, url string) error {
	z, err := c.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("ACME authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	for _, ch := range z.Challenges {
		if ch.Type != "dns-01" {
			continue
		}
		value, err := c.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return err
		}
		r, err := startResponder(ctx, m.cfg.DNSListen, "_acme-challenge."+m.cfg.Host+".", value)
		if err != nil {
			return err
		}
		defer r.close()
		if _, err := c.Accept(ctx, ch); err != nil {
			return fmt.Errorf("ACME challenge: %w", err)
		}
		if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
			return fmt.Errorf("the certificate authority could not check _acme-challenge.%s (is it delegated to this server, and DNS port 53 open?): %w", m.cfg.Host, err)
		}
		return nil
	}
	return errors.New("the certificate authority offers no DNS challenge")
}
