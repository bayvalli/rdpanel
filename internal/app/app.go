// Package app wires configuration, storage, auth primitives and HTTP handlers
// into a runnable server, and implements the rdpanel command line.
package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/bropines/rdpanel/internal/acmedns"
	"github.com/bropines/rdpanel/internal/adminapi"
	"github.com/bropines/rdpanel/internal/auth"
	"github.com/bropines/rdpanel/internal/buildinfo"
	"github.com/bropines/rdpanel/internal/clientapi"
	"github.com/bropines/rdpanel/internal/clientdl"
	"github.com/bropines/rdpanel/internal/clientopts"
	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/db"
	"github.com/bropines/rdpanel/internal/events"
	"github.com/bropines/rdpanel/internal/federation"
	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/ldap"
	"github.com/bropines/rdpanel/internal/logs"
	"github.com/bropines/rdpanel/internal/mailauth"
	"github.com/bropines/rdpanel/internal/metrics"
	"github.com/bropines/rdpanel/internal/relays"
	"github.com/bropines/rdpanel/internal/runtimecfg"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/telegram"
	"github.com/bropines/rdpanel/internal/updatecheck"
	"github.com/bropines/rdpanel/internal/vpn"
	"github.com/bropines/rdpanel/internal/web"
	"github.com/bropines/rdpanel/internal/webhook"
	"github.com/bropines/rdpanel/internal/websessions"
	webdist "github.com/bropines/rdpanel/web"
)

// jwtKeyBytes is the size of a generated JWT key when RUSTDESK_API_JWT_KEY is unset.
const jwtKeyBytes = 48

// App holds every long-lived dependency. There are no package-level singletons;
// handlers receive what they need through their package's Deps.
type App struct {
	Config   *config.Config
	Log      *slog.Logger
	DB       *db.DB
	Store    *store.Store
	AEAD     *crypto.AEAD
	JWT      *auth.ClientJWT
	Hasher   *auth.Hasher
	Limiter  *auth.Backoff
	Registry *prometheus.Registry
	SPA      *web.SPA
	// WebFS is the built SPA (web/dist); /api/v1/docs serves api-docs.html and
	// its assets from it.
	WebFS fs.FS
	// Events is the in-process pub/sub behind /api/v1/events.
	Events *events.Bus
	// EventsAuth authenticates SSE streams (panel sessions, set by the admin
	// API wiring). nil denies every stream.
	EventsAuth events.Authenticator
	// HBBS is the hbbs/hbbr integration (presence, admin channel, reconciler).
	HBBS HBBS
	// Relays manages relays (local, static, agents), the computed hbbs relay
	// list and the agent hub at /agent/v1/*.
	Relays *relays.Service
	// Federation manages peer panels and federated relays (nil unless
	// RDPANEL_FEDERATION_ENABLED: no public endpoints, no sync loop).
	Federation *federation.Service
	// Kicks queues admin "disconnect" requests delivered by client heartbeats;
	// shared by the client API (Take) and the admin API (Kick).
	Kicks *clientapi.MemKickQueue
	// WebSessions maps web client session ids to panel users (ACL checks).
	WebSessions *websessions.Registry
	// ClientOptions are pushed to clients in heartbeat strategies; shared by
	// the client API (StrategyFor) and the admin API (/server/client-options).
	ClientOptions *clientopts.Service
	// TOTP verifies second factors; it implements clientapi's TOTPVerifier
	// (Enrolled/Verify) for the client /api/login tfa step.
	TOTP *adminapi.TOTPService
	// Mail sends e-mail codes and password reset links (internal/mailauth).
	Mail *mailauth.Service
	// LDAP manages directory synchronization and corporate authentication (internal/ldap).
	LDAP *ldap.Service
	// VPN serves the panel inside WireGuard and Tailscale networks (internal/vpn).
	VPN *vpn.Service
	// Certs keeps the certificate for HTTPS inside WireGuard (nil: off).
	Certs *acmedns.Manager
	// Webhook dispatches alerts for critical events (internal/webhook).
	Webhook *webhook.Service
	// Telegram sends approval requests and alerts to a chat (internal/telegram).
	Telegram *telegram.Service
	// StartedAt is when New ran (About page uptime).
	StartedAt time.Time
	// Updates is the cached GitHub release check. It asks GitHub only when
	// called, and the About handler calls it only while the update check
	// setting (Runtime.UpdateCheck) is on.
	Updates *updatecheck.Checker
	// Clients looks up RustDesk releases for the "Install client" page (nil
	// when client downloads are disabled).
	Clients *clientdl.Service
	// Telemetry holds the login / client-token / audit counters.
	Telemetry *metrics.Panel

	// Logs is the in-memory buffer behind Server -> Logs (never nil after New).
	Logs *logs.Buffer

	httpMetrics *httpx.Metrics
	// keySecrets are encodings of loaded key material, hidden from Logs.
	keySecrets []string
	// hbbsAuthz serves /internal/hbbs/authorize (nil when
	// RDPANEL_HBBS_AUTHZ=false).
	hbbsAuthz http.Handler
	// Runtime resolves the settings admins change in the panel (env = default).
	Runtime *runtimecfg.Runtime
}

// New opens the database (applying migrations), loads keys and builds the App.
// Call Close when done.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger, opts ...Option) (*App, error) {
	a := &App{Config: cfg, Log: log, Hasher: auth.NewHasher(), StartedAt: time.Now()}
	for _, o := range opts {
		o(a)
	}
	// Built always: the panel settings update_check.enabled and
	// client_downloads.enabled switch them on and off at runtime.
	a.Updates = updatecheck.New("rdpanel/" + buildinfo.Version + " (+https://github.com/bropines/rdpanel)")
	a.Clients = clientdl.New(filepath.Join(cfg.DataDir, "clients"), cfg.ClientDownloads.Version,
		"rdpanel/"+buildinfo.Version+" (+https://github.com/bropines/rdpanel)")
	var err error
	if a.DB, err = openDB(ctx, cfg, log); err != nil {
		return nil, err
	}
	if err := a.loadKeys(); err != nil {
		_ = a.DB.Close()
		return nil, err
	}
	a.Store = store.New(a.DB, store.WithSecrets(a.AEAD))
	a.Runtime = runtimecfg.New(a.Store.Settings, cfg, a.AEAD)
	SetLogLevel(a.Runtime.LogLevel(ctx))
	a.Limiter = auth.NewBackoff(auth.DefaultBackoffConfig, nil)
	a.Kicks = clientapi.NewMemKickQueue(0, nil)
	a.WebSessions = websessions.New(nil)
	a.ClientOptions = clientopts.New(a.Store, a.AEAD, nil)
	a.TOTP = adminapi.NewTOTPService(a.Store, a.AEAD)
	a.Mail = mailauth.New(mailauth.Options{Store: a.Store, AEAD: a.AEAD, Config: cfg, Log: log.With("component", "mail")})
	a.LDAP = ldap.NewService(a.Store, a.AEAD, log.With("component", "ldap"))
	a.VPN = vpn.New(a.Store, a.AEAD, cfg, log.With("component", "vpn"))
	if cfg.ACME.Host != "" {
		a.Certs = acmedns.New(acmedns.Config{Host: cfg.ACME.Host, DNSListen: cfg.ACME.DNSListen,
			Directory: cfg.ACME.Directory, Store: a.Store, AEAD: a.AEAD, Log: log.With("component", "https"),
			Needed: func(ctx context.Context) bool {
				wg, err := a.VPN.WireGuard(ctx)
				return err == nil && wg.Enabled
			}})
		a.VPN.Certs = a.Certs
	}
	a.Registry = prometheus.NewRegistry()
	a.Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	a.httpMetrics = httpx.NewMetrics(a.Registry)
	a.Telemetry = metrics.New(a.Registry)
	bi := buildinfo.Get()
	metrics.RegisterBuildInfo(a.Registry, bi, bi.HBBRef)
	a.initEvents()
	a.initLogs()
	if err := a.initRelays(); err != nil {
		_ = a.DB.Close()
		return nil, err
	}
	if err := a.initHBBS(); err != nil {
		_ = a.DB.Close()
		return nil, err
	}
	if err := a.initAuthz(); err != nil {
		_ = a.DB.Close()
		return nil, err
	}
	a.initFederation()
	// The webhook URL and secret are read per event (panel setting webhook,
	// RDPANEL_WEBHOOK_* as the default), so it runs even while unset.
	a.Webhook = webhook.New(webhook.Config{
		Resolve: a.Runtime.Webhook,
		Bus:     a.Events,
		Log:     log.With("component", "webhook"),
	})
	a.Telegram = telegram.New(telegram.Config{
		Resolve:      a.Runtime.Telegram,
		ResolveProxy: a.Runtime.TelegramProxy,
		Locale:       cfg.Telegram.Locale,
		Bus:          a.Events,
		Log:          log.With("component", "telegram"),
	})
	a.WebFS = webdist.Dist()
	a.SPA = web.NewSPA(a.WebFS)
	if !a.SPA.Built() {
		log.Warn("web UI not embedded; serving placeholder page (run `make web build`)")
	}
	return a, nil
}

// openDB opens and migrates the panel database.
func openDB(ctx context.Context, cfg *config.Config, log *slog.Logger) (*db.DB, error) {
	var (
		d   *db.DB
		err error
	)
	if cfg.DBType == "postgres" {
		d, err = db.OpenPostgres(ctx, cfg.DatabaseURL.Reveal(), db.PostgresOptions{})
	} else {
		d, err = db.Open(ctx, cfg.DBPath, db.Options{})
	}
	if err != nil {
		return nil, err
	}
	applied, err := d.Migrate(ctx)
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	for _, m := range applied {
		log.Info("applied migration", slog.Int64("version", m.Version), slog.String("source", m.Source))
	}
	return d, nil
}

func (a *App) loadKeys() error {
	cfg := a.Config
	key, src, err := crypto.LoadAEADKey(cfg.SecretKey.Reveal(), cfg.SecretKeyFile)
	if err != nil {
		return err
	}
	a.Log.Info("secrets-at-rest key loaded", slog.String("source", string(src)), slog.String("file", keyFileAttr(src, cfg.SecretKeyFile)))
	if a.AEAD, err = crypto.NewAEAD(key); err != nil {
		return err
	}

	jwtKey := []byte(cfg.Auth.JWTKey.Reveal())
	if len(jwtKey) == 0 {
		jwtKey, src, err = crypto.LoadOrCreateTextKey(cfg.Auth.JWTKeyFile, jwtKeyBytes)
		if err != nil {
			return fmt.Errorf("jwt key: %w", err)
		}
		a.Log.Warn("RUSTDESK_API_JWT_KEY is not set; using a key file instead. "+
			"Set the same value as RUSTDESK_API_JWT_KEY for hbbs if MUST_LOGIN is used.",
			slog.String("source", string(src)), slog.String("file", cfg.Auth.JWTKeyFile))
	}
	a.keySecrets = keyLogSecrets(key, jwtKey)
	if a.JWT, err = auth.NewClientJWT(jwtKey, nil); err != nil {
		return err
	}
	return nil
}

func keyFileAttr(src crypto.KeySource, path string) string {
	if src == crypto.KeyFromEnv {
		return ""
	}
	return path
}

// initFederation builds the federation service when it is enabled; its sync
// loop runs as a worker (startWorkers) and its public endpoints are mounted
// by Handler.
func (a *App) initFederation() {
	cfg := a.Config.Federation
	if !cfg.Enabled {
		return
	}
	a.Federation = federation.NewService(federation.Config{
		Store:        &federation.Store{DB: a.DB, AEAD: a.AEAD},
		Relays:       a.Relays,
		Version:      buildinfo.Get().Version,
		Log:          a.Log.With("component", "federation"),
		InboundToken: cfg.Token.Reveal(),
		AllowPrivate: func(ctx context.Context) bool {
			if a.Relays == nil {
				return false
			}
			o, err := a.Relays.GetOptions(ctx)
			return err == nil && o.AllowPrivateHosts
		},
	})
}

// Close releases resources.
func (a *App) Close() error {
	if a.DB == nil {
		return nil
	}
	return a.DB.Close()
}

// errUsage marks command-line usage errors (exit code 2).
var errUsage = errors.New("usage error")
