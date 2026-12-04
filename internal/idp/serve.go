package idp

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"filippo.io/passkey"
	"github.com/oklog/run"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"lds.li/keyset"
	"lds.li/oauth2ext/dpop"
	"lds.li/oauth2ext/jwt"
	"lds.li/passidp/internal/admincli"
	"lds.li/passidp/internal/adminui"
	"lds.li/passidp/internal/auth"
	"lds.li/passidp/internal/clients"
	"lds.li/passidp/internal/config"
	"lds.li/passidp/internal/oauth2as"
	"lds.li/passidp/internal/oauth2as/discovery"
	"lds.li/passidp/internal/oidcsvr"
	"lds.li/passidp/internal/policy"
	"lds.li/passidp/internal/storage"
	"lds.li/passidp/internal/webcommon"
	"lds.li/session"
	"lds.li/web"
	"lds.li/web/csp"
	"lds.li/web/proxyhdrs"
	"lds.li/web/requestid"
)

const (
	dbscRegistrationPath = "/dbsc/register"
	dbscRefreshPath      = "/dbsc/refresh"
)

type ServeCmd struct {
	ListenAddr  string `default:"localhost:8085" env:"IDP_LISTEN_ADDR" help:"Listen address for the server."`
	MetricsAddr string `env:"IDP_METRICS_ADDR" help:"Expose Prometheus metrics on the given host:port."`
	CertFile    string `env:"IDP_CERT_FILE" help:"Path to the TLS certificate file."`
	KeyFile     string `env:"IDP_KEY_FILE" help:"Path to the TLS key file."`
}

func (c *ServeCmd) Run(ctx context.Context, config *config.Config, paths admincli.Paths) error {
	var g run.Group
	g.Add(run.ContextHandler(ctx))

	credStore, err := storage.NewCredentialFile(paths.CredentialStorePath)
	if err != nil {
		return fmt.Errorf("open credential store from %s: %w", paths.CredentialStorePath, err)
	}

	sqlPath := storage.StateSQLitePath(paths.StatePath)
	sqlDB, err := storage.Open(sqlPath)
	if err != nil {
		return fmt.Errorf("open sqlite state from %s: %w", sqlPath, err)
	}

	oauth2Store, err := oauth2as.NewSQLStorage(sqlDB)
	if err != nil {
		return fmt.Errorf("create oauth2 storage: %w", err)
	}
	sessionStore, err := storage.NewSessionStore(sqlDB)
	if err != nil {
		return fmt.Errorf("create session store: %w", err)
	}
	keysetStore, err := storage.NewKeysetStore(sqlDB)
	if err != nil {
		return fmt.Errorf("create keyset store: %w", err)
	}
	enrollmentStore := storage.NewEnrollmentStore(sqlDB)
	dynamicClientStore := storage.NewDynamicClientStore(sqlDB)
	dpopReplayStore := storage.NewDPoPReplayStore(sqlDB)

	gc := &storage.GarbageCollector{
		OAuth2: oauth2Store, Sessions: sessionStore, Enrollments: enrollmentStore,
		DynamicClients: dynamicClientStore, DPoPReplay: dpopReplayStore,
	}
	g.Add(gc.Run(1 * time.Hour))
	g.Add(func() error {
		<-ctx.Done()
		return nil
	}, func(error) {
		if err := sqlDB.Close(); err != nil {
			slog.Error("close sqlite state", slog.String("error", err.Error()))
		}
	})

	staticClients, err := clients.NewStaticClients(config.Clients)
	if err != nil {
		return fmt.Errorf("configure static clients: %w", err)
	}
	for _, remote := range staticClients.RemoteJWKS() {
		// Each loader gets its own context so the group can stop it when
		// another actor exits, not only when the process context is cancelled.
		loadCtx, stopLoad := context.WithCancel(ctx)
		g.Add(func() error { return remote.Run(loadCtx) }, func(error) { stopLoad() })
	}
	multiClients := clients.NewMultiClients(staticClients,
		&clients.DynamicClients{DB: dynamicClientStore, SigningAlgorithms: config.SigningAlgorithms},
	)

	if err := credStore.ApplyConfig(config.Users, config.ParsedIssuer.Hostname()); err != nil {
		return fmt.Errorf("apply passkey user config: %w", err)
	}

	idph, err := NewIDP(ctx, &g, config, credStore, oauth2Store, sessionStore, keysetStore, enrollmentStore, dpopReplayStore, config.ParsedIssuer, multiClients)
	if err != nil {
		return fmt.Errorf("start server: %v", err)
	}

	mux := http.NewServeMux()

	log.Printf("mounting at hostname %s", config.ParsedIssuer.Hostname())

	mux.Handle(config.ParsedIssuer.Hostname()+"/", idph)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello, World! %s, host: %s", r.URL.Path, r.URL.Hostname())
	}))

	hs := &http.Server{
		Addr:    c.ListenAddr,
		Handler: mux,
	}

	g.Add(func() error {
		if c.CertFile != "" && c.KeyFile != "" {
			slog.Info("server listing", slog.String("addr", "https://"+c.ListenAddr))
			if err := hs.ListenAndServeTLS(c.CertFile, c.KeyFile); err != nil {
				return fmt.Errorf("serving https: %v", err)
			}
		} else {
			slog.Info("server listing", slog.String("addr", "http://"+c.ListenAddr))
			if err := hs.ListenAndServe(); err != nil {
				return fmt.Errorf("serving http: %v", err)
			}
		}
		return nil
	}, func(error) {
		// new context for this, parent is likely already shut down
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	})

	{
		if c.MetricsAddr != "" {
			mux := http.NewServeMux()
			mux.Handle("/metrics", promhttp.Handler())
			promsrv := &http.Server{Addr: c.MetricsAddr, Handler: mux}

			g.Add(func() error {
				slog.Info("metrics server listing", slog.String("addr", "http://"+c.MetricsAddr))
				if err := promsrv.ListenAndServe(); err != nil {
					return fmt.Errorf("serving metrics: %v", err)
				}
				return nil
			}, func(error) {
				promsrv.Close()
			})
		}
	}

	mux.Handle("GET /healthz", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))

	if err := g.Run(); err != nil {
		return fmt.Errorf("run: %v", err)
	}

	return nil
}

// IDP is the identity provider's HTTP handler.
type IDP struct {
	http.Handler
	keysets *keysetHandles
}

// MaintainKeys runs one keyset rotation pass and reloads the signing keys.
// NewIDP adds a loop that does this to its run.Group; hosts that do not run
// the group, such as one woken by a scheduler, call this instead.
func (i *IDP) MaintainKeys(ctx context.Context) error {
	return i.keysets.Maintain(ctx)
}

// NewIDP creates a new IDP server for the given params. Background key
// maintenance is added to g.
func NewIDP(ctx context.Context, g *run.Group, cfg *config.Config, credStore *storage.CredentialFile, oauth2 *oauth2as.Storage, sessionStore session.Store, keysetStore keyset.AdminStore, enrollments *storage.EnrollmentStore, dpopReplay dpop.ReplayStore, issuerURL *url.URL, clients *clients.MultiClients) (*IDP, error) {
	signingAlgs := cfg.SigningAlgorithms
	if len(signingAlgs) == 0 {
		signingAlgs = config.DefaultSigningAlgorithms
	}
	keysets, err := initKeysets(ctx, keysetStore, signingAlgs)
	if err != nil {
		return nil, fmt.Errorf("initializing keysets: %w", err)
	}
	g.Add(keysets.Run(keyMaintenanceInterval))
	oidcSigner, oidcKeys, sessionMAC := keysets.signer, keysets.keys, keysets.session

	sessionOpts := session.ManagerOptions{
		IdleTimeout:     cfg.SessionDuration.Duration(),
		IDAuthenticator: sessionMAC,
		KeyErrorHandler: func(ctx context.Context, key string, err error) {
			slog.WarnContext(ctx, "discarding undecodable session value", slog.String("key", key), slog.String("error", err.Error()))
		},
	}
	dbscEnabled := false
	if dbscRefresh := cfg.Serving.DBSCRefreshInterval.Duration(); dbscRefresh > 0 {
		if issuerURL.Scheme != "https" {
			slog.WarnContext(ctx, "DBSC disabled: issuer must use HTTPS", slog.String("issuer", issuerURL.String()))
		} else {
			dbscEnabled = true
			sessionOpts.DBSC = &session.DBSCOptions{
				// The library domain-separates grant and challenge MACs from
				// cookie credential MACs, so one keyset serves both.
				GrantAuthenticator: sessionMAC,
				RefreshInterval:    dbscRefresh,
				Origin:             issuerURL.Scheme + "://" + issuerURL.Host,
				RegistrationPath:   dbscRegistrationPath,
				RefreshPath:        dbscRefreshPath,
			}
			slog.InfoContext(ctx, "DBSC enabled",
				slog.Duration("refresh_interval", dbscRefresh),
				slog.String("origin", sessionOpts.DBSC.Origin),
			)
		}
	}

	sessionManager, err := session.NewManager(sessionStore, sessionOpts)
	if err != nil {
		return nil, fmt.Errorf("creating session manager: %w", err)
	}
	sessionMiddleware, err := session.NewMiddleware(sessionManager, session.MiddlewareOptions{
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.ErrorContext(r.Context(), "loading session", slog.String("error", err.Error()))
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("creating session middleware: %w", err)
	}

	cspOpts := []csp.HandlerOpt{
		csp.DefaultSrc(`'none'`),
		csp.ImgSrc(`'self'`),
		csp.ConnectSrc(`'self'`),
		csp.FontSrc(`'self'`),
		csp.BaseURI(`'self'`),
		csp.FrameAncestors(`'none'`),
		// end defaults
		csp.ScriptSrc("'self' https://ajax.googleapis.com 'unsafe-inline'"), // TODO - use a nonce
		csp.StyleSrc("'self' 'unsafe-inline'"),                              // TODO - use a nonce
	}

	websvr, err := web.NewServer(&web.Config{
		BaseURL: issuerURL,
		AdditionalBrowserMiddleware: []func(http.Handler) http.Handler{
			sessionMiddleware.Wrap,
		},
		Static:  webcommon.Static, // TODO - lstoll/web should not panic when not set
		CSPOpts: cspOpts,
	})
	if err != nil {
		return nil, fmt.Errorf("creating web server: %w", err)
	}
	if err := websvr.BaseMiddleware.Replace(web.MiddlewareRequestIDName, (&requestid.Middleware{
		TrustedHeaders: []string{"Fly-Request-ID"},
	}).Handler); err != nil {
		return nil, fmt.Errorf("replacing request id middleware: %w", err)
	}
	remoteIPMiddleware := &proxyhdrs.RemoteIP{
		ForwardedIPHeader: "Fly-Client-IP",
	}
	websvr.BaseMiddleware.Prepend(web.MiddlewareRequestLogName, remoteIPMiddleware.Handle)

	forceTLSMiddleware := &proxyhdrs.ForceTLS{
		ForwardedProtoHeader: "X-Forwarded-Proto",
	}
	forceTLSMiddleware.AllowBypass("GET /healthz")
	if err := websvr.BaseMiddleware.InsertAfter(web.MiddlewareRequestLogName, forceTLSMiddleware.Handle); err != nil {
		return nil, fmt.Errorf("inserting force tls middleware: %w", err)
	}

	rp, err := passkey.NewRelyingParty(
		issuerURL.Hostname(), issuerURL.Scheme+"://"+issuerURL.Host,
		passkey.Options{Timeout: 5 * time.Minute},
	)
	if err != nil {
		return nil, fmt.Errorf("configuring passkey relying party: %w", err)
	}

	mgr := adminui.NewWebAuthnManager(cfg, credStore, enrollments, rp)

	mgr.AddHandlers(websvr)

	pol, err := policy.NewPolicyEvaluator()
	if err != nil {
		return nil, fmt.Errorf("creating policy evaluator: %w", err)
	}

	auth := &auth.Authenticator{
		Passkey:   rp,
		CredStore: credStore,
		Config:    cfg,
	}
	auth.AddHandlers(websvr)

	oidchHandlers := &oidcsvr.Handlers{
		Issuer: issuerURL.String(),
		Config: cfg,
		Policy: pol,
	}

	dpopVerifier := &dpop.Verifier{
		ReplayStore: dpopReplay,
	}
	if len(cfg.DPoPTrustBundle) > 0 {
		certPool := x509.NewCertPool()
		for _, cert := range cfg.DPoPTrustBundle {
			block, _ := pem.Decode([]byte(cert))
			if block == nil {
				return nil, fmt.Errorf("DPoP trust bundle certificate is not a valid PEM-encoded certificate")
			}
			parsedCert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse DPoP trust bundle certificate: %w", err)
			}
			certPool.AddCert(parsedCert)
		}
		dpopVerifier.TrustedRoots = certPool
	}

	oauth2asConfig := oauth2as.Config{
		Issuer:           issuerURL.String(),
		Storage:          oauth2,
		Clients:          clients,
		Signer:           oidcSigner,
		VerificationKeys: oidcKeys,

		SigningAlgorithms:                  signingAlgs,
		DefaultIDTokenSigningAlgorithm:     cfg.DefaultIDTokenSigningAlg,
		DefaultAccessTokenSigningAlgorithm: cfg.DefaultAccessTokenSigningAlg,

		DPoPVerifier: dpopVerifier,

		TokenHandler:    oidchHandlers.TokenHandler,
		UserinfoHandler: oidchHandlers.UserinfoHandler,

		AccessTokenValidity:             cfg.TokenValidity.Duration(),
		IDTokenValidity:                 cfg.TokenValidity.Duration(),
		RefreshTokenValidity:            cfg.RefreshValidity.Duration(),
		GrantValidity:                   cfg.GrantValidity.Duration(),
		RefreshTokenRotationGracePeriod: cfg.RefreshTokenRotationGracePeriod.Duration(),

		Logger: slog.With("component", "oauth2as"),
	}

	oauth2asServer, err := oauth2as.NewServer(oauth2asConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create oauth2as server: %w", err)
	}
	auth.OAuth2 = oauth2asServer

	pmd := discovery.DefaultCoreMetadata(issuerURL.String())
	pmd.AuthorizationEndpoint = issuerURL.String() + "/authorization"
	pmd.TokenEndpoint = issuerURL.String() + "/token"
	pmd.UserinfoEndpoint = issuerURL.String() + "/userinfo"
	pmd.RegistrationEndpoint = fmt.Sprintf("%s/registerClient", issuerURL.String())
	pmd.IDTokenSigningAlgValuesSupported = algorithmNames(signingAlgs)
	pmd.TokenEndpointAuthSigningAlgValuesSupported = algorithmNames(oauth2as.ClientAssertionAlgorithms)
	pmd.DPoPSigningAlgValuesSupported = algorithmNames(oauth2as.DPoPAlgorithms)

	disco, err := discovery.NewOIDCConfigurationHandler(discovery.ConfigurationHandlerConfig{
		Metadata:                    pmd,
		VerificationKeys:            oidcKeys,
		JWKSMLDSAExcludedUserAgents: cfg.JWKSMLDSAExcludedUserAgents,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create oidc configuration handler: %w", err)
	}

	oidcs := oidcsvr.Server{
		Auth:      auth,
		OAuth2AS:  oauth2asServer,
		Discovery: disco,
		Clients:   clients,
		Config:    cfg,
		Policy:    pol,
	}

	oidcs.AddHandlers(websvr)

	// Add dynamic client registration endpoint
	clients.AddHandlers(websvr)

	// This handles the case where existing running software has discovered
	// /auth as the endpoint, but we renamed it. Just redirect to the new
	// endpoint.
	websvr.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/authorization?"+r.URL.RawQuery, http.StatusSeeOther)
	})

	if dbscEnabled {
		addDBSCRoutes(websvr)
	}

	return &IDP{Handler: websvr, keysets: keysets}, nil
}

// addDBSCRoutes registers browser routes for DBSC so requests reach the session
// middleware. The middleware handles proofs before these handlers run.
func addDBSCRoutes(websvr *web.Server) {
	unreachable := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	websvr.Handle("POST "+dbscRegistrationPath, unreachable, auth.SkipAuthn)
	websvr.Handle("POST "+dbscRefreshPath, unreachable, auth.SkipAuthn)
}

func algorithmNames(algs []jwt.Algorithm) []string {
	names := make([]string, len(algs))
	for i, alg := range algs {
		names[i] = string(alg)
	}
	return names
}
