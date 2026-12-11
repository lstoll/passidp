package config

import (
	"strings"
	"testing"

	"lds.li/oauth2ext/jwt"
)

func TestClientAuthenticationConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		client  Client
		wantErr string
	}{
		{name: "secret", client: Client{Secrets: []string{"secret"}}},
		{name: "public", client: Client{Public: true}},
		{name: "pem JWT", client: Client{ClientJWTPublicKeys: []ClientJWTKey{{PEM: "pem"}}}},
		{name: "remote JWKS", client: Client{JWKSURL: "https://client.example/jwks"}},
		{name: "JWT and secret", client: Client{Secrets: []string{"secret"}, JWKSURL: "https://client.example/jwks"}, wantErr: "cannot combine private_key_jwt with client secrets"},
		{name: "JWT and public", client: Client{Public: true, JWKSURL: "https://client.example/jwks"}, wantErr: "cannot combine private_key_jwt with public"},
		{name: "PEM and URL", client: Client{ClientJWTPublicKeys: []ClientJWTKey{{PEM: "pem"}}, JWKSURL: "https://client.example/jwks"}, wantErr: "cannot configure both clientJWTPublicKeys and jwksURL"},
		{name: "http JWKS", client: Client{JWKSURL: "http://client.example/jwks"}, wantErr: "jwksURL must be an absolute https URL"},
		{name: "relative JWKS", client: Client{JWKSURL: "/jwks"}, wantErr: "jwksURL must be an absolute https URL"},
		{name: "public and secret", client: Client{Public: true, Secrets: []string{"secret"}}, wantErr: "cannot combine public client authentication with client secrets"},
		{name: "duplicate ID", client: Client{Secrets: []string{"secret"}}, wantErr: "duplicate client ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.client.ID = "test"
			tt.client.RedirectURLs = []string{"https://client.example/callback"}
			clients := []Client{tt.client}
			if tt.name == "duplicate ID" {
				clients = append(clients, tt.client)
			}
			err := (&Config{Issuer: "https://issuer.example", Clients: clients}).Validate()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestSigningAlgorithmConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "defaults"},
		{
			name: "ML-DSA-44 enabled and used",
			cfg: Config{
				SigningAlgorithms: []jwt.Algorithm{jwt.ES384, jwt.MLDSA44},
				Clients:           []Client{{IDTokenSigningAlg: jwt.MLDSA44, AccessTokenSigningAlg: jwt.MLDSA44}},
			},
		},
		{
			name:    "client alg not enabled",
			cfg:     Config{Clients: []Client{{IDTokenSigningAlg: jwt.MLDSA44}}},
			wantErr: `idTokenSigningAlg: algorithm "ML-DSA-44" is not in signingAlgorithms`,
		},
		{
			name:    "client access alg not enabled",
			cfg:     Config{Clients: []Client{{AccessTokenSigningAlg: jwt.MLDSA44}}},
			wantErr: `accessTokenSigningAlg: algorithm "ML-DSA-44" is not in signingAlgorithms`,
		},
		{
			name:    "unsupported algorithm",
			cfg:     Config{SigningAlgorithms: []jwt.Algorithm{jwt.ES384, jwt.PS256}},
			wantErr: `unsupported algorithm "PS256"`,
		},
		{
			name:    "duplicate algorithm",
			cfg:     Config{SigningAlgorithms: []jwt.Algorithm{jwt.ES384, jwt.ES384}},
			wantErr: `duplicate algorithm "ES384"`,
		},
		{
			name:    "default not enabled",
			cfg:     Config{SigningAlgorithms: []jwt.Algorithm{jwt.MLDSA44}, DefaultIDTokenSigningAlg: jwt.ES384},
			wantErr: `defaultIDTokenSigningAlg: algorithm "ES384" is not in signingAlgorithms`,
		},
		{
			name:    "useRS256 conflicts",
			cfg:     Config{Clients: []Client{{UseRS256: true, IDTokenSigningAlg: jwt.ES384}}},
			wantErr: "useRS256 conflicts with idTokenSigningAlg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Issuer = "https://issuer.example"
			for i := range tt.cfg.Clients {
				tt.cfg.Clients[i].ID = "test"
				tt.cfg.Clients[i].Public = true
				tt.cfg.Clients[i].RedirectURLs = []string{"http://127.0.0.1/callback"}
			}
			if err := tt.cfg.SetDefaults(); err != nil {
				t.Fatal(err)
			}
			err := tt.cfg.Validate()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

// Token algorithm defaults follow the configured list, so a config that pins
// signingAlgorithms keeps working when the built-in default changes.
func TestDefaultTokenAlgsFollowSigningAlgorithms(t *testing.T) {
	cfg := Config{Issuer: "https://issuer.example", SigningAlgorithms: []jwt.Algorithm{jwt.ES256, jwt.RS256, jwt.MLDSA44}}
	if err := cfg.SetDefaults(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if cfg.DefaultIDTokenSigningAlg != jwt.ES256 || cfg.DefaultAccessTokenSigningAlg != jwt.ES256 {
		t.Fatalf("defaults = %s/%s, want ES256/ES256", cfg.DefaultIDTokenSigningAlg, cfg.DefaultAccessTokenSigningAlg)
	}

	cfg = Config{Issuer: "https://issuer.example"}
	if err := cfg.SetDefaults(); err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultIDTokenSigningAlg != jwt.ES384 || cfg.DefaultAccessTokenSigningAlg != jwt.ES384 {
		t.Fatalf("unset defaults = %s/%s, want ES384/ES384", cfg.DefaultIDTokenSigningAlg, cfg.DefaultAccessTokenSigningAlg)
	}
}

func TestUseRS256SetsIDTokenSigningAlg(t *testing.T) {
	cfg := Config{Clients: []Client{{UseRS256: true}}}
	if err := cfg.SetDefaults(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Clients[0].IDTokenSigningAlg; got != jwt.RS256 {
		t.Fatalf("IDTokenSigningAlg = %q, want RS256", got)
	}
}

func TestDeprecations(t *testing.T) {
	cfg := Config{Clients: []Client{{ID: "old", UseRS256: true}, {ID: "new", IDTokenSigningAlg: jwt.RS256}}}
	got := cfg.Deprecations()
	if len(got) != 1 || !strings.Contains(got[0], "client old: useRS256 is deprecated") {
		t.Fatalf("Deprecations() = %q, want one useRS256 warning for client old", got)
	}
}
