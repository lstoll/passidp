package oauth2as

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lds.li/oauth2ext/jwt"
	"lds.li/oauth2ext/oidc"
	"lds.li/passidp/internal/oauth2as/internal/token"
)

func newPQServer(t *testing.T, enabled []jwt.Algorithm, client Client) *Server {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecIdentity, err := jwt.NewSigningIdentity(ecKey, jwt.ES384, "")
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pqIdentity, err := jwt.NewSigningIdentity(pqKey, jwt.MLDSA44, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jwt.NewSigningKeySet(ecIdentity, pqIdentity)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jwt.NewVerificationKeySetFromSigner(signer)
	if err != nil {
		t.Fatal(err)
	}
	client.ID = "client-id"
	client.Secrets = []string{"client-secret"}
	client.RedirectURIs = []string{"https://redirect"}
	client.SkipPKCE = true
	s, err := NewServer(Config{
		Issuer:            "https://issuer",
		Storage:           newTestStorage(t),
		Signer:            signer,
		VerificationKeys:  verifier,
		SigningAlgorithms: enabled,
		TokenHandler: func(context.Context, *TokenRequest) (*TokenResponse, error) {
			return &TokenResponse{}, nil
		},
		UserinfoHandler: func(_ context.Context, req *UserinfoRequest) (*UserinfoResponse, error) {
			return &UserinfoResponse{Identity: map[string]any{"sub": req.Subject}}, nil
		},
		Clients: staticClientSource{client},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newOpenIDCodeGrant(t *testing.T, s *Storage) string {
	t.Helper()
	grantID, err := s.createGrant(t.Context(), &storedGrant{
		UserID:        "testsub",
		ClientID:      "client-id",
		GrantedScopes: []string{oidc.ScopeOpenID},
		GrantedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(time.Minute),
		RedirectURI:   "https://redirect",
	})
	if err != nil {
		t.Fatal(err)
	}
	code, codeID := token.New(token.AuthorizationCode)
	if err := s.createAuthCode(t.Context(), codeID, &storedAuthCode{
		GrantID:          grantID,
		ValidUntil:       time.Now().Add(time.Minute),
		StorageExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	return code
}

func compactAlg(t *testing.T, compact string) string {
	t.Helper()
	header, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(header, &h); err != nil {
		t.Fatal(err)
	}
	return h.Alg
}

func TestPerClientMLDSATokens(t *testing.T) {
	s := newPQServer(t, []jwt.Algorithm{jwt.ES384, jwt.MLDSA44}, Client{
		IDTokenSigningAlgorithm:     jwt.MLDSA44,
		AccessTokenSigningAlgorithm: jwt.MLDSA44,
	})
	code := newOpenIDCodeGrant(t, s.config.Storage)
	resp, err := s.codeToken(t.Context(), tokenRequest(), codeExchangeRequest(code))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got := compactAlg(t, resp.AccessToken); got != string(jwt.MLDSA44) {
		t.Errorf("access token alg = %s, want ML-DSA-44", got)
	}
	idToken, _ := resp.ExtraParams["id_token"].(string)
	if got := compactAlg(t, idToken); got != string(jwt.MLDSA44) {
		t.Errorf("ID token alg = %s, want ML-DSA-44", got)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("authorization", "Bearer "+resp.AccessToken)
	s.UserinfoHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo with ML-DSA-44 access token: status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestDefaultAccessTokenAlgIndependentOfIDToken(t *testing.T) {
	s := newPQServer(t, []jwt.Algorithm{jwt.ES384, jwt.MLDSA44}, Client{
		IDTokenSigningAlgorithm: jwt.MLDSA44,
	})
	code := newOpenIDCodeGrant(t, s.config.Storage)
	resp, err := s.codeToken(t.Context(), tokenRequest(), codeExchangeRequest(code))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got := compactAlg(t, resp.AccessToken); got != string(jwt.ES384) {
		t.Errorf("access token alg = %s, want ES384 default", got)
	}
}

func TestClientSigningAlgMustBeEnabled(t *testing.T) {
	// The signer has an ML-DSA-44 key, but the algorithm isn't enabled.
	s := newPQServer(t, []jwt.Algorithm{jwt.ES384}, Client{
		AccessTokenSigningAlgorithm: jwt.MLDSA44,
	})
	code := newOpenIDCodeGrant(t, s.config.Storage)
	if _, err := s.codeToken(t.Context(), tokenRequest(), codeExchangeRequest(code)); err == nil {
		t.Fatal("exchange should fail when the client's algorithm is not enabled")
	}
}
