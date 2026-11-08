package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"uuid"

	"lds.li/keyset/insecurecleartext"
	"lds.li/keyset/memstore"
	"lds.li/oauth2ext/jwt"
	"lds.li/passidp/internal/config"
)

func TestKeysetSignerRoundTrip(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	store := memstore.New(insecurecleartext.Keeper)
	algorithms := config.SupportedSigningAlgorithms
	signer, keys, authenticator, err := initKeysets(ctx, store, algorithms)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range algorithms {
		if !signer.SupportsAlgorithm(algorithm) {
			t.Fatalf("signer does not support %s", algorithm)
		}
	}

	for _, algorithm := range algorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			now := time.Now()
			compact, err := signer.Sign(ctx, map[string]any{
				"sub": "test",
				"iat": now.Unix(),
				"exp": now.Add(time.Hour).Unix(),
			}, jwt.SignOptions{Algorithm: algorithm})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := uuid.Parse(jwtHeaderKID(t, compact)); err != nil {
				t.Fatalf("kid is not a UUID: %v", err)
			}
			verifier, err := jwt.NewVerifier(keys, jwt.ValidationPolicy{
				IgnoreIssuer:      true,
				IgnoreAudiences:   true,
				AllowedAlgorithms: []jwt.Algorithm{algorithm},
				Type:              jwt.TypeAny,
				RequireIssuedAt:   true,
			})
			if err != nil {
				t.Fatal(err)
			}
			verified, err := verifier.Verify(compact)
			if err != nil {
				t.Fatal(err)
			}
			if subject, err := verified.Subject(); err != nil || subject != "test" {
				t.Fatalf("subject = %q, %v", subject, err)
			}
		})
	}

	tag, err := authenticator.Authenticate([]byte("session-id"))
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticator.Verify([]byte("session-id"), tag); err != nil {
		t.Fatal(err)
	}
	if err := authenticator.Verify([]byte("other"), tag); err == nil {
		t.Fatal("authenticator accepted the wrong message")
	}
}

func TestOIDCHandlesReplaceAfterRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	store := memstore.New(insecurecleartext.Keeper)
	signer, keys, _, err := initKeysets(ctx, store, config.DefaultSigningAlgorithms)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	claims := map[string]any{
		"sub": "test",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	policy := jwt.ValidationPolicy{
		IgnoreIssuer:      true,
		IgnoreAudiences:   true,
		AllowedAlgorithms: []jwt.Algorithm{jwt.ES256},
		Type:              jwt.TypeAny,
		RequireIssuedAt:   true,
	}
	oldCompact, err := signer.Sign(ctx, claims, jwt.SignOptions{Algorithm: jwt.ES256})
	if err != nil {
		t.Fatal(err)
	}
	oldKID := jwtHeaderKID(t, oldCompact)

	ks, rev, err := store.Read(ctx, keysetIDOIDCES256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Rotate(ctx, now.Add(25*time.Hour), newES256Material); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, keysetIDOIDCES256, ks, rev); err != nil {
		t.Fatal(err)
	}

	nextSigner, nextKeys, err := loadOIDCHandles(ctx, store, config.DefaultSigningAlgorithms)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Replace(nextKeys); err != nil {
		t.Fatal(err)
	}
	if err := signer.Replace(nextSigner); err != nil {
		t.Fatal(err)
	}

	verifier, err := jwt.NewVerifier(keys, policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(oldCompact); err != nil {
		t.Fatalf("old token should still verify after rotation: %v", err)
	}

	newCompact, err := signer.Sign(ctx, claims, jwt.SignOptions{Algorithm: jwt.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if got := jwtHeaderKID(t, newCompact); got == oldKID {
		t.Fatal("expected a new signing kid after rotation")
	}
	if _, err := verifier.Verify(newCompact); err != nil {
		t.Fatalf("new token should verify: %v", err)
	}
}

func TestKeysetsOnlyProvisionEnabledAlgorithms(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	store := memstore.New(insecurecleartext.Keeper)
	signer, _, _, err := initKeysets(ctx, store, []jwt.Algorithm{jwt.ES256, jwt.MLDSA44})
	if err != nil {
		t.Fatal(err)
	}
	if !signer.SupportsAlgorithm(jwt.MLDSA44) || !signer.SupportsAlgorithm(jwt.ES256) {
		t.Fatal("signer should support the enabled algorithms")
	}
	if signer.SupportsAlgorithm(jwt.RS256) {
		t.Fatal("signer should not support RS256 when it is not enabled")
	}
	if _, err := store.Get(ctx, keysetIDOIDCRS256); err == nil {
		t.Fatal("RS256 keyset should not be provisioned")
	}
}

func TestEverySupportedAlgorithmHasKeyset(t *testing.T) {
	for _, alg := range config.SupportedSigningAlgorithms {
		if _, ok := oidcSigningKeysets[alg]; !ok {
			t.Errorf("no keyset for supported algorithm %s", alg)
		}
	}
}

func jwtHeaderKID(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT should have 3 parts, got %d", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatal(err)
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		t.Fatal("missing kid")
	}
	return kid
}

// A relying party fetching the published JWKS must be able to verify ML-DSA
// tokens.
func TestMLDSAJWKSRoundTrip(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	store := memstore.New(insecurecleartext.Keeper)
	signer, keys, _, err := initKeysets(ctx, store, []jwt.Algorithm{jwt.ES256, jwt.MLDSA44})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jwks), `"kty":"AKP"`) || !strings.Contains(string(jwks), `"alg":"ML-DSA-44"`) {
		t.Fatalf("JWKS missing ML-DSA-44 AKP key: %s", jwks)
	}
	if strings.Contains(string(jwks), `"priv"`) || strings.Contains(string(jwks), `"d"`) {
		t.Fatalf("JWKS contains private key material: %s", jwks)
	}

	var parsed jwt.VerificationKeySet
	if err := json.Unmarshal(jwks, &parsed); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	compact, err := signer.Sign(ctx, map[string]any{
		"sub": "test", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}, jwt.SignOptions{Algorithm: jwt.MLDSA44})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jwt.NewVerifier(&parsed, jwt.ValidationPolicy{
		IgnoreIssuer:      true,
		IgnoreAudiences:   true,
		AllowedAlgorithms: []jwt.Algorithm{jwt.MLDSA44},
		Type:              jwt.TypeAny,
		RequireIssuedAt:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(compact); err != nil {
		t.Fatalf("verify with published JWKS: %v", err)
	}
}
