package idp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"log/slog"
	"time"

	"lds.li/keyset"
	"lds.li/oauth2ext/jwt"
	"lds.li/session"
)

const (
	keysetIDOIDCRS256  = "oidc-rs256"
	keysetIDOIDCES256  = "oidc-es256"
	keysetIDOIDCES384  = "oidc-es384"
	keysetIDSessionMAC = "session-mac"

	typeSessionMAC = keysetIDSessionMAC

	// keyMaintenanceInterval is how often a long-running server rotates keysets
	// and reloads its signing keys.
	keyMaintenanceInterval = 10 * time.Minute
)

var (
	oidcPolicy = keyset.Policy{
		Primary:   24 * time.Hour,
		Propagate: 6 * time.Hour,
		PhaseOut:  24 * time.Hour,
	}
	sessionMACPolicy = keyset.Policy{
		Primary:   24 * time.Hour,
		Propagate: 6 * time.Hour,
		PhaseOut:  24 * time.Hour,
	}
	// oidcSigningKeysets maps each supported token signing algorithm to its
	// keyset. The keyset ID doubles as its type name.
	oidcSigningKeysets = map[jwt.Algorithm]oidcSigningKeyset{
		jwt.ES256:   {id: keysetIDOIDCES256, new: newECDSAMaterial(elliptic.P256())},
		jwt.ES384:   {id: keysetIDOIDCES384, new: newECDSAMaterial(elliptic.P384())},
		jwt.RS256:   {id: keysetIDOIDCRS256, new: newRS256Material},
		jwt.MLDSA44: {id: "oidc-ml-dsa-44", new: newMLDSAMaterial(mldsa.MLDSA44())},
		jwt.MLDSA65: {id: "oidc-ml-dsa-65", new: newMLDSAMaterial(mldsa.MLDSA65())},
		jwt.MLDSA87: {id: "oidc-ml-dsa-87", new: newMLDSAMaterial(mldsa.MLDSA87())},
	}
)

type oidcSigningKeyset struct {
	id  string
	new func(context.Context) (keyset.Material, error)
}

// keysetHandles are the loaded keysets plus the rotator that keeps them current.
type keysetHandles struct {
	signer  *jwt.SigningKeySet
	keys    *jwt.VerificationKeySet
	session session.Authenticator

	store   keyset.AdminStore
	algs    []jwt.Algorithm
	rotator *keyset.Rotator
}

// initKeysets provisions, rotates and loads a signing keyset for each of algs,
// plus the session MAC keyset. Keysets for algorithms not in algs are left in
// the store untouched, but are no longer rotated or published. Nothing runs in
// the background; call Maintain periodically.
func initKeysets(ctx context.Context, store keyset.AdminStore, algs []jwt.Algorithm) (*keysetHandles, error) {
	if len(algs) == 0 {
		return nil, fmt.Errorf("at least one signing algorithm is required")
	}
	registry, err := newKeysetRegistry()
	if err != nil {
		return nil, err
	}
	ensure := map[string]string{keysetIDSessionMAC: typeSessionMAC}
	for _, alg := range algs {
		spec, ok := oidcSigningKeysets[alg]
		if !ok {
			return nil, fmt.Errorf("no signing keyset for algorithm %q", alg)
		}
		ensure[spec.id] = spec.id
	}
	rotator, err := keyset.NewRotator(store, registry, keyset.WithEnsure(ensure))
	if err != nil {
		return nil, fmt.Errorf("create keyset rotator: %w", err)
	}
	if err := rotator.Once(ctx); err != nil {
		return nil, fmt.Errorf("provision keysets: %w", err)
	}

	client, err := keyset.NewClient(store, keyset.WithTTL(5*time.Minute))
	if err != nil {
		return nil, fmt.Errorf("create keyset client: %w", err)
	}

	signer, keys, err := loadOIDCHandles(ctx, store, algs)
	if err != nil {
		return nil, err
	}

	return &keysetHandles{
		signer: signer, keys: keys, session: &keysetSessionAuthenticator{client: client},
		store: store, algs: algs, rotator: rotator,
	}, nil
}

// Maintain runs one rotation pass and reloads the OIDC signing and
// verification keys, so a promotion takes effect straight away. Rotation is
// driven by key timestamps, so a late call does what an on-time one would
// have: a key is never promoted before its propagation period has passed.
func (h *keysetHandles) Maintain(ctx context.Context) error {
	if err := h.rotator.Once(ctx); err != nil {
		return fmt.Errorf("rotate keysets: %w", err)
	}
	nextSigner, nextKeys, err := loadOIDCHandles(ctx, h.store, h.algs)
	if err != nil {
		return fmt.Errorf("reload oauth signing keys: %w", err)
	}
	if err := h.keys.Replace(nextKeys); err != nil {
		return fmt.Errorf("replace oauth verification keys: %w", err)
	}
	if err := h.signer.Replace(nextSigner); err != nil {
		return fmt.Errorf("replace oauth signer: %w", err)
	}
	return nil
}

// Run returns a run.Group actor that calls Maintain every interval.
func (h *keysetHandles) Run(interval time.Duration) (execute func() error, interrupt func(error)) {
	ctx, cancel := context.WithCancel(context.Background())
	return func() error {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if err := h.Maintain(ctx); err != nil {
						slog.ErrorContext(ctx, "maintain keysets", slog.String("error", err.Error()))
					}
				case <-ctx.Done():
					return nil
				}
			}
		},
		func(error) {
			cancel()
		}
}

func newKeysetRegistry() (*keyset.Registry, error) {
	types := map[string]keyset.Type{
		typeSessionMAC: {Policy: sessionMACPolicy, New: newHMACSHA256Material},
	}
	for _, spec := range oidcSigningKeysets {
		types[spec.id] = keyset.Type{Policy: oidcPolicy, New: spec.new}
	}
	registry, err := keyset.NewRegistry(types)
	if err != nil {
		return nil, fmt.Errorf("create keyset registry: %w", err)
	}
	return registry, nil
}

func newECDSAMaterial(curve elliptic.Curve) func(context.Context) (keyset.Material, error) {
	return func(context.Context) (keyset.Material, error) {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return keyset.Material{}, err
		}
		return marshalSigningMaterial(key, &key.PublicKey)
	}
}

func newRS256Material(context.Context) (keyset.Material, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return keyset.Material{}, err
	}
	return marshalSigningMaterial(key, &key.PublicKey)
}

func newMLDSAMaterial(params mldsa.Parameters) func(context.Context) (keyset.Material, error) {
	return func(context.Context) (keyset.Material, error) {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			return keyset.Material{}, err
		}
		return marshalSigningMaterial(key, key.PublicKey())
	}
}

func newHMACSHA256Material(context.Context) (keyset.Material, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return keyset.Material{}, err
	}
	return keyset.Material{Private: key}, nil
}

func marshalSigningMaterial(private any, public crypto.PublicKey) (keyset.Material, error) {
	privBytes, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return keyset.Material{}, fmt.Errorf("marshal private key: %w", err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return keyset.Material{}, fmt.Errorf("marshal public key: %w", err)
	}
	return keyset.Material{Private: privBytes, Public: pubBytes}, nil
}

func loadOIDCHandles(ctx context.Context, store keyset.Store, algs []jwt.Algorithm) (*jwt.SigningKeySet, *jwt.VerificationKeySet, error) {
	identities := make([]*jwt.SigningIdentity, 0, len(algs))
	verificationKeys := make([]jwt.VerificationKey, 0, len(algs)*2)
	for _, alg := range algs {
		spec, ok := oidcSigningKeysets[alg]
		if !ok {
			return nil, nil, fmt.Errorf("no signing keyset for algorithm %q", alg)
		}
		ks, err := store.Get(ctx, spec.id)
		if err != nil {
			return nil, nil, fmt.Errorf("load signing keyset %q: %w", spec.id, err)
		}
		primary, ok := ks.Primary()
		if !ok {
			return nil, nil, fmt.Errorf("signing keyset %q has no primary", spec.id)
		}
		signer, err := signerFromPKCS8(primary.Private)
		if err != nil {
			return nil, nil, fmt.Errorf("parse primary signer for %q: %w", spec.id, err)
		}
		identity, err := jwt.NewSigningIdentity(signer, alg, primary.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("create signing identity for %q: %w", spec.id, err)
		}
		identities = append(identities, identity)

		for _, source := range ks.Public().Keys {
			if !source.State.IsUsable() {
				continue
			}
			key, err := verificationKeyFromPublic(alg, source.ID, source.PublicKey)
			if err != nil {
				return nil, nil, fmt.Errorf("public key %s from keyset %q: %w", source.ID, spec.id, err)
			}
			verificationKeys = append(verificationKeys, key)
		}
	}

	signer, err := jwt.NewSigningKeySet(identities...)
	if err != nil {
		return nil, nil, fmt.Errorf("create JWT signing key set: %w", err)
	}
	keys, err := jwt.NewVerificationKeySet(verificationKeys...)
	if err != nil {
		return nil, nil, fmt.Errorf("create verification key set: %w", err)
	}
	return signer, keys, nil
}

func verificationKeyFromPublic(alg jwt.Algorithm, id string, der []byte) (jwt.VerificationKey, error) {
	publicKey, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return jwt.VerificationKey{}, fmt.Errorf("parse public key: %w", err)
	}
	return jwt.VerificationKey{Key: publicKey, Algorithm: alg, KeyID: id}, nil
}

func signerFromPKCS8(der []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("PKCS#8 key is not a signer")
	}
	return signer, nil
}

type keysetSessionAuthenticator struct {
	client *keyset.Client
}

func (a *keysetSessionAuthenticator) Authenticate(message []byte) ([]byte, error) {
	mac, err := a.sessionMAC()
	if err != nil {
		return nil, err
	}
	return mac.Authenticate(message)
}

func (a *keysetSessionAuthenticator) Verify(message, authenticator []byte) error {
	mac, err := a.sessionMAC()
	if err != nil {
		return err
	}
	return mac.Verify(message, authenticator)
}

func (a *keysetSessionAuthenticator) sessionMAC() (session.Authenticator, error) {
	ks, err := a.client.Get(context.Background(), keysetIDSessionMAC)
	if err != nil {
		return nil, err
	}
	primary, ok := ks.Primary()
	if !ok {
		return nil, fmt.Errorf("session keyset has no primary")
	}
	var previous [][]byte
	for _, key := range ks.Keys() {
		if key.ID == primary.ID || !key.State.IsUsable() {
			continue
		}
		previous = append(previous, key.Private)
	}
	return session.NewHMACSHA256Authenticator(primary.Private, previous...)
}
