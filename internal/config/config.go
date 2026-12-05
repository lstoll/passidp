package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/alecthomas/kong"
	"github.com/tailscale/hujson"
	"golang.org/x/time/rate"
	"lds.li/oauth2ext/jwt"
	"sigs.k8s.io/yaml"
)

// SupportedSigningAlgorithms are the token signing algorithms this issuer can
// keep keys for.
var SupportedSigningAlgorithms = []jwt.Algorithm{
	jwt.ES384, jwt.ES256, jwt.RS256, jwt.MLDSA44, jwt.MLDSA65, jwt.MLDSA87,
}

// DefaultSigningAlgorithms are used when Config.SigningAlgorithms is unset.
// RS256 is mandatory to implement for OpenID Providers.
var DefaultSigningAlgorithms = []jwt.Algorithm{jwt.ES384, jwt.RS256}

type Config struct {
	// Issuer is the issuer URL for this config.
	Issuer string `json:"issuer"`
	// ParsedIssuer is the parsed issuer URL, this happens at load time.
	ParsedIssuer *url.URL `json:"-"`
	// Clients is a list of fixed clients for this issuer.
	Clients []Client `json:"clients,omitempty"`
	// Users is a list of users for this issuer.
	Users Users `json:"users,omitempty"`
	// SessionDuration is the duration a web login session is valid for.
	// Defaults to 1h.
	SessionDuration JSONDuration `json:"session_duration,omitempty"`

	// TokenValidity is the duration ID and access tokens are valid for.
	// Defaults to 1h.
	TokenValidity JSONDuration `json:"token_validity,omitempty"`

	// RefreshValidity is the duration a refresh token is valid for. Defaults to 24h.
	RefreshValidity JSONDuration `json:"refresh_validity,omitempty"`

	// DPoPRefreshValidity is the duration a DPoP refresh token is valid for. Defaults to 24h.
	DPoPRefreshValidity JSONDuration `json:"dpop_refresh_validity,omitempty"`

	// DPoPTrustBundle is a list of PEM-encoded certificates to check that DPoP claims
	// roll up to. Optional, if not provided DPoP works as per spec.
	DPoPTrustBundle []string `json:"dpopTrustBundle,omitempty"`

	// GrantValidity is the duration grants are valid for. Defaults to 24h.
	GrantValidity JSONDuration `json:"grant_validity,omitempty"`

	// RefreshTokenRotationGracePeriod is the grace period for refreshing
	// refresh tokens, during this time the old token can still be used to
	// account for network issues etc.. Defaults to 1 minute.
	RefreshTokenRotationGracePeriod JSONDuration `json:"refresh_token_rotation_grace_period,omitempty"`

	// SigningAlgorithms are the algorithms the issuer keeps signing keys for.
	// Each gets its own rotated keyset, published in the JWKS and advertised
	// in discovery. Clients can only select algorithms listed here. Defaults
	// to DefaultSigningAlgorithms.
	//
	// Removing an algorithm stops publishing its keys immediately, so tokens
	// already signed with it stop verifying.
	SigningAlgorithms []jwt.Algorithm `json:"signingAlgorithms,omitempty"`
	// JWKSMLDSAExcludedUserAgents lists exact User-Agent values that receive
	// a JWKS without ML-DSA keys for compatibility with older verifiers.
	JWKSMLDSAExcludedUserAgents []string `json:"jwksMLDSAExcludedUserAgents,omitempty"`
	// DefaultIDTokenSigningAlg is used for clients that don't set
	// idTokenSigningAlg. Defaults to the first of SigningAlgorithms.
	DefaultIDTokenSigningAlg jwt.Algorithm `json:"defaultIDTokenSigningAlg,omitempty"`
	// DefaultAccessTokenSigningAlg is used for clients that don't set
	// accessTokenSigningAlg. Defaults to the first of SigningAlgorithms.
	DefaultAccessTokenSigningAlg jwt.Algorithm `json:"defaultAccessTokenSigningAlg,omitempty"`

	// Serving contains configuration for serving the OIDC server.
	Serving ServingConfig `json:"serving"`
}

// ServingConfig contains configuration for serving the OIDC server.
type ServingConfig struct {
	// AuthLimitRate is the rate limit for authentication endpoints in requests per second. Defaults to 0.5.
	AuthLimitRate rate.Limit `json:"authLimitRate,omitempty"`
	// AuthLimitBucket is the burst size for authentication endpoints. Defaults to 4.
	AuthLimitBucket int `json:"authLimitBucket,omitempty"`
	// DBSCRefreshInterval is how often bound browsers must re-prove device possession.
	// Defaults to 10m. Set to "0s" to disable DBSC.
	DBSCRefreshInterval *JSONDuration `json:"dbsc_refresh_interval,omitempty"`
}

// ParseConfig parses the config from the given file, expanding environment
// variables and validating the config.
func ParseConfig(cfgFile kong.NamedFileContentFlag) (*Config, error) {
	scb := []byte(os.Expand(string(cfgFile.Contents), getenvWithDefault))

	var err error
	if slices.Contains([]string{".yaml", ".yml"}, filepath.Ext(cfgFile.Filename)) {
		scb, err = yaml.YAMLToJSON(scb)
	} else {
		scb, err = hujson.Standardize(scb)
	}
	if err != nil {
		return nil, fmt.Errorf("standardize config: %w", err)
	}

	var c Config
	dec := json.NewDecoder(bytes.NewReader(scb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}

	if err := c.SetDefaults(); err != nil {
		return nil, fmt.Errorf("set defaults: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return &c, nil
}

func (c *Config) SetDefaults() error {
	for i := range c.Clients {
		cl := &c.Clients[i]
		if len(cl.RequiredGroups) > 0 {
			cl.AuthorizationPolicy = calculateAuthPolicyForClient(cl)
		}
		if cl.UseRS256 && cl.IDTokenSigningAlg == "" {
			cl.IDTokenSigningAlg = jwt.RS256
		}
	}

	if len(c.SigningAlgorithms) == 0 {
		c.SigningAlgorithms = slices.Clone(DefaultSigningAlgorithms)
	}
	if c.DefaultIDTokenSigningAlg == "" {
		c.DefaultIDTokenSigningAlg = c.SigningAlgorithms[0]
	}
	if c.DefaultAccessTokenSigningAlg == "" {
		c.DefaultAccessTokenSigningAlg = c.SigningAlgorithms[0]
	}

	if c.SessionDuration == 0 {
		c.SessionDuration = JSONDuration(1 * time.Hour)
	}
	if c.TokenValidity == 0 {
		c.TokenValidity = JSONDuration(1 * time.Hour)
	}
	if c.RefreshValidity == 0 {
		c.RefreshValidity = JSONDuration(24 * time.Hour)
	}
	if c.DPoPRefreshValidity == 0 {
		c.DPoPRefreshValidity = JSONDuration(24 * time.Hour)
	}
	if c.GrantValidity == 0 {
		c.GrantValidity = JSONDuration(24 * time.Hour)
	}
	if c.RefreshTokenRotationGracePeriod == 0 {
		c.RefreshTokenRotationGracePeriod = JSONDuration(1 * time.Minute)
	}
	if c.Serving.AuthLimitRate == 0 {
		c.Serving.AuthLimitRate = rate.Limit(0.5)
	}
	if c.Serving.AuthLimitBucket == 0 {
		c.Serving.AuthLimitBucket = 4
	}
	if c.Serving.DBSCRefreshInterval == nil {
		d := JSONDuration(10 * time.Minute)
		c.Serving.DBSCRefreshInterval = &d
	}
	return nil
}

func (c *Config) Validate() error {
	var validErr error

	if c.Issuer == "" {
		validErr = errors.Join(validErr, fmt.Errorf("issuer is required"))
	} else {
		u, err := url.Parse(c.Issuer)
		if err != nil {
			validErr = errors.Join(validErr, fmt.Errorf("issuer %s is not a valid URL: %w", c.Issuer, err))
		}
		c.ParsedIssuer = u
	}

	seenAlgs := make(map[jwt.Algorithm]struct{}, len(c.SigningAlgorithms))
	for _, alg := range c.SigningAlgorithms {
		if !slices.Contains(SupportedSigningAlgorithms, alg) {
			validErr = errors.Join(validErr, fmt.Errorf("signingAlgorithms: unsupported algorithm %q (supported: %v)", alg, SupportedSigningAlgorithms))
		}
		if _, ok := seenAlgs[alg]; ok {
			validErr = errors.Join(validErr, fmt.Errorf("signingAlgorithms: duplicate algorithm %q", alg))
		}
		seenAlgs[alg] = struct{}{}
	}
	if c.DefaultIDTokenSigningAlg != "" {
		if err := c.checkSigningAlg("defaultIDTokenSigningAlg", c.DefaultIDTokenSigningAlg); err != nil {
			validErr = errors.Join(validErr, err)
		}
	}
	if c.DefaultAccessTokenSigningAlg != "" {
		if err := c.checkSigningAlg("defaultAccessTokenSigningAlg", c.DefaultAccessTokenSigningAlg); err != nil {
			validErr = errors.Join(validErr, err)
		}
	}

	clientIDs := make(map[string]struct{}, len(c.Clients))
	for _, cl := range c.Clients {
		if cl.UseRS256 && cl.IDTokenSigningAlg != "" && cl.IDTokenSigningAlg != jwt.RS256 {
			validErr = errors.Join(validErr, fmt.Errorf("client %s: useRS256 conflicts with idTokenSigningAlg %q", cl.ID, cl.IDTokenSigningAlg))
		}
		if cl.IDTokenSigningAlg != "" {
			if err := c.checkSigningAlg("client "+cl.ID+" idTokenSigningAlg", cl.IDTokenSigningAlg); err != nil {
				validErr = errors.Join(validErr, err)
			}
		}
		if cl.AccessTokenSigningAlg != "" {
			if err := c.checkSigningAlg("client "+cl.ID+" accessTokenSigningAlg", cl.AccessTokenSigningAlg); err != nil {
				validErr = errors.Join(validErr, err)
			}
		}
		if cl.ID == "" {
			validErr = errors.Join(validErr, fmt.Errorf("client %s missing ID", cl.ID))
		} else if _, ok := clientIDs[cl.ID]; ok {
			validErr = errors.Join(validErr, fmt.Errorf("duplicate client ID %s", cl.ID))
		} else {
			clientIDs[cl.ID] = struct{}{}
		}
		if len(cl.RequiredGroups) > 0 && cl.AuthorizationPolicy != calculateAuthPolicyForClient(&cl) {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot have both requiredGroups and authorizationPolicy", cl.ID))
		}
		hasClientJWTKeys := len(cl.ClientJWTPublicKeys) > 0
		hasClientJWKS := cl.JWKSURL != ""
		hasClientJWT := hasClientJWTKeys || hasClientJWKS
		if hasClientJWKS {
			if u, err := url.Parse(cl.JWKSURL); err != nil || u.Scheme != "https" || u.Host == "" {
				validErr = errors.Join(validErr, fmt.Errorf("client %s jwksURL must be an absolute https URL", cl.ID))
			}
		}
		if hasClientJWTKeys && hasClientJWKS {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot configure both clientJWTPublicKeys and jwksURL", cl.ID))
		}
		if hasClientJWT && len(cl.Secrets) > 0 {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot combine private_key_jwt with client secrets", cl.ID))
		}
		if hasClientJWT && cl.Public {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot combine private_key_jwt with public client authentication", cl.ID))
		}
		if cl.Public && len(cl.Secrets) > 0 {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot combine public client authentication with client secrets", cl.ID))
		}
		if len(cl.Secrets) == 0 && !cl.Public && !hasClientJWT {
			validErr = errors.Join(validErr, fmt.Errorf("non-public client %s missing client secrets", cl.ID))
		}
		if cl.Public && cl.SkipPKCE {
			validErr = errors.Join(validErr, fmt.Errorf("client %s cannot be both public and skip PKCE", cl.ID))
		}
		if len(cl.RedirectURLs) == 0 {
			validErr = errors.Join(validErr, fmt.Errorf("client %s missing redirect URLs", cl.ID))
		}
	}

	for _, u := range c.Users {
		if u.ID == uuid.Nil() {
			validErr = errors.Join(validErr, fmt.Errorf("user %s missing ID", u.ID))
		}
		if u.Email == "" {
			validErr = errors.Join(validErr, fmt.Errorf("user %s missing email", u.ID))
		}
		if u.FullName == "" {
			validErr = errors.Join(validErr, fmt.Errorf("user %s missing full name", u.ID))
		}
		if u.WebauthnHandle == uuid.Nil() {
			validErr = errors.Join(validErr, fmt.Errorf("user %s missing webauthn handle", u.ID))
		}
		if u.WebauthnHandle == u.ID {
			validErr = errors.Join(validErr, fmt.Errorf("user %s webauthn handle must be a different UUID than the user ID", u.ID))
		}
	}

	if c.Serving.AuthLimitRate < 0 {
		validErr = errors.Join(validErr, fmt.Errorf("authLimitRate must be non-negative, got: %f", float64(c.Serving.AuthLimitRate)))
	}
	if c.Serving.AuthLimitBucket < 0 {
		validErr = errors.Join(validErr, fmt.Errorf("authLimitBucket must be non-negative, got: %d", c.Serving.AuthLimitBucket))
	}
	if c.Serving.DBSCRefreshInterval != nil && c.Serving.DBSCRefreshInterval.Duration() < 0 {
		validErr = errors.Join(validErr, fmt.Errorf("dbsc_refresh_interval must be non-negative, got: %s", c.Serving.DBSCRefreshInterval.Duration()))
	}

	for i, cert := range c.DPoPTrustBundle {
		block, _ := pem.Decode([]byte(cert))
		if block == nil {
			validErr = errors.Join(validErr, fmt.Errorf("DPoP trust bundle certificate %d is not a valid PEM-encoded certificate", i))
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			validErr = errors.Join(validErr, fmt.Errorf("DPoP trust bundle certificate %d is not a valid certificate: %w", i, err))
		}
	}

	return validErr
}

// Deprecations returns a warning for each deprecated setting in use. They
// still work, but should be migrated before they are removed.
func (c *Config) Deprecations() []string {
	var warnings []string
	for _, cl := range c.Clients {
		if cl.UseRS256 {
			warnings = append(warnings, fmt.Sprintf(`client %s: useRS256 is deprecated, use idTokenSigningAlg: "RS256" instead`, cl.ID))
		}
	}
	return warnings
}

// checkSigningAlg reports an error if alg is not one of the configured
// SigningAlgorithms, or the defaults when they are unset.
func (c *Config) checkSigningAlg(field string, alg jwt.Algorithm) error {
	algs := c.SigningAlgorithms
	if len(algs) == 0 {
		algs = DefaultSigningAlgorithms
	}
	if !slices.Contains(algs, alg) {
		return fmt.Errorf("%s: algorithm %q is not in signingAlgorithms %v", field, alg, algs)
	}
	return nil
}

// getenvWithDefault maps FOO:-default to $FOO or default if $FOO is unset or
// null.
func getenvWithDefault(key string) string {
	parts := strings.SplitN(key, ":-", 2)
	val := os.Getenv(parts[0])
	if val == "" && len(parts) == 2 {
		val = parts[1]
	}
	return val
}

func calculateAuthPolicyForClient(cl *Client) string {
	if len(cl.RequiredGroups) > 0 {
		// Construct a CEL expression that checks if any of the user's groups are in the required list
		// user.groups.exists(g, g in ['group1', 'group2'])
		return fmt.Sprintf(
			"user.groups.exists(g, g in ['%s'])",
			strings.Join(cl.RequiredGroups, "', '"),
		)
	}
	return cl.AuthorizationPolicy
}
