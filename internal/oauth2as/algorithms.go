package oauth2as

import "lds.li/oauth2ext/jwt"

// ClientAssertionAlgorithms are the algorithms accepted for private_key_jwt
// client assertions. The client chooses its key, so this is independent of
// the issuer's own signing algorithms.
var ClientAssertionAlgorithms = []jwt.Algorithm{
	jwt.ES384, jwt.ES256, jwt.RS256, jwt.MLDSA44, jwt.MLDSA65, jwt.MLDSA87,
}

// DPoPAlgorithms are advertised as dpop_signing_alg_values_supported.
// ML-DSA-65 and ML-DSA-87 are left out because their proofs (about 7KB and
// 10KB) exceed common proxy header limits.
//
// The DPoP verifier has no allow-list yet, so it still accepts every
// algorithm oauth2ext supports; this list only steers clients.
var DPoPAlgorithms = []jwt.Algorithm{
	jwt.ES256, jwt.ES384, jwt.ES512, jwt.EdDSA,
	jwt.PS256, jwt.PS384, jwt.PS512,
	jwt.RS256, jwt.RS384, jwt.RS512,
	jwt.MLDSA44,
}
