// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"crypto"
	"testing"
)

// verifyRawKeys reads a test key's public JWK both ways VerifyRaw can be
// given it: as PublicKeyFromJWK returns it, and as the jwk.Key jwx imports.
func verifyRawKeys(t *testing.T, keyAlg string) (*signingKey, map[string]any, crypto.PublicKey) {
	t.Helper()
	key := testSigningKey(t, keyAlg)
	member := map[string]any{}
	for name, value := range key.publicJWK() {
		member[name] = value
	}
	public, err := PublicKeyFromJWK(member)
	if err != nil {
		t.Fatalf("read the %s public JWK: %v", keyAlg, err)
	}
	return key, member, public
}

// VerifyRaw follows jwsProviders: an algorithm outside the table, and an
// algorithm given a key of the other provider or the other curve, are
// refused, even with a signature that the key made under its own algorithm.
func TestVerifyRawFollowsTheProviderTable(t *testing.T) {
	msg := []byte("eyJhbGciOiJ0ZXN0In0.e30")
	type signed struct {
		member map[string]any
		public crypto.PublicKey
		sig    []byte
	}
	made := map[string]signed{}
	for _, c := range []struct{ keyAlg, alg string }{
		{"RS256", "RS256"}, {"ES256", "ES256"}, {"ES256K", "ES256K"},
		{"ML-DSA-44", "ML-DSA-44"}, {"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"},
		{"EdDSA/Ed448", "EdDSA"}, {"EdDSA/Ed25519", "EdDSA"},
	} {
		key, member, public := verifyRawKeys(t, c.keyAlg)
		sig, err := key.sign(c.alg, msg)
		if err != nil {
			t.Fatalf("sign %s: %v", c.alg, err)
		}
		// Each key verifies under its own algorithm, so a refusal below is
		// the table's and not a broken key or signature.
		if !VerifyRaw(public, c.alg, msg, sig) {
			t.Fatalf("%s does not verify under its own %s", c.keyAlg, c.alg)
		}
		made[c.keyAlg] = signed{member, public, sig}
	}
	standard := func(keyAlg string) crypto.PublicKey {
		imported, err := joseStandardKey(made[keyAlg].member, minRSABits)
		if err != nil {
			t.Fatalf("jwx import of %s: %v", keyAlg, err)
		}
		return imported
	}
	cases := []struct {
		name, alg string
		public    crypto.PublicKey
		sig       []byte
	}{
		{"HS256 is not in the table", "HS256", made["ES256"].public, made["ES256"].sig},
		{"foo is not in the table", "foo", made["RS256"].public, made["RS256"].sig},
		{"empty alg", "", made["ES256"].public, made["ES256"].sig},
		{"ES256K with a P-256 ecdsa key", "ES256K", made["ES256"].public, made["ES256"].sig},
		{"ES256K with a P-256 jwk.Key", "ES256K", standard("ES256"), made["ES256"].sig},
		{"ES256 with a secp256k1 key", "ES256", made["ES256K"].public, made["ES256K"].sig},
		{"SLH-DSA with an ML-DSA AKP key", "SLH-DSA-SHA2-128s", made["ML-DSA-44"].public, made["ML-DSA-44"].sig},
		{"SLH-DSA with an ML-DSA jwk.Key", "SLH-DSA-SHA2-128s", standard("ML-DSA-44"), made["ML-DSA-44"].sig},
		{"ML-DSA with an iya SLH-DSA AKP key", "ML-DSA-44", made["SLH-DSA-SHA2-128s"].public, made["SLH-DSA-SHA2-128s"].sig},
		{"Ed25519 with an Ed448 key", "Ed25519", made["EdDSA/Ed448"].public, made["EdDSA/Ed448"].sig},
		{"Ed448 signature with an Ed25519 key", "EdDSA", made["EdDSA/Ed25519"].public, made["EdDSA/Ed448"].sig},
		{"RS256 with a jwk.Key it was not imported for", "ES256", standard("RS256"), made["RS256"].sig},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if VerifyRaw(c.public, c.alg, msg, c.sig) {
				t.Fatalf("VerifyRaw accepted %q with a %T", c.alg, c.public)
			}
		})
	}
}
