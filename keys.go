// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

var proofs = []string{"mtls", "httpsig", "jwsd"}

var certRE = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----`)

// ClientKey is the one key this process proves. The private half is not sent.
// Private is the key object: *rsa.PrivateKey, *ecdsa.PrivateKey,
// ed25519.PrivateKey, or (for ES256K, Ed448 and the post-quantum keys) the
// library's own key type.
type ClientKey struct {
	Proof    string
	Private  any
	Thumb    string
	Alg      string
	Kid      string
	JWK      map[string]string
	CertPEM  string
	ChainPEM string
	signer   *signingKey
}

// PrivatePEM is the private key as PKCS #8 PEM.
func (k *ClientKey) PrivatePEM() (string, error) {
	signer, err := k.signingKey()
	if err != nil {
		return "", err
	}
	return signer.privatePEM()
}

// signingKey is the key that signs, built from Private for a ClientKey made
// by hand.
func (k *ClientKey) signingKey() (*signingKey, error) {
	if k.signer != nil {
		return k.signer, nil
	}
	switch key := k.Private.(type) {
	case *rsa.PrivateKey:
		return signingKeyFromRSA(key)
	case *ecdsa.PrivateKey:
		if _, err := curveName(key.Curve); err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindEC, ec: key}, nil
	case ed25519.PrivateKey:
		return &signingKey{kind: keyKindEd25519, ed: key}, nil
	}
	return nil, fail("config", "a key of this type is not a GNAP client key this library loads")
}

// jwkThumbprint is the RFC 7638 thumbprint of a public JWK (AKP: alg, kty, pub).
func jwkThumbprint(jwk map[string]string) (string, error) {
	var raw string
	switch jwk["kty"] {
	case "EC":
		raw = fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, jwk["crv"], jwk["x"], jwk["y"])
	case "RSA":
		raw = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, jwk["e"], jwk["n"])
	case "OKP":
		raw = fmt.Sprintf(`{"crv":"%s","kty":"OKP","x":"%s"}`, jwk["crv"], jwk["x"])
	case "AKP":
		raw = fmt.Sprintf(`{"alg":"%s","kty":"AKP","pub":"%s"}`, jwk["alg"], jwk["pub"])
	default:
		return "", fmtFail("config", "a %s key is not a GNAP client key this library loads", jwk["kty"])
	}
	sum := sha256.Sum256([]byte(raw))
	return B64URL(sum[:]), nil
}

// curveName names a standard-library curve by identity, never by size.
func curveName(curve elliptic.Curve) (string, error) {
	switch curve {
	case elliptic.P256():
		return "P-256", nil
	case elliptic.P384():
		return "P-384", nil
	case elliptic.P521():
		return "P-521", nil
	default:
		return "", fail("config", "a key of this type is not a GNAP client key this library loads")
	}
}

func b64urlStrict(value, what string) ([]byte, error) {
	raw, err := joseDecode(value)
	if err != nil {
		return nil, fail("signature", "the JWS "+what+" is not base64url")
	}
	return raw, nil
}

// PublicKeyFromJWK reads a public JWK. jwx imports the keys of the standard
// rows (joseprovider.go): RSA, EC on P-256, P-384 and P-521, OKP Ed25519,
// returned as the standard library's *rsa.PublicKey, *ecdsa.PublicKey and
// ed25519.PublicKey; an EC secp256k1 key (ES256K), an OKP Ed448 key and an
// AKP key are read here, for the iya verifier, never by jwx. Every member is base64url, decoded
// strictly, before anything else reads it.
func PublicKeyFromJWK(member map[string]any) (crypto.PublicKey, error) {
	kty := str(member["kty"])
	kid := str(member["kid"])
	cannot := func(err error) error {
		return failCause("signature", "the key "+kid+" cannot be read: "+err.Error(), err)
	}
	var members []string
	switch kty {
	case "RSA":
		members = []string{"n", "e"}
	case "EC":
		switch str(member["crv"]) {
		case "P-256", "P-384", "P-521", "secp256k1":
		default:
			return nil, fail("signature", "the key "+kid+" cannot be read: unsupported curve")
		}
		members = []string{"x", "y"}
	case "OKP":
		switch str(member["crv"]) {
		case "Ed25519", "Ed448":
		default:
			return nil, fail("signature", "the key "+kid+" cannot be read: unsupported curve")
		}
		members = []string{"x"}
	case "AKP":
		key, err := akpFromJWK(member)
		if err != nil {
			return nil, cannot(err)
		}
		return key, nil
	default:
		return nil, fmtFail("signature", "the key %s cannot be read: unsupported %s", kid, kty)
	}
	decoded := map[string][]byte{}
	for _, name := range members {
		raw, err := b64urlStrict(str(member[name]), "signature")
		if err != nil {
			return nil, cannot(err)
		}
		decoded[name] = raw
	}
	switch {
	case kty == "RSA":
		n := new(big.Int).SetBytes(decoded["n"])
		e := new(big.Int).SetBytes(decoded["e"])
		if !e.IsInt64() || e.Int64() < 2 || n.Sign() <= 0 {
			return nil, fail("signature", "the key "+kid+" cannot be read: bad RSA numbers")
		}
	case kty == "EC" && str(member["crv"]) == "secp256k1":
		key, err := secp256k1FromXY(decoded["x"], decoded["y"])
		if err != nil {
			return nil, cannot(err)
		}
		return key, nil
	case kty == "OKP" && str(member["crv"]) == "Ed448":
		key, err := ed448FromX(decoded["x"])
		if err != nil {
			return nil, cannot(err)
		}
		return key, nil
	case kty == "OKP" && len(decoded["x"]) != ed25519.PublicKeySize:
		return nil, fail("signature", "the key "+kid+" cannot be read: bad Ed25519 key")
	}
	imported, err := joseStandardKey(member, 0)
	if err != nil {
		return nil, cannot(err)
	}
	exported, err := jwk.Export[any](imported)
	if err != nil {
		return nil, cannot(err)
	}
	return exported, nil
}

func PublicKeyObject(key *ClientKey) (map[string]any, error) {
	if key.Proof == "mtls" {
		if strings.TrimSpace(key.CertPEM) == "" {
			return nil, fail("config", "mutual TLS needs the client certificate")
		}
		return map[string]any{"proof": "mtls", "cert": strings.TrimSpace(key.CertPEM)}, nil
	}
	if key.JWK == nil {
		return nil, fail("config", key.Proof+" needs a JWK")
	}
	jwk := map[string]any{"kty": key.JWK["kty"]}
	for _, name := range []string{"crv", "x", "y", "n", "e", "pub"} {
		if key.JWK[name] != "" {
			jwk[name] = key.JWK[name]
		}
	}
	jwk["alg"] = key.Alg
	jwk["kid"] = key.Kid
	return map[string]any{"proof": key.Proof, "jwk": jwk}, nil
}

// SignRaw makes the JWS signature of data with the key's algorithm (Alg):
// RS*/PS* with an RSA key, ES256/384/512 on its curve (raw r || s), ES256K,
// EdDSA on Ed25519 or Ed448, or the AKP key's ML-DSA, SLH-DSA or composite
// algorithm.
func SignRaw(key *ClientKey, data []byte) ([]byte, error) {
	signer, err := key.signingKey()
	if err != nil {
		return nil, err
	}
	if !signer.fits(key.Alg) {
		return nil, fmtFail("config", "this library does not sign with %s using a %s key", key.Alg, signer.describe())
	}
	signature, err := signer.sign(key.Alg, data)
	if err != nil {
		return nil, failCause("signature", err.Error(), err)
	}
	return signature, nil
}

// minRSABits is the smallest RSA modulus a signature is accepted from.
const minRSABits = 2048

// VerifyRaw checks a JWS signature with a key read by PublicKeyFromJWK, by
// the row of jwsProviders that alg and the key name (joseprovider.go): a
// standard row by jwx's verifier, after this library's checks (the key type
// and curve bound to alg, RSA of 2048 bits or more), an AKP ML-DSA key
// imported by jwx first; an iya row (ES256K, SLH-DSA, the composites, EdDSA
// on an Ed448 key) by sigalgs.go directly. An algorithm that is not in the table
// is refused.
func VerifyRaw(public crypto.PublicKey, alg string, data, signature []byte) bool {
	fits := false
	verifyWith := public
	switch pub := public.(type) {
	case ed448PublicKey:
		if alg != "EdDSA" || jwsProviderOf(alg, "Ed448") != joseIya {
			return false
		}
		return verifyEd448(pub, data, signature)
	case *secp256k1PublicKey:
		if alg != "ES256K" || jwsProviderOf(alg, "secp256k1") != joseIya {
			return false
		}
		return pub.VerifyJOSE(alg, data, signature)
	case *akpPublicKey:
		switch jwsProviderOf(alg, "") {
		case joseIya:
			return pub.VerifyJOSE(alg, data, signature)
		case joseStandard:
			if pub.Alg != alg {
				return false
			}
			imported, err := joseStandardKey(map[string]any{
				"kty": "AKP", "alg": pub.Alg, "pub": B64URL(pub.Pub),
			}, minRSABits)
			if err != nil {
				return false
			}
			fits = joseKeyFits(alg, imported, minRSABits)
			verifyWith = imported
		}
	case ed25519.PublicKey:
		fits = alg == "EdDSA" || alg == "Ed25519"
	case *ecdsa.PublicKey:
		// The curve by name: P-256, P-384 or P-521 (ES256K is an iya row,
		// on a secp256k1PublicKey, above).
		want := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg]
		fits = want != "" && pub.Curve.Params().Name == want
	case *rsa.PublicKey:
		fits = pub.N.BitLen() >= minRSABits && (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS"))
	}
	if !fits || jwsProviderOf(alg, "") != joseStandard {
		return false
	}
	algorithm, err := joseAlgorithm(alg)
	if err != nil {
		return false
	}
	verifier, err := jws.VerifierFor(algorithm)
	return err == nil && verifier.Verify(verifyWith, data, signature) == nil
}

func certBlocks(text string) []string {
	return certRE.FindAllString(text, -1)
}

func Fingerprint256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func samePublic(a, b crypto.PublicKey) bool {
	left, err1 := x509.MarshalPKIXPublicKey(a)
	right, err2 := x509.MarshalPKIXPublicKey(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return hmacEqual(left, right)
}

func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func parseCert(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fail("config", "the certificate could not be read: no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, failCause("config", "the certificate could not be read: "+err.Error(), err)
	}
	return cert, nil
}

// LoadClientKey reads the client instance key and chooses its algorithm from
// the key (RS256 for RSA). LoadClientKeyAlg takes an algorithm.
func LoadClientKey(privatePEM, certificatePEM, proof string) (*ClientKey, error) {
	return LoadClientKeyAlg(privatePEM, certificatePEM, proof, "")
}

// LoadClientKeyAlg reads the client instance key (PEM: PKCS #8, SEC 1 or
// PKCS #1; or a private JWK) and the algorithm it signs with: alg when the
// key can sign it, otherwise an error; the key's default when alg is empty
// (RS256 for RSA, the curve's ES* for EC, ES256K for secp256k1, EdDSA for
// Ed25519 and Ed448, and the AKP key's own algorithm). RSA keys under 2048
// bits, EC curves other than P-256, P-384, P-521 and secp256k1 (named by OID),
// and X25519/X448 keys are refused.
func LoadClientKeyAlg(privateKey, certificatePEM, proof, alg string) (*ClientKey, error) {
	signer, err := parseSigningKey(privateKey)
	if err != nil {
		return nil, failCause("config", "the private key could not be read: "+err.Error(), err)
	}
	chosenAlg, err := signer.chooseAlg(alg, nil)
	if err != nil {
		return nil, failCause("config", "keyAlg: "+err.Error(), err)
	}
	jwk := signer.publicJWK()
	jwk["alg"] = chosenAlg
	thumb, err := jwkThumbprint(jwk)
	if err != nil {
		return nil, err
	}
	jwk["kid"] = thumb
	var cert *x509.Certificate
	if strings.TrimSpace(certificatePEM) != "" {
		cert, err = parseCert(certificatePEM)
		if err != nil {
			return nil, err
		}
		goKey := signer.goKey()
		if goKey == nil || !samePublic(goKey.Public(), cert.PublicKey) {
			return nil, fail("config", "the certificate is not the public half of the private key")
		}
	}
	chosen := proof
	if chosen == "" {
		if cert != nil {
			chosen = "mtls"
		} else {
			chosen = "httpsig"
		}
	}
	if chosen == "mtls" && signer.goKey() == nil {
		return nil, fmtFail("config", `keyProof "mtls" needs an RSA, EC P-256/P-384/P-521 or Ed25519 key; a %s key signs only with httpsig or jwsd`, signer.describe())
	}
	if chosen == "mtls" && cert == nil {
		return nil, fail("config", `keyProof "mtls" needs certificate`)
	}
	if chosen == "mtls" {
		blocks := certBlocks(certificatePEM)
		leafSource := certificatePEM
		if len(blocks) > 0 {
			leafSource = blocks[0]
		}
		leaf := strings.TrimSpace(leafSource) + "\n"
		chainSource := blocks
		if len(chainSource) == 0 {
			chainSource = []string{certificatePEM}
		}
		parts := make([]string, len(chainSource))
		for i, block := range chainSource {
			parts[i] = strings.TrimSpace(block)
		}
		sum := sha256.Sum256(cert.Raw)
		return &ClientKey{
			Proof: "mtls", Private: signer.private(), Thumb: B64URL(sum[:]), Alg: chosenAlg, Kid: jwk["kid"],
			JWK: jwk, CertPEM: leaf, ChainPEM: strings.Join(parts, "\n") + "\n", signer: signer,
		}, nil
	}
	return &ClientKey{
		Proof: chosen, Private: signer.private(), Thumb: jwk["kid"], Alg: chosenAlg, Kid: jwk["kid"],
		JWK: jwk, CertPEM: certificatePEM, signer: signer,
	}, nil
}
