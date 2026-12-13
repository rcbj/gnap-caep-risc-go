// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// verifyWithJWK verifies with the library's own JWS verifier (VerifyRaw).
func verifyWithJWK(t *testing.T, jwk map[string]any, alg string, msg, sig []byte) bool {
	t.Helper()
	public, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatalf("the public JWK cannot be read: %v", err)
	}
	return VerifyRaw(public, alg, msg, sig)
}

// pqGNAPDefect is the iya-sts issue that refuses post-quantum GNAP key
// proofs (OUTBOUND_SPEC.md D2).
const pqGNAPDefect = "rcbj/iya-sts#2709: iya-sts refuses every post-quantum GNAP key proof (httpsig, jwsd, jws)"

func loadCaseKey(t *testing.T, keyAlg, alg, proof string) *ClientKey {
	t.Helper()
	pemText, err := testSigningKey(t, keyAlg).privatePEM()
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadClientKeyAlg(pemText, "", proof, alg)
	if err != nil {
		t.Fatalf("LoadClientKeyAlg(%s, %s): %v", keyAlg, alg, err)
	}
	return key
}

func clientKeyJWK(t *testing.T, key *ClientKey) map[string]any {
	object, err := PublicKeyObject(key)
	if err != nil {
		t.Fatal(err)
	}
	return object["jwk"].(map[string]any)
}

// writeArtifact writes one harness input file (OUTBOUND_SPEC.md section 11)
// when OUTBOUND_ARTIFACTS names a directory.
func writeArtifact(t *testing.T, name string, artifact map[string]any) {
	dir := os.Getenv("OUTBOUND_ARTIFACTS")
	if dir == "" {
		return
	}
	raw, err := json.MarshalIndent(artifact, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func isPQ(alg string) bool { _, ok := akpSpecs[alg]; return ok }

// TestGNAPProofsEveryAlgorithm signs a grant request with httpsig and jwsd
// for every algorithm and verifies both with the library's verifier.
func TestGNAPProofsEveryAlgorithm(t *testing.T) {
	const target = "https://as.example.test/gnap"
	for _, tc := range signingCases {
		for _, proof := range []string{"httpsig", "jwsd"} {
			t.Run(proof+"/"+tc.name, func(t *testing.T) {
				key := loadCaseKey(t, tc.keyAlg, tc.alg, proof)
				jwk := clientKeyJWK(t, key)
				if jwk["alg"] != tc.alg || jwk["kid"] != key.Kid {
					t.Fatalf("the client key JWK names %v/%v", jwk["alg"], jwk["kid"])
				}
				grant, _ := Dump(map[string]any{
					"access_token": map[string]any{"access": []any{"read"}},
					"client":       map[string]any{"key": map[string]any{"proof": proof, "jwk": jwk}},
				})
				headers := map[string]string{"content-type": "application/json"}
				switch proof {
				case "httpsig":
					signed, err := SignRequest(key, "POST", target, headers, &grant)
					if err != nil {
						t.Fatal(err)
					}
					input := strings.TrimPrefix(signed["signature-input"], "sig1=")
					if strings.Contains(input, ";alg=") {
						t.Fatalf("an alg parameter was sent: %s", input)
					}
					names := strings.Fields(strings.NewReplacer(`"`, "", "(", "", ")", " ").Replace(input[:strings.Index(input, ")")+1]))
					lower := map[string]string{"content-digest": signed["content-digest"]}
					base, err := signatureBase(names, "POST", target, lower, input)
					if err != nil {
						t.Fatal(err)
					}
					sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(signed["signature"], "sig1=:"), ":"))
					if err != nil || !verifyWithJWK(t, jwk, tc.alg, []byte(base), sig) {
						t.Fatalf("the %s httpsig signature does not verify", tc.alg)
					}
					for name, value := range signed {
						headers[name] = value
					}
				case "jwsd":
					detached, err := DetachedJWS(key, "POST", target, &grant, "")
					if err != nil {
						t.Fatal(err)
					}
					parts := strings.Split(detached, ".")
					sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
					if !verifyWithJWK(t, jwk, tc.alg, []byte(parts[0]+"."+parts[1]), sig) {
						t.Fatalf("the %s jwsd signature does not verify", tc.alg)
					}
					headers["detached-jws"] = detached
				}
				artifact := map[string]any{
					"kind": "gnap", "alg": tc.alg, "proof": proof,
					"description": "gnap-caep-risc-go " + proof + " " + tc.name,
					"method":      "POST", "target_uri": target, "headers": headers, "body": grant,
					"client_key": map[string]any{"proof": proof, "jwk": jwk},
					"expect":     "accepted",
				}
				if tc.alg == "ES256K" {
					// Product mode accepts ES256K only where the realm lists it
					// (OUTBOUND_SPEC.md section 2, rule 4).
					delete(artifact, "expect")
					artifact["expect_by_mode"] = map[string]string{"development": "accepted", "product": "refused"}
				}
				if isPQ(tc.alg) {
					artifact["known_defect"] = pqGNAPDefect
				}
				writeArtifact(t, "gnap--"+proof+"--"+tc.name, artifact)
			})
		}
	}
}

// TestJWSDPayloadIsSHA256: RFC 9635 section 7.3.3 fixes the jwsd payload as
// base64url(SHA-256(content)) whatever the alg (the hash is not the alg's).
func TestJWSDPayloadIsSHA256(t *testing.T) {
	body := `{"access_token":{"access":["read"]}}`
	for _, alg := range []string{"ES512", "PS384", "ML-DSA-87"} {
		keyAlg := alg
		if alg == "PS384" {
			keyAlg = "RS256"
		}
		key := loadCaseKey(t, keyAlg, alg, "jwsd")
		detached, err := DetachedJWS(key, "POST", "https://as.example.test/gnap", &body, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Split(detached, ".")[1]; got != B64URL(SHA256([]byte(body))) {
			t.Fatalf("%s: jwsd payload %s is not base64url(SHA-256(body))", alg, got)
		}
	}
}

// TestClientKeyRefusals: the configuration path refuses an RSA-1024 key, a
// brainpool key, an X25519 key, an alg the key cannot sign, and mtls with a
// key TLS cannot use.
func TestClientKeyRefusals(t *testing.T) {
	for _, file := range []string{"rsa1024.pem", "brainpoolP256r1.pem", "X25519.pem"} {
		if _, err := LoadClientKey(readTestKey(t, file), "", "httpsig"); err == nil {
			t.Fatalf("%s loaded as a GNAP client key", file)
		}
	}
	pemText, _ := testSigningKey(t, "ES256").privatePEM()
	if _, err := LoadClientKeyAlg(pemText, "", "httpsig", "ES384"); err == nil || !strings.Contains(err.Error(), "keyAlg") {
		t.Fatalf("a P-256 key accepted ES384: %v", err)
	}
	pqPEM, _ := testSigningKey(t, "ML-DSA-65").privatePEM()
	if _, err := LoadClientKey(pqPEM, "", "mtls"); err == nil || !strings.Contains(err.Error(), "mtls") {
		t.Fatalf("mtls with an ML-DSA key: %v", err)
	}
}

// TestKeyAlgReachesRSAPSS: keyAlg makes PS256/384/512 and RS384/512 reachable
// (an RSA key used to sign RS256 only).
func TestKeyAlgReachesRSAPSS(t *testing.T) {
	pemText, _ := testSigningKey(t, "RS256").privatePEM()
	for _, alg := range []string{"PS256", "PS384", "PS512", "RS384", "RS512"} {
		key, err := LoadClientKeyAlg(pemText, "", "httpsig", alg)
		if err != nil {
			t.Fatal(err)
		}
		if key.Alg != alg || key.JWK["alg"] != alg {
			t.Fatalf("keyAlg %s gave %s", alg, key.Alg)
		}
	}
}

// TestPrivateKeyAsJWK: an AKP private JWK is a client key.
func TestPrivateKeyAsJWK(t *testing.T) {
	signer := testSigningKey(t, "ML-DSA-44")
	raw, _ := json.Marshal(signer.privateJWK())
	key, err := LoadClientKey(string(raw), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if key.Alg != "ML-DSA-44" || key.Proof != "httpsig" || key.JWK["pub"] == "" {
		t.Fatalf("got %s %s", key.Alg, key.Proof)
	}
	if _, err := key.PrivatePEM(); err != nil {
		t.Fatal(err)
	}
}
