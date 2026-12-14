// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The interop vectors in testdata/sig-interop were signed by iya-sts (see the
// README there). Each one goes through VerifyCompactJWS, the path a Security
// Event Token and an ID token take.

type jwsVector struct {
	file      string
	Alg       string `json:"alg"`
	Variant   string `json:"variant"`
	Token     string `json:"token"`
	Expect    string `json:"expect"`
	Payload   map[string]any
	JWKS      struct{ Keys []map[string]any } `json:"jwks"`
	Composite *struct {
		Label    string `json:"label"`
		MHex     string `json:"message_representative_hex"`
		MLDSA    string `json:"ml_dsa"`
		Prehash  string `json:"prehash"`
		Trad     string `json:"traditional"`
		SplitSig any    `json:"signature_split"`
	} `json:"composite"`
}

func loadJWSVectors(t *testing.T) []jwsVector {
	t.Helper()
	dir := filepath.Join("testdata", "sig-interop")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Vectors []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []jwsVector
	for _, entry := range index.Vectors {
		if entry.Kind != "jws" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatal(err)
		}
		var v jwsVector
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		v.file = entry.File
		out = append(out, v)
	}
	if len(out) < 100 {
		t.Fatalf("only %d JWS vectors were found", len(out))
	}
	return out
}

func listed(alg string) bool {
	_, ok := algSpec(alg)
	return ok
}

func TestInteropVectorsVerify(t *testing.T) {
	for _, v := range loadJWSVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			got, err := VerifyCompactJWS(v.Token, v.JWKS.Keys)
			switch {
			case !listed(v.Alg):
				// HMAC: this client verifies no shared-secret signature.
				if err == nil || !strings.Contains(err.Error(), "which this client does not verify") {
					t.Fatalf("%s should be refused as an algorithm, got %v", v.Alg, err)
				}
			case v.Expect == "valid":
				if err != nil {
					t.Fatalf("a valid %s vector was refused: %v", v.Alg, err)
				}
				if got.Payload["jti"] != v.Payload["jti"] {
					t.Fatalf("payload jti %v, want %v", got.Payload["jti"], v.Payload["jti"])
				}
			default:
				if err == nil {
					t.Fatalf("an invalid %s vector verified", v.Alg)
				}
				if !strings.Contains(err.Error(), "does not verify against the published keys") {
					t.Fatalf("an invalid %s vector failed with %v, not the signature error", v.Alg, err)
				}
			}
		})
	}
}

func TestEveryListedJWSAlgorithmHasAPassingVector(t *testing.T) {
	vectors := loadJWSVectors(t)
	passed := map[string]bool{}
	for _, v := range vectors {
		if v.Expect != "valid" {
			continue
		}
		if _, err := VerifyCompactJWS(v.Token, v.JWKS.Keys); err == nil {
			passed[v.Alg+"/"+v.Variant] = true
			passed[v.Alg] = true
		}
	}
	// iya-sts never signs a JWS with the RFC 9864 name Ed25519; prove it here.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := b64e([]byte(`{"alg":"Ed25519","kid":"fs"}`))
	body := b64e([]byte(`{"jti":"fully-specified"}`))
	signature := ed25519.Sign(private, []byte(header+"."+body))
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "fs", "x": b64e(public)}
	if _, err := VerifyCompactJWS(header+"."+body+"."+b64e(signature), []map[string]any{jwk}); err == nil {
		passed["Ed25519"] = true
	}
	for _, item := range jwsAlgs {
		if !passed[item.alg] {
			t.Errorf("%s is on the allow-list but no vector for it verifies", item.alg)
		}
	}
	for _, variant := range []string{"EdDSA/ed25519", "EdDSA/ed448"} {
		if !passed[variant] {
			t.Errorf("%s does not verify", variant)
		}
	}
}

func TestCompositeMessageRepresentativeMatchesVectors(t *testing.T) {
	count := 0
	for _, v := range loadJWSVectors(t) {
		if v.Composite == nil || v.Composite.MHex == "" {
			continue
		}
		parts := strings.Split(v.Token, ".")
		got := hex.EncodeToString(compositeMessageFor(v.Alg, []byte(parts[0]+"."+parts[1])))
		if got != strings.ToLower(v.Composite.MHex) {
			t.Errorf("%s: M' differs from the vector's", v.file)
		}
		count++
	}
	if count < 7 {
		t.Fatalf("only %d composite vectors carry M'", count)
	}
}

func vectorByFile(t *testing.T, name string) jwsVector {
	t.Helper()
	for _, v := range loadJWSVectors(t) {
		if v.file == "jws/"+name {
			return v
		}
	}
	t.Fatalf("no vector %s", name)
	return jwsVector{}
}

func cloneKey(key map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range key {
		out[k] = v
	}
	return out
}

func TestTheKeyMustFitTheAlgorithm(t *testing.T) {
	// An AKP key bound to another algorithm is not used.
	v := vectorByFile(t, "ML-DSA-44.json")
	key := cloneKey(v.JWKS.Keys[0])
	key["alg"] = "ML-DSA-65"
	if _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil || !strings.Contains(err.Error(), "no AKP signing key") {
		t.Fatalf("an ML-DSA-65 key verified an ML-DSA-44 token: %v", err)
	}
	// An AKP key without alg is not used either (RFC 9964 requires it).
	delete(key, "alg")
	if _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an AKP key without alg was used")
	}
	// EdDSA runs the curve the key names: an Ed448 key labelled Ed25519 fails.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "Ed25519"
	if _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an Ed448 key labelled Ed25519 verified")
	}
	// The fully specified Ed25519 name never runs Ed448.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	delete(key, "alg")
	if VerifyRaw(mustKey(t, key), "Ed25519", []byte("x"), make([]byte, 114)) {
		t.Fatal("Ed25519 ran on an Ed448 key")
	}
	// ES256K needs a secp256k1 key, and ES256 a P-256 one.
	v = vectorByFile(t, "ES256K.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "P-256"
	if _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an ES256K token verified with a key labelled P-256")
	}
}

func mustKey(t *testing.T, jwk map[string]any) any {
	t.Helper()
	key, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func b64e(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }
