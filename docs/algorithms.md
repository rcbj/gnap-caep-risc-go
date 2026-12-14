---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`VerifyCompactJWS` (`jws.go`, with `sigalgs.go` and `VerifyRaw` in `keys.go`) verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. It accepts exactly the algorithms in `jwsAlgs`:

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm (`jwkFitsAlg`): its `kty`, an `EC` key's `crv`, an `OKP` key's `crv`, an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. A key that cannot be read is skipped. RSA keys under 2048 bits never verify. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table, and a header with `crit`.
- **Runtime:** RSA, ECDSA on P-256/384/521, Ed25519 and ML-DSA are Go's standard library (`crypto/mldsa`); Go 1.27 or later (`go.mod`; the test image is `golang:1.27`). Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) v1.6.5 (BSD-3-Clause) and secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) v4.4.1 (ISC); the standard library has neither.
- **Interop:** `sig_vectors_test.go` runs every vector in `testdata/sig-interop` (made by iya-sts's own signer) through `VerifyCompactJWS`: every valid one verifies, every invalid one is refused, and `TestEveryListedJWSAlgorithmHasAPassingVector` fails if an algorithm in `jwsAlgs` has no passing vector (EdDSA on both Ed25519 and Ed448).

### Signed by the library

Read from the code. The library holds one key of its own, the GNAP client instance key (`privateKey`, with `certificate` for `mtls`), and signs every GNAP request with it; built with `-tags iyapep` it also runs the embedded PEP, which holds a second key. Nothing else is signed for the protocol: the library makes no client assertion, request object or DPoP proof for GNAP.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP request proof `httpsig`: HTTP Message Signatures (RFC 9421), headers `Signature-Input` and `Signature` with label `sig1` (`SignRequest`, `httpsig.go`, through `SignRaw` in `keys.go` and `signingKey.sign` in `signkeys.go`) | `RS256`, `RS384`, `RS512` (RSASSA-PKCS1-v1_5), `PS256`, `PS384`, `PS512` (RSASSA-PSS, MGF1 with the same hash, salt = hash length), `ES256`, `ES384`, `ES512`, `ES256K` (ECDSA, raw `r \|\| s`), `EdDSA` (Ed25519 or Ed448, the key's curve), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (pure, empty context, hedged), `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (pure, empty context, randomized), `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519` (-07 encoding: `0x04 \|\| x \|\| y` key, DER ECDSA half), `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (-03 names). Every one is sent under its JWS name (RFC 9421 §3.3.7); the six RFC 9421 names are not used and `ES512`, `ES256K`, `PS256`, `PS384`, `RS384`, `RS512` and the post-quantum names have none | By the key: RSA `RS256`, P-256 `ES256`, P-384 `ES384`, P-521 `ES512`, secp256k1 `ES256K`, Ed25519 and Ed448 `EdDSA`, an AKP key its own `alg`. **`ES256` is the recommended key**: iya-sts refuses every post-quantum GNAP key proof until [rcbj/iya-sts#2709](https://github.com/rcbj/iya-sts/issues/2709), so the post-quantum rows are implemented and tested here but **pending iya-sts#2709** | RSA of 2048 bits or more (3072 recommended: iya-sts product mode); EC P-256, P-384, P-521 and secp256k1, named by the key's curve OID (brainpool, P-224 and other curves are refused); Ed25519; Ed448; AKP ML-DSA, SLH-DSA and composite keys. X25519 and X448 keys are refused | `keyProof: "httpsig"` (the default when no `certificate` is given); `keyAlg` (optional) chooses among the algorithms the key can sign (an RSA key: any `RS*`/`PS*`) and is refused when the key cannot sign it (`LoadClientKeyAlg`). No `alg` parameter is sent (RFC 9635 forbids it): the algorithm travels as the client key JWK's `alg`, which iya-sts registers as `gnapKey`. Covered components, in order: `"@method"`, `"@target-uri"`, `"content-digest"` when the request has a non-empty body (the library adds `Content-Digest: sha-256=:…:`, RFC 9530), and `"authorization"` when the request carries one (`GNAP <token>`). Parameters: `created`, `nonce` (16 random bytes, base64url), `keyid` (the key's RFC 7638 thumbprint) and `tag="gnap"`; no `expires` and no `alg` |
| GNAP request proof `jwsd`: detached JWS (RFC 9635 §7.3.3), header `Detached-JWS` (`DetachedJWS`, `jwsd.go`) | As above | As above | As above | `keyProof: "jwsd"`. Protected header: `alg`, `kid`, `typ` `gnap-binding-jwsd`, `htm`, `uri`, `created`, and `ath` (base64url SHA-256 of the access token) when a token is sent. The payload is base64url(SHA-256(body)) whatever the `alg`, empty for a request without a body: RFC 9635 §7.3.3 fixes SHA-256 for both (`TestJWSDPayloadIsSHA256`) |
| GNAP request proof `mtls`: the TLS client certificate (RFC 9635 §7.3.1) | The TLS handshake's CertificateVerify, signed by Go's `crypto/tls` (TLS 1.2 and 1.3) with the scheme the server and the key allow: ECDSA with the curve's hash, `ed25519`, or RSA-PSS (and, on TLS 1.2, RSA PKCS#1 v1.5) | Negotiated | RSA of 2048 bits or more, EC P-256, P-384, P-521, Ed25519 (the keys Go's TLS can use; any other key is refused with `mtls`); the certificate must be the private key's public half | `keyProof: "mtls"` (the default when `certificate` is given). The configured certificate is always presented (`presentClientCertificate`, `http.go`) |
| Embedded PEP (`-tags iyapep`; `github.com/rcbj/iya-pep-go` v0.1.0): the RFC 7523 JWT assertion at `/oauth2/token` (`typ` `JWT`) and the DPoP proof (RFC 9449, `typ` `dpop+jwt`, with `ath`) of each call | `ES256` or `RS256` | `ES256` for an EC key, `RS256` for an RSA key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey`; the algorithm follows the key. The library refuses a PEP key that is the client instance key. Without the tag there is no PEP and no such signature |
| `CreateSelfSignedKeyPair` (`x509gen.go`), an exported helper: a self-signed X.509 certificate | `ecdsa-with-SHA256` | Only | A new EC P-256 key | Called by your code (the tests use it); the client never calls it itself |

- **Keys the library loads** (`parseSigningKey` in `signkeys.go`, called by `LoadClientKey`/`LoadClientKeyAlg`): PEM `PRIVATE KEY` (PKCS #8, chosen by its algorithm OID: RSA, EC P-256/P-384/P-521/secp256k1, Ed25519, Ed448, ML-DSA-44/65/87 per RFC 9881 in the seed-only or seed-and-expanded form, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s per RFC 9909, and the composite OIDs of RFC 10073 with the 32-octet ML-DSA seed followed by the traditional key), `EC PRIVATE KEY` (SEC 1) or `RSA PRIVATE KEY` (PKCS #1); or a private JWK, as a JSON string or object (`RSA`, `EC`, `OKP`, or `AKP` with `alg` and `priv`: the 32-octet ML-DSA seed, the 64-octet SLH-DSA key, or a composite's seed followed by the traditional key). An expanded-only ML-DSA key and an `id-RSASSA-PSS` key are refused with a message saying what to give instead.
- **Post-quantum GNAP:** pending [rcbj/iya-sts#2709](https://github.com/rcbj/iya-sts/issues/2709). iya-sts 1.2.0 imports a pure ML-DSA/SLH-DSA client key but fails every signature with it, and refuses a composite key; the library's tests write those proofs for the iya-sts harness as expected-to-fail cases linked to #2709.
- **Hardware keys:** none; the key is a PEM or JWK in a file, an environment variable or the configuration.
- **Interop:** `signkeys_test.go` signs with every offered algorithm and verifies with `VerifyRaw` (and keys made by OpenSSL 3.5 in `testdata/signing-keys` load); `gnap_signing_test.go` signs a grant request with `httpsig` and `jwsd` for every algorithm, verifies it, and with `OUTBOUND_ARTIFACTS=<dir>` writes each request in the input format of iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`): every classical one is accepted by iya-sts 1.2.0 (`ES256K` in development mode; product mode needs the realm to list it), every post-quantum one is refused by #2709.

## Encryption algorithms

This library performs no encryption or decryption: GNAP and the Shared Signals stream carry no JWE here, and no key is encrypted or unwrapped by the library (the install script, not the library, decrypts a realm-issued client key with `openssl`). TLS is Go's `crypto/tls` (TLS 1.2 minimum), the platform's transport, not a choice this section documents.

**Other cryptography:** the interaction finish hash (RFC 9635 §4.2.3, `sha-256`: base64url SHA-256 of client nonce, server nonce, `interact_ref` and grant endpoint, compared in constant time, each accepted hash recorded once); `Content-Digest` `sha-256`; the `jwsd` `ath` (SHA-256); JWK thumbprints (RFC 7638, SHA-256) as `kid` and to keep the PEP key apart from the client key; SHA-256 certificate fingerprints (`Fingerprint256`); client nonces (24 bytes) and HTTP signature nonces (16 bytes) from `crypto/rand`. The library keeps no session cookie: the demo's cookies are the demo's.
