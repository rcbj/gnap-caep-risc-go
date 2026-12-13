# gnap-caep-risc

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client. The key is registered by value and proved with mutual TLS, an HTTP message signature, or a detached JWS. Access tokens are key-bound; a bearer token is refused. One Shared Signals poll stream carries CAEP and RISC events.

The private key stays in this process. The same `gnap.json` shape as the Python and Node libraries loads: the JSON keys are identical.

## Build and tests

```bash
docker build --target test .
```

The `test` stage and the demo `build` stage each copy `go.mod` and `go.sum` and run `go mod download` with `GOPROXY=https://proxy.golang.org,direct`, so `github.com/rcbj/iya-pep-go` is fetched from the module proxy. The `test` stage then runs `go test -race ./...` and `go test -race -tags iyapep ./...` in `golang:1.27`, and the demo is built with `-tags iyapep`. GitHub Actions uses that command. Do not run the Go toolchain on the host. The demo image does not run the suite. The final image is `debian:bookworm-slim` and includes openssl, which makes the client key and can make a PEP key.

`python3 scripts/live_iya_sts.py` is the live half. It starts a fresh iya-sts from its `main` branch in memory mode when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` names an iya-sts image to start instead of building one). It copies this checkout to a scratch build context, makes the client key and its self-signed certificate there with openssl in the demo image, and runs the install script `scripts/configure_iya_sts.py` (standard-library Python on the host), which registers the demo and writes the `tlsCa` chain. Then it rebuilds the demo image, checks the image carries that chain and no key, starts it with only the key and certificate mounted, no CA mount and `TLS_CA_REFRESH=0`, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. `LIVE_STS_PORT` (default 18560) and `LIVE_DEMO_PORT` (default 18660) choose the ports. It never binds port 3000 or 8081, and it runs no Go on the host. `--pep` (or `LIVE_PEP=1`) passes `--pep central` to the install script, mounts `generated/pep-key.pem` after that image check, and requires `pep.mode` `central` on the signed-in status. The nightly workflow runs the unit suite and this script without `--pep` at 07:14 UTC.

`concurrency_test.go` and `cmd/demo/concurrency_test.go` (`TestConcurrency…`) start goroutines together and repeat: sixteen users getting grants at once and each finishing only their own, one finish continued once, rotation once per grant, Track while the receiver starts, track and untrack of one person against a transmitter, a session-revoked for one user ending only theirs, poll against stop, the demo's `/live-status` for eight users, its receiver started once by concurrent first sign-ins, and its `gsid` cookie over https.

Module path: `github.com/rcbj/gnap-caep-risc-go`. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/gnap.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library takes every certificate in it: the presented leaf is accepted when it is one of them, and otherwise the presented chain must verify to any of them. The host name is checked against the leaf's subjectAltName either way (a DNS name, or an IP literal against an IP SAN). A leaf that is not in the file is never accepted because some other presented certificate is. `trust_chain_test.go` holds all of that.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client key and certificate stay out of the image; compose mounts `demo/generated` for them. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing `demo/generated` and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both. The build stage copies only the Go sources, so a new chain does not rebuild the binary.

The container also refreshes the file from the authorization server at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python3 scripts/trust_chain.py --config demo/gnap.json` refreshes it by hand.

## Three calls

```go
gnapClient, err := gnap.FromFile("gnap.json")
started, err := gnapClient.RequestGrant()
done, err := gnapClient.FinishRedirect(query, []string{started.Pending.ID})
```

`RequestGrant` returns a redirect and a pending grant. `FinishRedirect` checks the interaction hash against grants this process started, then continues the grant with the key proof. Pass the pending ids this browser was given.

`Resolve` loads the same document without starting a grant.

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

## Goroutine safety

- **Share one `*gnap.Client` across every request goroutine.** `RequestGrant`, `RequestClientGrant`, `FinishRedirect`, `FinishPush`, `AuthorizationHeaders`, `Call`, `Rotate`, `EnsureFresh` and `Revoke` may run at once. A finish is matched, its pending grant taken and its hash recorded in one step under the client's lock, so the same finish delivered twice continues the grant once.
- **Rotation is once per grant.** Concurrent `Rotate` or `EnsureFresh` calls for one grant (its manage URI) wait for one rotation and share its result; a caller still holding the grant that was just rotated gets the new one. Keep the grant each call returns: the old access token is spent.
- **A `Grant` is a value.** Rotation returns a new one and never changes the one it was given.
- **`client.Config` is read-only after `New` or `FromFile`.**
- **Share one `*gnap.SignalsReceiver`.** `Track`, `Untrack`, `PollOnce`, `Stream`, `Verify` and `Stop` may run at once with `Start` and the background poll; the transmitter configuration and the stream are written and read under the receiver's lock, and `Stream()` returns a copy. Track and Untrack of one person are serialised under that person's lock, so the transmitter's last word about them is Add Subject exactly while a session of theirs is tracked.
- **Configure before `Start`.** `SetAddSubjects`, `On` and `UsePep` are called before `Start`. `onEndSessions` and the handlers run on the poll goroutine; take your own lock for state they share with request handlers.
- **A receiver authenticates as the application.** `RequestClientGrant` asks for a client-only grant (no interaction, no subject); the demo polls with that, rotated with `EnsureFresh`, never with a person's grant. iya-sts issues one only to an application with `gnapSkipInteraction` TRUE, which the install script sets.

## Signals

`signals` omitted or `true` keeps CAEP and RISC on. The resolved configuration omits the key, fills `ssf` from `ssf.transmitter` or `transmitterIssuer`, and asks for `ssf.read` and `ssf.manage` when `access` does not say otherwise.

`signals: false` does not start the Shared Signals receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the GNAP access. The resolved configuration includes `signals: false`. If those two rights were the only ones, configuration fails and asks for another right the authorization server grants. Any other value fails with `signals must be true or false`.

`ssf.pollIntervalMs` is the poll interval in milliseconds. `ssf.addSubjects` defaults to true and is stored on the resolved configuration beside `ssf`, not inside it. `false` turns Add Subject and Remove Subject off. Anything else fails with `ssf.addSubjects must be true or false`. With signals off, the default stays true and a value in the file is not read.

## Embedded PEP

A `pep` section asks iya-sts whether the person a grant names may do something. The engine is [`iya-pep-go`](https://github.com/rcbj/iya-pep-go), package `pep`. **It is optional, compiled only with the `iyapep` build tag** (`go build -tags iyapep`), as Rust's library has an optional `pep` feature: without the tag nothing links `iya-pep-go`, and a configuration with a `pep` section is refused at load (`pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`). `go.mod` requires the module by its released version (`v0.1.0`), never by a commit. `Resolve` loads it and does not start it. `New` and `FromFile` start it. [docs/remote-pep.md](docs/remote-pep.md) is the setup.

`pdpUrl` defaults to the grant endpoint's realm (`https://sts/realm/acme/gnap` gives `https://sts/realm/acme`), not `idTokenIssuer`. The assertion key is compared with the client instance key by `PEMThumbprint`. The same key is refused: `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`.

`Decide` and `DecideGrant` do not return an error. `Decision.HTTPStatus` is 200 for a permit and 403 for a deny and for unavailable. A signed-out 401 is the caller's question, asked before the PEP.

In `local` mode, and in `central` mode with `permitCacheMs`, the receiver asks for `pep-policies-changed`, adds the application as an opaque subject when it starts, and never removes that subject. It adds the person at sign-in and removes them when their last sign-in ends. A refusal is logged once and does not fail the sign-in.

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json --pep central
```

`--pep` without a mode is local. Generate the client key first; a configuration with no `pep` section still loads. When the realm checks GNAP mutual TLS by PKI, the same script still issues the client's certificate and replaces the generated key. The certificate's name is readable. It is not `CN=localhost`.

With a `pep` section the demo's signed-in pages link `GET /attribute-protected` (permitted when directory `attr1` is `abc123`) and `GET /orders/42` (a read permitted when the sign-in has an `acr`). `POST /orders/42` is a write. Any other method on those paths is 404. Both pages are 401 while signed out. The signed-in home page shows the username. The catalogue row `subject.acr` maps to `urn:example:acr`.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```bash
docker compose up --build
```

`PORT` defaults to 3000 and is the bind port. Loopback finish and display URLs follow `PORT`. Any other host is left as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. Each browser has its own session: several people may be signed in at once, a session-revoked ends only the sessions of the person it names, and every signed-in person sees every event. The `gsid` cookie is `Secure` when the demo is served over https. `GET /live-status` is JSON for the sign-in in this browser and the Shared Signals events the demo has accepted: `signedIn`, `subject`, `receiver`, and events of `type` and `jti`. It does not include tokens. The home page has a sign-in control; `/login` starts a grant, `/callback` finishes it, and `POST /logout` signs out.

The shipped `demo/gnap.json` leaves `signals` on by omitting the key. Key material is `file:` or `env:` and is not in the tree. Register the application with:

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json
docker compose up --build
```

The build bakes in the trust chain the install script saved. A test user password the script generates goes to `demo/generated/<user>.password` (mode 0600); it is never printed.

`--dry-run` prints the admin API calls and sends nothing. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
