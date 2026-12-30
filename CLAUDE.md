# gnap-caep-risc

Server-side GNAP client. Import `github.com/rcbj/gnap-caep-risc-go`. The public type is `gnap.Client`.

```go
client, err := gnap.FromFile("gnap.json")
started, err := client.RequestGrant()
done, err := client.FinishRedirect(query, []string{started.Pending.ID})
```

`Resolve` loads the same JSON keys as the Python and Node libraries. Methods are exported Go names: `FromFile`, `RequestGrant`, `FinishRedirect`.

## Tests

```bash
docker build --target test .
```

The `test` stage and the demo `build` stage each download modules (`COPY go.mod go.sum`, `GOPROXY=https://proxy.golang.org,direct`, `go mod download`), including `github.com/rcbj/iya-pep-go`. The `test` stage then runs `go test ./...` and `go test -tags iyapep ./...` in `golang:1.27`; the demo `build` stage builds with `-tags iyapep`. GitHub Actions uses that command. Do not run the Go toolchain on the host. The demo image does not run the suite. The final stage stays `debian:bookworm-slim` and installs openssl.

Tests use an in-process stub on 127.0.0.1. They do not need a live authorization server.

`python3 scripts/live_iya_sts.py` is the live half. It starts iya-sts unless `IYA_STS_URL` names one that is already running; `IYA_STS_IMAGE` starts a fresh container from that image instead of cloning and building `main`. iya-sts runs in memory mode with clustering and request workers off, published on `127.0.0.1:LIVE_STS_PORT` (default 18560). The script makes the client key and self-signed certificate with openssl in the demo image as the invoking user, runs the install script `scripts/configure_iya_sts.py` on the host (standard library only) against a scratch copy of the checkout, which writes the `tlsCa` chain, THEN builds the demo image (which carries it) and checks it holds the chain and no key, runs it on `LIVE_DEMO_PORT` (default 18660) with host networking, only the client key and certificate mounted, no CA mount and `TLS_CA_REFRESH=0`, signs in through `/authn-api`, emits credential-change and then session-revoked, and checks both on `GET /live-status`. `--pep` or `LIVE_PEP` of `1`, `true`, or `yes` passes `--pep central`, mounts `generated/pep-key.pem` after that listing check, and requires `pep.mode` `central` on the signed-in status. The credential-change and session-revoked checks stay. Use a fresh iya-sts for every run: a second registration of the same application keeps the old key, and the grant then fails. It never binds port 3000 or 8081, or 18481 to 18495. `.github/workflows/nightly.yml` runs the unit suite and this script without `--pep` at 07:14 UTC (`14 7 * * *`) and on demand. Do not add a schedule to `tests.yml`.

The mtls proof answers every CertificateRequest with the configured certificate (`GetClientCertificate` in `http.go`). iya-sts names only its own CA there, and `tls.Config.Certificates` would then send no certificate at all, because the registered certificate is self-signed. `http_test.go` holds that.

`scripts/configure_iya_sts.py` continues when iya-sts refuses the `gnap_access_token` custom-claim set as "not one of" its sets; any other refusal stops it.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/gnap.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library takes every certificate in it: the presented leaf is accepted when it is one of them, and otherwise the presented chain must verify to any of them. The host name is checked against the leaf's subjectAltName either way (a DNS name, or an IP literal against an IP SAN). A leaf that is not in the file is never accepted because some other presented certificate is. `trust_chain_test.go` holds all of that.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client key and certificate stay out of the image; compose mounts `demo/generated` for them. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing `demo/generated` and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both. The build stage copies only the Go sources, so a new chain does not rebuild the binary.

The container also refreshes the file from the authorization server at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python3 scripts/trust_chain.py --config demo/gnap.json` refreshes it by hand.

The live driver logs each sign-in request by a fixed label, never its URL, and passes secrets to docker as `-e NAME`. Every Python `SSLContext` sets TLS 1.2 as its minimum.

## Layout

- package `gnap` the client, key proofs (mtls, httpsig, jwsd), one poll stream, and `pep.go` (the embedded PEP over `github.com/rcbj/iya-pep-go`)
- `*_test.go` config, subject, client, the mutual TLS client certificate, the Shared Signals receiver, `pep_test.go`, and `trust_chain_test.go` (the install script writes the whole chain to `tlsCa`'s path; the library trusts it, checks the host name, and refuses a foreign leaf)
- `cmd/demo` the HTTP demo; `demo/gnap.json` the sample configuration
- `scripts/configure_iya_sts.py` registers the app and writes the `tlsCa` chain; `scripts/trust_chain.py` holds `save_trust_chain()` and refreshes that file; `scripts/redirects.py` supports it; `scripts/live_iya_sts.py` is the live sign-in

## Demo

`PORT` defaults to 3000 and is the bind port. Loopback redirect and finish URLs follow `PORT`. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. `GET /live-status` returns `signedIn`, `subject`, `receiver`, and each accepted event's `type` and `jti`; it carries no tokens. A session-revoked event ends the cookie sessions whose grant the receiver tracked; one that matched no tracked session still ends the demo's only local session. `ssf.pollIntervalMs` is a millisecond interval.

## State the library keeps (#57)

`docs/token-cache.md` is the one description. The library caches no grant. The pending table (`c.pending`, keyed by `pendingSealer.slot`, an HMAC of the pending id, itself 32 random bytes and never the client nonce) holds each entry's nonces and continuation token sealed with AES-256-GCM under a random key made with the client (`pending_seal.go`); `Pending.Context` stays beside it by reference. The `Pending` returned to the application has empty `ClientNonce`/`ServerNonce`. `match` copies the candidates under the client's lock, opens them outside it, and takes the match under the lock only if it is still the same entry; one that does not open is dropped. The receiver's tracked sessions (`session.go`, `memoryIndex`) are sealed the same way and keyed, with their lookups, by HMAC. `redact.go` gives every type holding a token or key `Format`/`String`/`GoString`; JSON is not redacted on purpose. `HardenProcess`/`LockMemory` (`hardening*.go`) are opt-in. `token_cache_test.go` holds it.

## Signals

Omitted or `true` keeps CAEP and RISC on, and the resolved configuration omits `signals`. `false` does not start the receiver, does not require transmitter metadata, drops `ssf.read` and `ssf.manage`, and is kept on the resolved configuration. Anything else returns `signals must be true or false`.

`ssf.addSubjects` defaults to true on `Config`, beside `SSF`, not inside it. It is read only when signals are on and a transmitter is set. A non-boolean value returns `ssf.addSubjects must be true or false`.

## Embedded PEP

`docs/remote-pep.md`. **The PEP is compiled only with the build tag `iyapep`**: `pep.go` and `cmd/demo/pep.go` carry it, `pep_off.go` and `cmd/demo/pep_off.go` are the build without it (`buildPep` refuses a `pep` section, naming the tag), and `pep_hook.go` is all the rest of the library sees of the PEP, so no other file imports `iya-pep-go`. A new use of the PEP goes through `embeddedPEP` or `pepEvents` in `pep_hook.go`, or `go list -deps ./...` without the tag starts naming iya-pep-go. A `pep` object is built by `buildPep` during `Resolve` (`pep.Create` loads the key and does not dial) and started by `New` and `FromFile`. No section leaves `Config.Pep()` nil, and `Decide` answers unavailable. `DefaultPDPURL` is the grant endpoint's realm, never `idTokenIssuer`. `sameInstanceKey` compares `ClientKey.PrivatePEM` with `Pep.KeyThumbprint` through `pep.PEMThumbprint`. A thumbprint the function cannot make does not refuse. The same key returns `SameKeyMessage` with code `config`.

`Decision.HTTPStatus` is 200 only for a permit. Every PEP failure the demo shows is 403. Signed-out pages are 401 before `DecideGrant`. `MakeAccess` is `pep.Access.Of`. `SubjectFor` prefers a non-empty account uid, then the `username` claim, then `preferred_username`, then `sub`. Claims are the assertion's map, with `acr` and `amr` filled from the person when the assertion omitted them.

`WantsEvents` is local mode or `permitCacheMs` above zero. `UsePep` then appends the policy event to a copy of the receiver's events, notes `requested` or `excluded` (an absent delivered list, then an absent requested list, counts as carried), and `SetEventStream`s it. `down` does not replace that remembered state. A later good poll restores it. `Stop` notes `down` after the loop has finished. A reused stream is `PATCH`ed only when a requested or delivered list is present and missing an event. A refused patch keeps the old stream.

Add Subject and Remove Subject follow `Config.AddSubjects` (default true). The application opaque subject is added at start, after the stream is noted and the poll endpoint exists, and is never removed. The person is added at `Track` and removed from `Untrack` and from an ending event only when no remaining tracked sign-in maps to that subject. A refusal is one warning (the format, "a signed-in person", "the application its PEP hears about", or "a signed-out person", the stream id, and the status) and does not fail sign-in. There is no retry and no subject identifier in the log.

`scripts/configure_iya_sts.py --pep` writes the section, the service account, the key at `generated/pep-key.pem` (mode 0600, CN the PEP name), the catalogue row `subject.acr` → `urn:example:acr`, and the application's own policy. `issue_client_certificate` still runs for `keyProof` `mtls` when `gnap.mtlsTrust` is `pki` or `auto` in product mode. Only `define-person-attribute` uses `admin:read admin:security`. The client key can be generated before `--pep`. A configuration without a pep section still loads.

The demo serves `GET /attribute-protected`, `GET /orders/<id>` as read, and `POST /orders/<id>` as write. Any other method is 404. Nav links are on the signed-in shell when a PEP is configured. `GET /live-status` adds `pep` from `StatusView` when one is configured. `GET /pep-status` is 401 JSON when signed out.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.

`develop` and `main` must be the same commit. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Signature algorithms

The README's [Signature algorithms](docs/algorithms.md#signature-algorithms) section is the one list of what the library verifies (Security Event Tokens and the GNAP `id_token` assertion, through `VerifyCompactJWS`), with its runtime (jwx v4's core, the standard library, `cloudflare/circl`, decred `secp256k1`) and each algorithm's provider. Change it with the code. `joseprovider.go` (#58) is the JOSE provider: `jwsProviders` is the one table naming each JWS algorithm's provider, `standard` (jwx v4's core, no extension module: `jwx-go/es256k` and the others register process-wide in their init; it parses, checks the header and verifies or signs) or `iya` (this library's code, for ES256K on decred, SLH-DSA, the composites and EdDSA on Ed448). Nothing is registered in jwx's process-wide registries (another package in the program may use them; `TestJOSELeavesTheJWXRegistryAlone` holds them to the fixed lists jwx's core registers): an iya row is verified by `joseVerifyIya` after its own header check, and `VerifyRaw` follows the same table. ES256K is verified and signed with decred, the signer constant time, never `crypto/ecdsa` on a custom curve; an EC secp256k1 JWK is read by `secp256k1FromXY`, never by jwx; moving a row is flipping it when its pending release ships, with `TestJOSEIyaRowsAndWhatTheyWaitFor` as the checklist. `sigalgs.go` holds the iya arithmetic (Ed448, ML-DSA for the composites, SLH-DSA and the composite ML-DSA verification). `sigalgs.go`, `signkeys.go`, `joseprovider.go`, `joseprovider_test.go` and `joseprovider_sign_test.go` are shared, word for word apart from the package line, with the other Go auth libraries; `jwkFitsAlg` decides which JWKs may verify an algorithm. `sig_vectors_test.go` holds the list: it runs the iya-sts interop vectors in `testdata/sig-interop` (regenerate them with `sig-interop-vectors/generate.mjs`) and `TestEveryListedJWSAlgorithmHasAPassingVector` fails when an algorithm in `jwsAlgs` has no passing vector.

#48: signing covers every algorithm iya-sts accepts. `signkeys.go` (shared, apart from the package line, with oidc-caep-risc-go) loads the client key (PKCS #8 by OID, SEC 1, PKCS #1, or a private JWK incl. AKP), refuses RSA under 2048 bits, curves other than P-256/384/521/secp256k1 and X25519/X448, and signs RS*/PS*/ES*/ES256K/EdDSA (Ed25519, Ed448)/ML-DSA/SLH-DSA/the seven composites (-07 encoding); `keyAlg` picks among the key's algorithms (`LoadClientKeyAlg`). Post-quantum GNAP proofs are refused by iya-sts until rcbj/iya-sts#2709: keep ES256 the recommended key. `signkeys_test.go` (`TestSignVerifyEveryOfferedAlgorithm`, the guard over `offeredSigningAlgs`) and `gnap_signing_test.go` hold it; `OUTBOUND_ARTIFACTS=<dir>` makes the latter write harness input for `sig-interop-vectors/outbound/tools/sts-verify.mjs` (run it locally; CI cannot, the image is BUSL). The jwsd payload hash is SHA-256 for every alg (RFC 9635 7.3.3).

#46: the same README section's `### Signed by the library` table and the `## Encryption algorithms` section say exactly what the library signs (the GNAP proofs from `SignRequest` in `httpsig.go` and `DetachedJWS` in `jwsd.go`, through `SignRaw` in `keys.go` and `signingKey` in `signkeys.go`; `mtls` through `crypto/tls` in `http.go`; `CreateSelfSignedKeyPair`; the PEP's assertion and DPoP proofs in `iya-pep-go` under `-tags iyapep`) and that it encrypts nothing. Read them from the code and change them with it: a new key type, proof or `alg` rule in `keys.go`, `httpsig.go` or `jwsd.go` changes that table.

## Releases

A Go module publishes through its tag. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `release.yml` then asks the module proxy to fetch the version.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.

## Transaction identifiers, a 401 on the stream, and the cookie names (#53)

- `scripts/configure_iya_sts.py`'s `make_api` sends an `Iya-Transaction-ID` on every operation `GET /admin-api` marks (`transaction: {"type": "api"}`), created per call with that call's own token, through `scripts/admin_transactions.py` (the same file in every gnap-caep-risc-* repository). It falls back to no header when the index or the create is refused, and stops with advice on `transaction_required`. Never print the identifier or the status handle. `scripts/test_admin_transactions.py` (stubbed HTTP) runs from `install_script_test.go`.
- `ReceiverOpt.OnUnauthorized`: a 401 from the transmitter calls it, then the same call is sent once more with fresh `Headers`. The demo's hook (`dropReceiverGrant`) drops the cached client-only grant. `ssf_test.go`'s stub transmitter takes only `txState.validToken`.
- The demo's cookies are `gnap_caep_risc_go_sid` and `gnap_caep_risc_go_pending` (`sessionCookie`, `pendingCookie`): browsers do not separate cookies by port, and generic names let another demo on the host overwrite the sign-in.
