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

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

## State the library keeps

The library caches no grant: it returns each `Grant` to the application. The grants whose browser interaction has not finished (their continuation token and interaction nonces) are held sealed in memory with AES-256-GCM under a random per-client key and keyed by an HMAC of their id, with nothing to configure. `Grant`, `Continuation`, `Pending`, `Client`, `Config` and the keys print tokens and keys as `[redacted]` under every `fmt` verb. `HardenProcess()` and `LockMemory()` are opt-in process hardening. Every default, and what does not apply and why: [docs/token-cache.md](docs/token-cache.md).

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

**A 401 from the transmitter** means the credential `Headers` supplied is no longer taken: iya-sts answers it for a GNAP token that is unknown, revoked or expired, or whose grant is finalized (STS-GNAP-0541). Set `ReceiverOpt.OnUnauthorized`: it is called with the request, the application drops what it cached for `Headers`, and the receiver asks `Headers` again and sends the same call once more. Without it a 401 is a failed poll, as before. The demo drops its client-only grant there, so the next call requests a new one.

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

`PORT` defaults to 3000 and is the bind port. Loopback finish and display URLs follow `PORT`. Any other host is left as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. Each browser has its own session: several people may be signed in at once, a session-revoked ends only the sessions of the person it names, and every signed-in person sees every event. The session cookie, `gnap_caep_risc_go_sid`, is `Secure` when the demo is served over https; it and the pending grant's `gnap_caep_risc_go_pending` are named for this repository, because browsers do not separate cookies by port and another demo on the same host would otherwise overwrite the sign-in. `GET /live-status` is JSON for the sign-in in this browser and the Shared Signals events the demo has accepted: `signedIn`, `subject`, `receiver`, and events of `type` and `jti`. It does not include tokens. The home page has a sign-in control; `/login` starts a grant, `/callback` finishes it, and `POST /logout` signs out.

The shipped `demo/gnap.json` leaves `signals` on by omitting the key. Key material is `file:` or `env:` and is not in the tree. Register the application with:

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json
docker compose up --build
```

The build bakes in the trust chain the install script saved. A test user password the script generates goes to `demo/generated/<user>.password` (mode 0600); it is never printed.

`--dry-run` prints the admin API calls and sends nothing. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and an operation the management API marks (here `roles/add-member` and `users/set-password`) is refused with `transaction_required` unless the call carries an `Iya-Transaction-ID`. The script reads `GET /admin-api` once and, before each call to a marked operation, creates a one-use identifier (`POST /admin-api/transactions`) with the same token that makes the call. When the index cannot be read or the create is refused (an iya-sts older than rcbj/iya-sts#2761 answers 403 `transaction_forbidden`), the call goes without it, which works under `warn` or `off`; if it is then refused, the script stops and says to run an iya-sts with rcbj/iya-sts#2761 or set the realm's `transactions.enforce` to `warn`. The identifier is never printed. `scripts/admin_transactions.py` does it, and `scripts/test_admin_transactions.py` (run by `go test`) tests it.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
