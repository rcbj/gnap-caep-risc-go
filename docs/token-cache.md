<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# State the library keeps, and how it is protected

This library does **not** cache grants. `FinishRedirect`, `FinishPush`, `Rotate` and `EnsureFresh` return a `Grant` (access token, manage and continuation tokens) to the application, which keeps it where it keeps its own sessions. What the library holds itself is small, and everything below is on with no configuration and needs nothing external, unless the table says it is opt-in.

| State | Holds a credential | What protects it |
|---|---|---|
| The pending grants (a browser interaction that has not finished) | the continuation access token, the client and server interaction nonces | sealed in memory, keyed by HMAC (below); dropped after `transactionTtlSec` or when finished. The `Pending.ID` the application keeps is an independent random 32-byte value, and the `Pending` it is given carries neither nonce (`ClientNonce` and `ServerNonce` are empty) |
| The finishes already used | no (the interaction hash) | bounded at 1000, at the insert |
| A rotation in progress (one per manage URI) | the rotated `Grant`, while callers of that rotation wait | released with the last waiter |
| The Shared Signals receiver's tracked sessions | no (the application's session ids, subject, address, provider session) | sealed in memory under the receiver's own random key; the table and its lookups by subject, address and provider session are keyed by HMAC, never by the identifier; bounded, expired at the read |

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Pending grants sealed in memory | **On**: AES-256-GCM (`crypto/aes`, `crypto/cipher`) under a random 32-byte key made with the client, held only in its memory, fresh nonce per entry; additional data `iya-token-cache/v1`, the namespace `gnap-pending` and the slot, length-prefixed | — |
| Pending table keyed by HMAC | **On**: `HMAC-SHA-256` of the pending id under a second random key | — |
| Lifetimes of pending grants | **On**, `transactionTtlSec` (unchanged), checked at the finish and swept at the insert | `transactionTtlSec` |
| One rotation per grant at a time | **On** (unchanged): concurrent `Rotate`/`EnsureFresh` of one grant rotate once and share the result | — |
| Redaction in `fmt` output | **On** | — |
| Wiping of sealed and plaintext buffers | **On**, best effort (see *Wiping*) | — |
| Process hardening | **Off** | call `gnap.HardenProcess()` / `gnap.LockMemory(buf)` |
| Key proof | unchanged (`keyProof`: `httpsig`, `jwsd` or `mtls`); GNAP tokens are bound to the client key by the protocol, and DPoP does not apply | `keyProof` |

An entry of the pending table that does not open (altered, or moved to another slot) is dropped, and that finish is refused as one this client did not start.

## What does not apply, and why

* **Key providers for a shared store, and compare-and-set.** The library has no store an application plugs in: the pending table lives only for an interaction in one process (the browser returns to the process that started it, or the application routes it there), and grants are the application's. An application that keeps grants in a shared store owns their encryption; `Grant` serialises with `encoding/json`.
* **Removal of cached tokens on Shared Signals events.** There are none to remove. The receiver already ends the application's sessions a CAEP or RISC event names (`onEndSessions`), and the application drops their grants there.
* **Idle and absolute lifetimes of a session.** The library holds no session; a grant's own `ExpiresAt` and `EnsureFresh` are unchanged.

## Redaction

`Grant`, `Continuation`, `Pending`, `Client`, `Config`, `ClientKey`, `KeyPair` and the signing key implement `fmt.Formatter`, `String` and `GoString`: `%v`, `%+v`, `%#v`, `%s` and `%q` print `[redacted]` in place of every access, manage and continuation token, the pending id and nonces, and print no private key. JSON is deliberately not redacted, so an application that stores a `Grant` with `encoding/json` keeps working. No log line or error message of the library carries a token, nonce or key.

## Wiping

Go cannot guarantee that no copy of a value remains: strings are immutable and the runtime may move memory. As a best effort the library overwrites the plaintext of a pending grant's secrets after sealing and after opening, and a sealed entry when it is dropped.

## Process hardening (opt-in)

`gnap.HardenProcess()` sets `RLIMIT_CORE` to 0 and, on Linux, `prctl(PR_SET_DUMPABLE, 0)`. `gnap.LockMemory(buf)` calls `mlock`. The library never calls either: both change the whole host process.

A finish that names no pending id (a push finish) copies the candidate
entries under the client's lock and opens them outside it; the entry that
matches is then taken under the lock, only if it is still the same entry,
so of several deliveries of one finish exactly one continues the grant.

A pending grant's `Context` is the application's own value of any type: it
is kept by reference in this process's memory, beside the sealed entry, and
is not encoded. Only the nonces and the continuation access token are sealed.

The receiver's tracked sessions are looked up by address with surrounding
white space removed and in lower case (`" Alice@Example.com"` and
`"alice@example.com"` are one address); before, only the case was folded. `TrackedFromPerson` copies an address only when it was verified (the
subject's claims carry `email_verified` true, `Person.EmailVerified`); an
application that builds a `TrackedSession` itself should set `Email` only
to a verified address.

Only CAEP `session-revoked` is narrowed to the provider session its subject
names. Every other event ends all of the person's sessions, even when its
subject also names one session.

When an event ends sessions, the receiver's own removals (its tracked
sessions, and the subjects it no longer needs) run first, and then the
application's `onEndSessions` callback, which finds them already removed. A
callback that panics is logged, and the SET is still acknowledged. Those
removals are in this process's memory and cannot fail, so a SET is never
left unacknowledged for that reason.

An application's own sign-out (`Untrack`) never fails on a sealing
problem: a tracked session whose sealed record does not open is still
removed, with its lookups, without being decrypted. The receiver keeps no
retry list, so there is no retry bound or budget to apply.

An account-wide event (anything but CAEP `session-revoked`) whose subject
names only a provider session ends every session of the person who owns the
sessions tracked under it; only when no owner is known does it end just
that provider session's sessions.

An event ends only sessions tracked no later than a minute after the
earlier of its `iat` and its arrival: a sign-in after the event is not one
it names. `Track` records `CreatedAt` when it is left 0 (tracking the same
`LocalID` again for the same person and address keeps it; anything else
is a new sign-in); a session whose creation time is not known counts
as created before. The cut-off is checked again as each session is
removed, so one tracked again after the check is not ended. A non-finite `ExpiresAt` is held as no expiry.
