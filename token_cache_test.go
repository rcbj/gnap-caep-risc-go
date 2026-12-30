// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The pending table holds no nonce, identifier or continuation token in the
// clear and is keyed by an HMAC of the identifier; the default flow, with
// nothing configured, still finishes.
func TestPendingTableIsSealedAndHashed(t *testing.T) {
	as.reset()
	client := clientFor(t, "httpsig", nil)
	result, request := started(t, client)
	pending := result.Pending
	client.mu.Lock()
	if len(client.pending) != 1 {
		client.mu.Unlock()
		t.Fatalf("%d pending", len(client.pending))
	}
	for slot, entry := range client.pending {
		if strings.Contains(slot, pending.ID) {
			t.Error("the table is keyed by the pending identifier")
		}
		if entry.pending.ID != "" || entry.pending.ClientNonce != "" || entry.pending.ServerNonce != "" || entry.pending.Continuation.AccessToken != "" {
			t.Error("a secret is held in the clear")
		}
		for _, secret := range []string{pending.ID, nonceOf(request), "server-nonce", pending.Continuation.AccessToken} {
			if bytes.Contains(entry.box, []byte(secret)) {
				t.Error("the sealed box holds plaintext")
			}
		}
	}
	client.mu.Unlock()
	digest := finishHash(nonceOf(request), "ref-1")
	done, err := client.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-1"}, []string{pending.ID})
	if err != nil || done.Grant.AccessToken != "access-1" {
		t.Fatalf("%v %v", done, err)
	}
	client.mu.Lock()
	left := len(client.pending)
	client.mu.Unlock()
	if left != 0 {
		t.Fatal("a finished grant stayed in the table")
	}
}

// A sealed entry moved to another slot, or altered, does not open and is
// dropped.
func TestPendingSealIsBoundToItsSlot(t *testing.T) {
	sealer, err := newPendingSealer()
	if err != nil {
		t.Fatal(err)
	}
	pending := &Pending{ID: "id-1", ClientNonce: "id-1", ServerNonce: "sn", Continuation: &Continuation{URI: "https://as/c", AccessToken: "cont-token"}}
	a, b := sealer.slot("id-1"), sealer.slot("id-2")
	entry, err := sealer.seal(a, pending)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sealer.open(a, entry); err != nil || got.Continuation.AccessToken != "cont-token" || got.ServerNonce != "sn" || got.ID != "id-1" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := sealer.open(b, entry); err == nil {
		t.Fatal("an entry opened in another slot")
	}
	entry.box[len(entry.box)-1] ^= 1
	if _, err := sealer.open(a, entry); err == nil {
		t.Fatal("an altered entry opened")
	}
	second, _ := sealer.seal(a, pending)
	third, _ := sealer.seal(a, pending)
	if bytes.Equal(second.box[:12], third.box[:12]) {
		t.Fatal("a nonce was reused")
	}
	if pending.Continuation.AccessToken != "cont-token" {
		t.Fatal("sealing changed the caller's Pending")
	}
}

// Many grants started and finished at once on one client: each finish takes
// its own pending grant, once.
func TestPendingTableUnderConcurrentUse(t *testing.T) {
	sealer, _ := newPendingSealer()
	client := &Client{Config: &Config{TransactionTTLSec: 600}, sealer: sealer, pending: map[string]sealedPending{}, used: map[string]struct{}{}}
	const n = 32
	ids := make([]string, n)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < n; i++ {
		ids[i] = fmt.Sprintf("nonce-%d", i)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-gate
			pending := &Pending{ID: "id-" + ids[i], ClientNonce: ids[i], ServerNonce: "s", GrantEndpoint: "https://as/gnap", CreatedAt: float64(time.Now().UnixMilli()), Continuation: &Continuation{URI: "https://as/c", AccessToken: "t-" + ids[i]}}
			client.mu.Lock()
			slot := client.sealer.slot(pending.ID)
			entry, _ := client.sealer.seal(slot, pending)
			client.pending[slot] = entry
			client.order = append(client.order, slot)
			client.mu.Unlock()
		}(i)
	}
	close(gate)
	wg.Wait()
	// Each finish is delivered three times at once: twice naming its
	// pending id, and once (as a push finish does) naming none, which opens
	// candidates outside the table's lock. Exactly one of the three takes it.
	var wrong int64
	taken := make([]int64, n)
	var takes sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		for delivery := 0; delivery < 3; delivery++ {
			takes.Add(1)
			go func(i, delivery int) {
				defer takes.Done()
				<-start
				digest := InteractionHash(ids[i], "s", "ref", "https://as/gnap")
				got, err := client.match(digest, "ref", []string{"id-" + ids[i]}, delivery < 2)
				if err == nil {
					atomic.AddInt64(&taken[i], 1)
					if got.Continuation.AccessToken != "t-"+ids[i] {
						atomic.AddInt64(&wrong, 1)
					}
				}
			}(i, delivery)
		}
	}
	close(start)
	takes.Wait()
	for i, count := range taken {
		if count != 1 {
			t.Fatalf("finish %d was taken %d times", i, count)
		}
	}
	client.mu.Lock()
	left := len(client.pending)
	used := len(client.used)
	client.mu.Unlock()
	if wrong != 0 || left != 0 || used != n {
		t.Fatalf("%d wrong, %d left, %d used", wrong, left, used)
	}
}

// Nothing printed holds a token, nonce or key.
func TestRedaction(t *testing.T) {
	as.reset()
	client := clientFor(t, "httpsig", nil)
	result, request := started(t, client)
	digest := finishHash(nonceOf(request), "ref-1")
	pending := *result.Pending
	done, err := client.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-1"}, []string{pending.ID})
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := client.Config.Key.PrivatePEM()
	values := []any{done.Grant, *done.Grant, done, &pending, pending, client, client.Config.Key, client.Config, done.Grant.Manage, client.sealer}
	secrets := []string{done.Grant.AccessToken, pending.ID, nonceOf(request), "server-nonce", pending.Continuation.AccessToken, strings.Split(strings.TrimSpace(pem), "\n")[1]}
	if done.Grant.Manage != nil {
		secrets = append(secrets, done.Grant.Manage.AccessToken)
	}
	for _, value := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			printed := fmt.Sprintf(verb, value)
			for _, secret := range secrets {
				if secret != "" && strings.Contains(printed, secret) {
					t.Fatalf("%s of %T printed a secret: %s", verb, value, printed)
				}
			}
		}
	}
	if !strings.Contains(fmt.Sprint(done.Grant), "Subject:user-1") {
		t.Fatal("redaction hid the subject too")
	}
}

// The hardening helper is opt-in: nothing calls it, and calling it works
// where it is supported.
func TestHardenProcessIsOptIn(t *testing.T) {
	err := HardenProcess()
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd", "netbsd", "openbsd":
		if err != nil {
			t.Fatal(err)
		}
	default:
		if err == nil {
			t.Fatal("an unsupported system reported hardening")
		}
	}
	if err := LockMemory(nil); err != nil {
		t.Fatal(err)
	}
}

// sealedPendingOf opens the client's own entry for a pending id.
func sealedPendingOf(t *testing.T, c *Client, id string) *Pending {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	slot := c.sealer.slot(id)
	entry, ok := c.pending[slot]
	if !ok {
		t.Fatal("no pending entry under that id")
	}
	held, err := c.sealer.open(slot, entry)
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// The pending id an application keeps is an independent random value, not
// the client nonce; the nonces appear in no exported field of what the
// application is given and in no fmt output, and the finish takes the id
// unchanged.
func TestPendingIDIsNotTheNonce(t *testing.T) {
	as.reset()
	client := clientFor(t, "httpsig", nil)
	result, request := started(t, client)
	nonce := nonceOf(request)
	given := result.Pending
	if nonce == "" || given.ID == "" || given.ID == nonce || strings.Contains(given.ID, nonce) {
		t.Fatal("the pending id is the client nonce")
	}
	if raw, err := B64URLDecode(given.ID); err != nil || len(raw) != 32 {
		t.Fatalf("the pending id is not 32 random bytes: %d %v", len(raw), err)
	}
	held := sealedPendingOf(t, client, given.ID)
	if held.ClientNonce != nonce || held.ID != given.ID {
		t.Fatal("the sealed entry lost the nonce or the id")
	}
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem(), path)
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i), path+"."+v.Type().Field(i).Name)
				}
			}
		case reflect.String:
			if strings.Contains(v.String(), nonce) || v.String() == "server-nonce" {
				t.Errorf("%s holds a nonce", path)
			}
		}
	}
	walk(reflect.ValueOf(result), "GrantResult")
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if printed := fmt.Sprintf(verb, result); strings.Contains(printed, nonce) || strings.Contains(printed, "server-nonce") {
			t.Fatalf("%s printed a nonce", verb)
		}
	}
	digest := finishHash(nonce, "ref-1")
	done, err := client.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-1"}, []string{given.ID})
	if err != nil || done.Grant.AccessToken != "access-1" {
		t.Fatalf("the finish did not take the new id: %v", err)
	}
}

// A pending grant's context is the application's own value of any type:
// it is kept by reference, not encoded, and comes back as the same value.
// Only the nonces and the continuation token are sealed.
func TestPendingContextIsKeptByReference(t *testing.T) {
	type appState struct {
		ReturnTo string
		done     chan struct{}
	}
	sealer, _ := newPendingSealer()
	state := &appState{ReturnTo: "https://app/back", done: make(chan struct{})}
	pending := &Pending{ID: "id-c", ClientNonce: "cn-secret", ServerNonce: "sn-secret", Context: state, Continuation: &Continuation{URI: "https://as/c", AccessToken: "ct-secret"}}
	slot := sealer.slot(pending.ID)
	entry, err := sealer.seal(slot, pending)
	if err != nil {
		t.Fatalf("a context that does not encode was refused: %v", err)
	}
	if entry.pending.ClientNonce != "" || entry.pending.ServerNonce != "" || entry.pending.Continuation.AccessToken != "" {
		t.Fatal("a secret is held in the clear")
	}
	got, err := sealer.open(slot, entry)
	if err != nil {
		t.Fatal(err)
	}
	if got.Context != any(state) {
		t.Fatalf("the context came back as %#v", got.Context)
	}
	if got.ClientNonce != "cn-secret" || got.Continuation.AccessToken != "ct-secret" {
		t.Fatal("the sealed secrets did not come back")
	}
}

// Only session-revoked is narrowed to one provider session; every other
// event ends all of the person's sessions, even when its subject also
// names one session.
func TestSessionsForNarrowsOnlySessionRevoked(t *testing.T) {
	r := &SignalsReceiver{index: newMemoryIndex()}
	r.index.add(TrackedSession{LocalID: "a1", Person: "alice", Email: "alice@example.com", IDPSession: "sid-1"})
	r.index.add(TrackedSession{LocalID: "a2", Person: "alice", Email: "alice@example.com", IDPSession: "sid-2"})
	r.index.add(TrackedSession{LocalID: "b1", Person: "bob", Email: "bob@example.com", IDPSession: "sid-3"})
	both := map[string]string{"person": "alice", "idp_session": "sid-1"}
	cases := []struct {
		event   string
		subject map[string]string
		want    []string
	}{
		{EventSessionRevoked, both, []string{"a1"}},
		{EventSessionRevoked, map[string]string{"person": "alice", "idp_session": "sid-none"}, nil},
		{EventSessionRevoked, map[string]string{"person": "alice"}, []string{"a1", "a2"}},
		{EventAccountDisabled, both, []string{"a1", "a2"}},
		{EventCredentialCompromise, both, []string{"a1", "a2"}},
		{EventSessionsRevoked, both, []string{"a1", "a2"}},
		{EventAccountPurged, map[string]string{"email": "alice@example.com", "idp_session": "sid-2"}, []string{"a1", "a2"}},
		{EventAccountDisabled, map[string]string{"idp_session": "sid-3"}, []string{"b1"}},
	}
	for i, tc := range cases {
		got := r.sessionsFor(tc.event, tc.subject)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%d %s: got %v, want %v", i, tc.event, got, tc.want)
		}
	}
}

// The receiver's table of local sessions is sealed and keyed by HMAC: no
// local id, subject, email or IdP session is a key or appears in a box,
// and the lookups still find, replace and forget sessions.
func TestSessionIndexIsSealedAndHashed(t *testing.T) {
	index := newMemoryIndex()
	index.add(TrackedSession{LocalID: "local-alice", Person: "sub-alice", Email: "Alice@Example.com", IDPSession: "sid-alice"})
	index.add(TrackedSession{LocalID: "local-bob", Person: "sub-bob", Email: "bob@example.com", IDPSession: "sid-bob"})
	secrets := []string{"local-alice", "sub-alice", "alice@example.com", "Alice@Example.com", "sid-alice"}
	for slot, entry := range index.sessions {
		for _, secret := range secrets {
			if strings.Contains(slot, secret) || bytes.Contains(entry.box, []byte(secret)) {
				t.Fatalf("%q is held in the clear", secret)
			}
		}
	}
	for key := range index.lookups {
		for _, secret := range secrets {
			if strings.Contains(key, secret) {
				t.Fatalf("%q is a lookup key", secret)
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if printed := fmt.Sprintf(verb, index); strings.Contains(printed, "alice") {
			t.Fatalf("%s printed the table", verb)
		}
	}
	if got := index.byPerson("sub-alice"); len(got) != 1 || got[0] != "local-alice" {
		t.Fatalf("by person: %v", got)
	}
	if got := index.byEmail(" ALICE@example.com"); len(got) != 1 || got[0] != "local-alice" {
		t.Fatalf("by email: %v", got)
	}
	if got := index.byIDP("sid-bob"); len(got) != 1 || got[0] != "local-bob" {
		t.Fatalf("by IdP session: %v", got)
	}
	// Re-adding a local id under another person files it under that person
	// only.
	index.add(TrackedSession{LocalID: "local-alice", Person: "sub-carol"})
	if len(index.byPerson("sub-alice")) != 0 || len(index.byIDP("sid-alice")) != 0 || len(index.byPerson("sub-carol")) != 1 {
		t.Fatal("a replaced session is still filed under its old subject")
	}
	index.remove("local-bob")
	if _, ok := index.get("local-bob"); ok || len(index.byEmail("bob@example.com")) != 0 || len(index.snapshot()) != 1 {
		t.Fatal("a removed session is still found")
	}
	past := float64(time.Now().Add(-time.Minute).UnixMilli())
	index.add(TrackedSession{LocalID: "local-dave", Person: "sub-dave", ExpiresAt: &past})
	if len(index.byPerson("sub-dave")) != 0 {
		t.Fatal("an expired session was found")
	}
	if _, ok := index.get("local-dave"); ok {
		t.Fatal("an expired session was kept after a lookup")
	}
}

// An application's sign-out never fails on a sealing problem: a session
// whose sealed record does not open is still removed, with its lookups.
func TestUntrackRemovesASessionThatDoesNotOpen(t *testing.T) {
	r := &SignalsReceiver{index: newMemoryIndex(), log: quietLog{}}
	r.index.add(TrackedSession{LocalID: "a1", Person: "alice"})
	slot := r.index.slot("a1")
	r.index.sessions[slot].box[len(r.index.sessions[slot].box)-1] ^= 1
	r.Untrack("a1")
	if _, held := r.index.sessions[slot]; held || len(r.index.lookups) != 0 {
		t.Fatal("a session that did not open was kept")
	}
}

// An account-wide event whose subject names only a provider session ends
// every session of the person who owns it; with no owner known, only that
// sid's sessions; session-revoked still ends only the one session.
func TestAccountEventNamingOnlyASidEndsThePerson(t *testing.T) {
	r := &SignalsReceiver{index: newMemoryIndex()}
	r.index.add(TrackedSession{LocalID: "a1", Person: "alice", IDPSession: "s1"})
	r.index.add(TrackedSession{LocalID: "a2", Person: "alice", IDPSession: "s2"})
	r.index.add(TrackedSession{LocalID: "n1", IDPSession: "s9"})
	r.index.add(TrackedSession{LocalID: "b1", Person: "bob", IDPSession: "s3"})
	cases := []struct {
		event string
		sid   string
		want  string
	}{
		{EventAccountDisabled, "s1", "a1,a2"},
		{EventCredentialCompromise, "s2", "a1,a2"},
		{EventAccountDisabled, "s9", "n1"},
		{EventSessionRevoked, "s1", "a1"},
	}
	for _, tc := range cases {
		got := r.sessionsFor(tc.event, map[string]string{"idp_session": tc.sid})
		sort.Strings(got)
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s %s: got %v, want %s", tc.event, tc.sid, got, tc.want)
		}
	}
}

// An event ends only sessions created by its time and a minute: one
// created 30 s after is ended, 120 s after is kept, an unknown time ended.
func TestEventEndsOnlySessionsCreatedByIt(t *testing.T) {
	r := &SignalsReceiver{index: newMemoryIndex()}
	iat := float64(time.Now().Add(-10 * time.Minute).UnixMilli())
	r.index.add(TrackedSession{LocalID: "early", Person: "alice", CreatedAt: iat + 30000})
	r.index.add(TrackedSession{LocalID: "late", Person: "alice", CreatedAt: iat + 120000})
	r.index.add(TrackedSession{LocalID: "unknown", Person: "alice"})
	got := r.createdBy([]string{"early", "late", "unknown"}, iat+revocationSkewMs)
	sort.Strings(got)
	if strings.Join(got, ",") != "early,unknown" {
		t.Fatalf("got %v, want early and unknown", got)
	}
}

// A non-finite expiry is no expiry, and the session is held; one that
// cannot be held is reported.
func TestTrackedSessionWithANonFiniteExpiryIsHeld(t *testing.T) {
	index := newMemoryIndex()
	var warned []string
	index.warn = func(m string) { warned = append(warned, m) }
	inf := math.Inf(1)
	index.add(TrackedSession{LocalID: "a1", Person: "alice", ExpiresAt: &inf})
	if got, ok := index.get("a1"); !ok || got.ExpiresAt != nil {
		t.Fatalf("a non-finite expiry was not held as none: %v %v", ok, got.ExpiresAt)
	}
	if len(warned) != 0 {
		t.Fatalf("warned %v", warned)
	}
}

// An address is copied to a tracked session only when the subject's
// claims say it was verified.
func TestTrackedFromPersonCopiesOnlyAVerifiedEmail(t *testing.T) {
	person, err := PersonFrom(map[string]any{
		"sub_ids":    []any{map[string]any{"format": "iss_sub", "iss": "https://as", "sub": "u1"}},
		"assertions": []any{},
	}, IDCheck{})
	if err != nil || person == nil {
		t.Fatalf("%v %v", person, err)
	}
	person.Email = "a@example.com"
	if got := TrackedFromPerson("l1", person, nil); got.Email != "" {
		t.Fatalf("an unverified address was copied: %q", got.Email)
	}
	person.EmailVerified = true
	if got := TrackedFromPerson("l1", person, nil); got.Email != "a@example.com" {
		t.Fatalf("a verified address was not copied: %q", got.Email)
	}
	r := &SignalsReceiver{index: newMemoryIndex()}
	unverified := &Person{Sub: "mallory", Email: "a@example.com"}
	r.index.add(TrackedFromPerson("m1", unverified, nil))
	if got := r.sessionsFor(EventAccountDisabled, map[string]string{"email": "a@example.com"}); len(got) != 0 {
		t.Fatalf("an unverified address was matched: %v", got)
	}
}
