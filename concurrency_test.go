// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

// The concurrency suite. Goroutines are released together and rounds are
// repeated so that `go test -race` sees a data race; each test takes a few
// seconds at most. CI runs it with -race, with and without -tags iyapep.

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

// release starts n goroutines at once and waits for them all.
func release(n int, body func(g int)) {
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			body(g)
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
}

// The same finish redirect delivered by eight goroutines at once
// continues the grant once, over many rounds.
func TestConcurrencyAFinishIsConsumedOnce(t *testing.T) {
	as.reset()
	gnap := clientFor(t, "httpsig", nil)
	for round := 0; round < 20; round++ {
		result, request := started(t, gnap)
		digest := finishHash(nonceOf(request), "ref-1")
		var wins int64
		release(8, func(int) {
			if _, err := gnap.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-1"}, []string{result.Pending.ID}); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		})
		if wins != 1 {
			t.Fatalf("round %d: one finish continued the grant %d times", round, wins)
		}
	}
	as.mu.Lock()
	continued := 0
	for _, call := range as.seen {
		if call.Method == "POST" && call.URL == "/continue" {
			continued++
		}
	}
	as.mu.Unlock()
	if continued != 20 {
		t.Fatalf("the grant was continued %d times over 20 finishes", continued)
	}
}

// Sixteen users start and finish at once on one shared client. Each ends
// with their own subject and tokens, and a finish presented with another
// browser's pending id is refused.
func TestConcurrencyManyUsersGetTheirOwnGrants(t *testing.T) {
	as.reset()
	as.mu.Lock()
	as.behavior.perGrant = true
	as.mu.Unlock()
	t.Cleanup(as.reset)
	gnap := clientFor(t, "httpsig", nil)
	const n = 16
	pendings := make([]*Pending, n)
	release(n, func(g int) {
		result, err := gnap.RequestGrant()
		if err == nil {
			pendings[g] = result.Pending
		}
	})
	for g, pending := range pendings {
		if pending == nil {
			t.Fatalf("user %d did not start", g)
		}
	}
	digests := make([]string, n)
	for i, pending := range pendings {
		held := sealedPendingOf(t, gnap, pending.ID)
		digests[i] = InteractionHash(held.ClientNonce, held.ServerNonce, "ref-x", held.GrantEndpoint)
	}
	finished := make([]*Finished, n)
	var crossed int64
	release(2*n, func(g int) {
		i := g % n
		digest := digests[i]
		if g >= n {
			// Another browser presents i's finish with its own pending id.
			if _, err := gnap.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-x"}, []string{pendings[(i+1)%n].ID}); err == nil {
				atomic.AddInt64(&crossed, 1)
			}
			return
		}
		finished[i], _ = gnap.FinishRedirect(map[string]string{"hash": digest, "interact_ref": "ref-x"}, []string{pendings[i].ID})
	})
	if crossed != 0 {
		t.Fatalf("%d finishes were accepted in another browser", crossed)
	}
	subjects := map[string]bool{}
	tokens := map[string]bool{}
	for i, done := range finished {
		if done == nil || done.Grant.Subject == nil {
			t.Fatalf("user %d did not finish", i)
		}
		if subjects[done.Grant.Subject.Sub] || tokens[done.Grant.AccessToken] {
			t.Fatalf("user %d shares a subject or a token: %s %s", i, done.Grant.Subject.Sub, done.Grant.AccessToken)
		}
		subjects[done.Grant.Subject.Sub] = true
		tokens[done.Grant.AccessToken] = true
	}
}

// A client-only grant asks for no interaction and no subject, and is
// issued at once.
func TestClientOnlyGrantHasNoSubjectAndNoInteraction(t *testing.T) {
	as.reset()
	gnap := clientFor(t, "httpsig", nil)
	grant, err := gnap.RequestClientGrant([]any{"ssf.read", "ssf.manage"})
	if err != nil {
		t.Fatal(err)
	}
	if grant.AccessToken != "client-access" || grant.Subject != nil {
		t.Fatalf("grant %+v", grant)
	}
}

// Sixteen goroutines rotate one grant at once: it is rotated once, and
// every caller gets the rotated grant.
func TestConcurrencyRotationIsOncePerGrant(t *testing.T) {
	as.reset()
	gnap := clientFor(t, "httpsig", nil)
	result, request := started(t, gnap)
	done, err := gnap.FinishRedirect(map[string]string{"hash": finishHash(nonceOf(request), "ref-1"), "interact_ref": "ref-1"}, []string{result.Pending.ID})
	if err != nil {
		t.Fatal(err)
	}
	var failures int64
	release(16, func(g int) {
		var next *Grant
		var err error
		if g%2 == 0 {
			next, err = gnap.Rotate(done.Grant)
		} else {
			soon := float64(0)
			stale := *done.Grant
			stale.ExpiresAt = &soon
			next, err = gnap.EnsureFresh(&stale)
		}
		if err != nil || next.AccessToken != "access-2" {
			atomic.AddInt64(&failures, 1)
		}
	})
	as.mu.Lock()
	rotations := as.behavior.rotations["/token/grant-9"]
	as.mu.Unlock()
	if rotations != 1 || failures != 0 {
		t.Fatalf("%d rotations and %d failures; want 1 and 0", rotations, failures)
	}
}

// A sign-in tracks sessions while the receiver is still starting: no data
// race between Start's writes and Track's reads.
func TestConcurrencyTrackDuringStart(t *testing.T) {
	state := startTransmitter(t)
	state.mu.Lock()
	state.subjects = true
	state.mu.Unlock()
	receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {}, ReceiverOpt{
		Headers:        func(SSFRequest) map[string]string { return map[string]string{"authorization": "GNAP app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetAddSubjects(true)
	release(2, func(g int) {
		if g == 0 {
			if err := receiver.Start(); err != nil {
				t.Error(err)
			}
			return
		}
		for i := 0; i < 200; i++ {
			receiver.Track(TrackedSession{LocalID: "s" + itoa(i), Person: "p" + itoa(i)})
			_ = receiver.Stream()
			_ = receiver.Verify("x")
			receiver.Untrack("s" + itoa(i))
		}
	})
	receiver.Stop()
}

// Sessions of one person are tracked and untracked by many goroutines at
// once: half sign in and stay, half sign in and out. The transmitter's last
// word for that person is Add Subject while a session is tracked, and
// Remove Subject once none is.
func TestConcurrencyTrackAndUntrackKeepTheSubscription(t *testing.T) {
	state := startTransmitter(t)
	state.mu.Lock()
	state.subjects = true
	state.mu.Unlock()
	receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {}, ReceiverOpt{
		Headers:        func(SSFRequest) map[string]string { return map[string]string{"authorization": "GNAP app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetAddSubjects(true)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	last := func() string {
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.lastSubject["urn:uuid:alice"]
	}
	for round := 0; round < 100; round++ {
		release(8, func(g int) {
			id := "L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g)
			receiver.Track(TrackedSession{LocalID: id, Person: "urn:uuid:alice"})
			if g%2 == 1 {
				receiver.Untrack(id)
			}
		})
		if got := last(); got != "add" {
			t.Fatalf("round %d: four sessions are tracked, and the transmitter was last told %q", round, got)
		}
		for g := 0; g < 8; g += 2 {
			receiver.Untrack("L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g))
		}
		if got := last(); got != "remove" {
			t.Fatalf("round %d: no session is tracked, and the transmitter was last told %q", round, got)
		}
	}
}

// A session-revoked for alice while alice and bob are signed in ends
// alice's sessions only, with polls racing each other.
func TestConcurrencyRevocationForOneUserEndsOnlyTheirSessions(t *testing.T) {
	state := startTransmitter(t)
	var mu sync.Mutex
	ended := map[string]bool{}
	receiver, err := NewSignalsReceiver(state.base, func(ids []string, _ *SignalEvent) {
		mu.Lock()
		for _, id := range ids {
			ended[id] = true
		}
		mu.Unlock()
	}, ReceiverOpt{
		Headers:        func(SSFRequest) map[string]string { return map[string]string{"authorization": "GNAP app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	release(16, func(g int) {
		person := "urn:uuid:alice"
		if g%2 == 1 {
			person = "urn:uuid:bob"
		}
		receiver.Track(TrackedSession{LocalID: "L-" + strconv.Itoa(g), Person: person, IDPSession: "IDP-" + strconv.Itoa(g)})
	})
	state.deliver(EventSessionRevoked, map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"}, nil, nil)
	release(4, func(int) { _, _ = receiver.PollOnce() })
	mu.Lock()
	defer mu.Unlock()
	for g := 0; g < 16; g++ {
		id := "L-" + strconv.Itoa(g)
		if ended[id] != (g%2 == 0) {
			t.Fatalf("session %s (alice=%v) ended=%v", id, g%2 == 0, ended[id])
		}
	}
}

// Poll, Track, Stream and Stop racing each other end cleanly.
func TestConcurrencyPollAndStop(t *testing.T) {
	state := startTransmitter(t)
	for round := 0; round < 10; round++ {
		receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {}, ReceiverOpt{
			Headers:        func(SSFRequest) map[string]string { return map[string]string{"authorization": "GNAP app-token"} },
			PollIntervalMs: 1000,
			Log:            quietLog{},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := receiver.Start(); err != nil {
			t.Fatal(err)
		}
		release(6, func(g int) {
			if g == 0 {
				receiver.Stop()
				return
			}
			_, _ = receiver.PollOnce()
			receiver.Track(TrackedSession{LocalID: "p-" + strconv.Itoa(g), Person: "urn:uuid:p"})
			_ = receiver.Stream()
		})
		receiver.Stop()
	}
}
