// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rcbj/gnap-caep-risc-go"
)

func signedIn(d *demoServer, names ...string) map[string]string {
	cookies := map[string]string{}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, name := range names {
		d.sessions["local-"+name] = sessionRecord{
			person: &gnap.Person{Sub: "urn:uuid:" + name, Email: name + "@example.com", EmailVerified: true},
			grant:  &gnap.Grant{GrantID: "grant-" + name},
		}
		cookies[name] = d.seal(map[string]any{"id": "local-" + name})
	}
	return cookies
}

func revoked(subject map[string]string) *gnap.SignalEvent {
	return &gnap.SignalEvent{Type: gnap.EventSessionRevoked, Subject: subject}
}

func present(d *demoServer, name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.sessions["local-"+name]
	return ok
}

// Alice is the only person signed in; a session-revoked about Bob must not
// sign her out.
func TestConcurrencyRevocationForAnotherUserLeavesTheSoleSession(t *testing.T) {
	d := newDemo("", false, "3000")
	signedIn(d, "alice")
	d.remember(revoked(map[string]string{"person": "urn:uuid:bob", "email": "bob@example.com"}))
	if !present(d, "alice") {
		t.Fatal("a session-revoked about bob signed alice out")
	}
}

// A revocation by person or by email ends that user's session only, while
// other events race it; every event is still shown.
func TestConcurrencyRevocationEndsOnlyTheNamedUser(t *testing.T) {
	d := newDemo("", false, "3000")
	signedIn(d, "alice", "bob", "carol")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.remember(revoked(map[string]string{"person": "urn:uuid:nobody"}))
		}()
	}
	d.remember(revoked(map[string]string{"person": "urn:uuid:alice"}))
	d.remember(revoked(map[string]string{"email": "BOB@example.com"}))
	wg.Wait()
	if present(d, "alice") || present(d, "bob") || !present(d, "carol") {
		t.Fatalf("alice=%v bob=%v carol=%v", present(d, "alice"), present(d, "bob"), present(d, "carol"))
	}
	d.mu.Lock()
	events := len(d.liveEvents)
	d.mu.Unlock()
	if events != 10 {
		t.Fatalf("%d events shown, want 10", events)
	}
}

// Eight users read /live-status at once with their own cookies; each sees
// only their own sign-in.
func TestConcurrencyLiveStatusIsPerUser(t *testing.T) {
	d := newDemo("", false, "3000")
	d.clientErr = "not configured in this test"
	names := make([]string, 8)
	for i := range names {
		names[i] = "user" + strconv.Itoa(i)
	}
	cookies := signedIn(d, names...)
	var wrong int64
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for _, name := range names {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			<-gate
			for i := 0; i < 30; i++ {
				req := httptest.NewRequest(http.MethodGet, "/live-status", nil)
				req.Header.Set("cookie", sessionCookie+"="+cookies[name])
				rec := httptest.NewRecorder()
				d.ServeHTTP(rec, req)
				var body map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				if body["signedIn"] != true || !strings.Contains(strings.ToLower(toText(body["subject"])), name) {
					atomic.AddInt64(&wrong, 1)
				}
			}
		}(name)
	}
	close(gate)
	wg.Wait()
	if wrong != 0 {
		t.Fatalf("%d /live-status answers were not the caller's own sign-in", wrong)
	}
}

func toText(value any) string {
	text, _ := value.(string)
	return text
}

// Sixteen first sign-ins at once start one receiver; a start that fails is
// tried again by the next sign-in.
func TestConcurrencyFirstSignInsStartOneReceiver(t *testing.T) {
	d := newDemo("", false, "3000")
	var starts int64
	failFirst := int64(1)
	start := func() *gnap.SignalsReceiver {
		atomic.AddInt64(&starts, 1)
		if atomic.AddInt64(&failFirst, -1) >= 0 {
			return nil
		}
		receiver, err := gnap.NewSignalsReceiver("http://127.0.0.1:9", func([]string, *gnap.SignalEvent) {}, gnap.ReceiverOpt{})
		if err != nil {
			t.Error(err)
			return nil
		}
		d.mu.Lock()
		d.receiver = receiver
		d.mu.Unlock()
		return receiver
	}
	if d.receiverOnce(start) != nil {
		t.Fatal("the first start was meant to fail")
	}
	got := make([]*gnap.SignalsReceiver, 16)
	var wg sync.WaitGroup
	for g := range got {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			got[g] = d.receiverOnce(start)
		}(g)
	}
	wg.Wait()
	if starts != 2 {
		t.Fatalf("%d receiver starts, want 2 (the failed one and one more)", starts)
	}
	for g, receiver := range got {
		if receiver == nil || receiver != got[0] {
			t.Fatalf("sign-in %d got another receiver", g)
		}
	}
}

// The session cookie is Secure when the demo is served over https, and named for this repository
// so another demo on the same host (another port) cannot overwrite it (#53).
func TestTheSessionCookieIsSecureOverHTTPS(t *testing.T) {
	if sessionCookie != "gnap_caep_risc_go_sid" || pendingCookie != "gnap_caep_risc_go_pending" {
		t.Fatalf("cookie names %s %s", sessionCookie, pendingCookie)
	}
	for public, want := range map[string]bool{"https://demo.example": true, "http://127.0.0.1:3000": false} {
		d := newDemo(public, true, "3000")
		d.clientErr = "not configured in this test"
		rec := httptest.NewRecorder()
		d.place(rec, &gnap.Grant{Subject: &gnap.Person{Sub: "urn:uuid:a"}}, "")
		cookie := rec.Header().Get("set-cookie")
		if !strings.HasPrefix(cookie, sessionCookie+"=") || strings.Contains(cookie, "; Secure") != want {
			t.Fatalf("%s: %s", public, cookie)
		}
	}
}

// A 401 from the transmitter drops the receiver's cached grant, so the next Shared Signals call
// requests a new one (#53).
func TestA401DropsTheReceiversCachedGrant(t *testing.T) {
	d := newDemo("http://127.0.0.1:3000", true, "3000")
	d.ssfGrant = &gnap.Grant{AccessToken: "old"}
	d.dropReceiverGrant()
	if d.ssfGrant != nil {
		t.Fatal("the grant was kept")
	}
	d.dropReceiverGrant()
	if d.ssfGrant != nil {
		t.Fatal("the grant came back")
	}
}

// An event's address does not name a demo session whose address was not
// verified.
func TestConcurrencyRevocationByAnUnverifiedEmailLeavesTheSession(t *testing.T) {
	d := newDemo("", false, "3000")
	signedIn(d, "alice", "bob")
	d.mu.Lock()
	d.sessions["local-bob"].person.EmailVerified = false
	d.mu.Unlock()
	d.remember(revoked(map[string]string{"email": "bob@example.com"}))
	if !present(d, "bob") {
		t.Fatal("an unverified address signed bob out")
	}
}
