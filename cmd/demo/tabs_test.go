// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rcbj/gnap-caep-risc-go"
)

func TestSignedInPageHasTheThreeTabs(t *testing.T) {
	demo := newDemo("", false, "3000")
	cookies := signedIn(demo, "alice")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("cookie", sessionCookie+"="+cookies["alice"])
	rec := httptest.NewRecorder()
	demo.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `role="tablist"`) || !strings.Contains(body, `role="tab"`) {
		t.Fatal(rec.Code, body)
	}
	for _, href := range []string{"/?tab=identity", "/?tab=events", "/?tab=pep"} {
		if !strings.Contains(body, href) {
			t.Fatal(body)
		}
	}
	if strings.Count(body, `aria-selected="true"`) != 1 || !strings.Contains(body, "Signed in as alice@example.com") {
		t.Fatal(body)
	}
	none := policyFragment(nil)
	if none != "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>" {
		t.Fatal(none)
	}
	panel := policyFragment(map[string]any{
		"Mode": "local", "Name": "pep", "Decisions": 3, "Allowed": 2, "Refused": 1, "PolicyCount": 1,
	})
	for _, id := range []string{`id="pep-decisions"`, `id="pep-cached-policy"`, `id="pep-the-pep"`, `id="pep-control-plane"`} {
		if !strings.Contains(panel, id) {
			t.Fatalf("missing %s in %s", id, panel)
		}
	}
	if !strings.Contains(panel, "<th>Decisions</th><td>3</td>") || !strings.Contains(panel, "<th>Allowed</th><td>2</td>") || !strings.Contains(panel, "<th>Denied</th><td>1</td>") {
		t.Fatal(panel)
	}
}

func TestVerifyRequiresASession(t *testing.T) {
	demo := newDemo("", false, "3000")
	req := httptest.NewRequest(http.MethodPost, "/signals/verify", nil)
	rec := httptest.NewRecorder()
	demo.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("location") != "/" {
		t.Fatal(rec.Code, rec.Header().Get("location"))
	}
}

func TestVerificationRowsAreTheSignal(t *testing.T) {
	demo := newDemo("", false, "3000")
	demo.liveEvents = []map[string]string{
		{"type": "https://schemas.openid.net/secevent/ssf/event-type/verification", "jti": "v"},
		{"type": "https://schemas.openid.net/secevent/caep/event-type/session-revoked", "jti": "s"},
	}
	body := demo.eventsPanel("sent")
	if strings.Count(body, `class="log-item"`) != 1 || !strings.Contains(body, "Ask for a verification event") {
		t.Fatal(body)
	}
	if strings.Contains(body, "verification event requested") {
		t.Fatal("the acknowledgement must not be the phrase the checker treats as the signal")
	}
}

func TestHistoricalSessionRevokedLeavesANewerSession(t *testing.T) {
	demo := newDemo("", false, "3000")
	signedIn(demo, "alice")
	demo.mu.Lock()
	record := demo.sessions["local-alice"]
	record.started = time.Now()
	demo.sessions["local-alice"] = record
	demo.mu.Unlock()
	iat := float64(time.Now().Add(-2 * time.Hour).Unix())
	demo.remember(&gnap.SignalEvent{
		Type:    gnap.EventSessionRevoked,
		Subject: map[string]string{"person": "urn:uuid:alice"},
		IAT:     &iat,
	})
	if !present(demo, "alice") {
		t.Fatal("a session-revoked from before this sign-in ended it")
	}
}

func TestFreshSessionRevokedEndsTheSession(t *testing.T) {
	demo := newDemo("", false, "3000")
	signedIn(demo, "alice")
	demo.mu.Lock()
	record := demo.sessions["local-alice"]
	record.started = time.Now().Add(-time.Minute)
	demo.sessions["local-alice"] = record
	demo.mu.Unlock()
	iat := float64(time.Now().Unix())
	demo.remember(&gnap.SignalEvent{
		Type:    gnap.EventSessionRevoked,
		Subject: map[string]string{"person": "urn:uuid:alice"},
		IAT:     &iat,
	})
	if present(demo, "alice") {
		t.Fatal("a current session-revoked left the session")
	}
}
