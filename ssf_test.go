// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type quietLog struct{}

func (quietLog) Info(string)  {}
func (quietLog) Warn(string)  {}
func (quietLog) Error(string) {}

func TestVerifiesASETAndRefusesAnotherKey(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := rsaJWK(private, "k1")
	good := signJWS(map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}, map[string]any{"a": 1}, private)
	verified, err := VerifyCompactJWS(good, []map[string]any{jwk})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := AsFloat(verified.Payload["a"]); !ok || got != 1 {
		t.Fatalf("%#v", verified.Payload)
	}
	badKey := signJWS(map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}, map[string]any{"a": 1}, other)
	if _, err := VerifyCompactJWS(badKey, []map[string]any{jwk}); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatal(err)
	}
	badKid := signJWS(map[string]any{"alg": "RS256", "kid": "nope"}, map[string]any{"a": 1}, private)
	if _, err := VerifyCompactJWS(badKid, []map[string]any{jwk}); err == nil || !strings.Contains(err.Error(), "kid nope") {
		t.Fatal(err)
	}
	none := signJWS(map[string]any{"alg": "none"}, map[string]any{"a": 1}, private)
	if _, err := VerifyCompactJWS(none, []map[string]any{jwk}); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatal(err)
	}
}

func TestReadsSubjectForms(t *testing.T) {
	if EventSessionRevoked != "https://schemas.openid.net/secevent/caep/event-type/session-revoked" {
		t.Fatal(EventSessionRevoked)
	}
	if EventCredentialCompromise != "https://schemas.openid.net/secevent/risc/event-type/credential-compromise" {
		t.Fatal(EventCredentialCompromise)
	}
	got := SubjectOf(map[string]any{
		"format":  "complex",
		"user":    map[string]any{"format": "iss_sub", "iss": "https://i", "sub": "urn:uuid:a"},
		"session": map[string]any{"format": "opaque", "id": "S1"},
	}, "https://i")
	want := map[string]string{"person": "urn:uuid:a", "idp_session": "S1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
	if len(SubjectOf(map[string]any{"format": "iss_sub", "iss": "https://other", "sub": "urn:uuid:a"}, "https://i")) != 0 {
		t.Fatal("issuer mismatch")
	}
	email := SubjectOf(map[string]any{"format": "email", "email": "A@x.com"}, "https://i")
	if !reflect.DeepEqual(email, map[string]string{"email": "A@x.com"}) {
		t.Fatalf("%#v", email)
	}
}

type txState struct {
	mu            sync.Mutex
	queue         []txItem
	acked         []string
	errs          map[string]map[string]string
	streams       int
	authorization string
	base          string

	// validToken is the one Authorization value taken; anything else is 401 (a token the
	// transmitter no longer takes). polls counts the poll requests, answered or refused.
	validToken string
	polls      int

	// subjects publishes Add Subject and Remove Subject; lastSubject is
	// what was last asked for each subject's sub or email.
	subjects    bool
	lastSubject map[string]string
}

type txItem struct {
	jti   string
	token string
}

func (s *txState) deliver(eventType string, subID map[string]any, extra map[string]any, key *rsa.PrivateKey) string {
	return s.deliverAt(time.Now().Unix(), eventType, subID, extra, key)
}

// deliverAt is deliver with the SET's iat given.
func (s *txState) deliverAt(iat int64, eventType string, subID map[string]any, extra map[string]any, key *rsa.PrivateKey) string {
	jti := randomJTI()
	body := map[string]any{"event_timestamp": 1}
	for k, v := range extra {
		body[k] = v
	}
	if key == nil {
		key = ssfKey
	}
	token := signJWS(map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}, map[string]any{
		"iss": s.base, "aud": "my-app", "jti": jti, "iat": iat, "sub_id": subID, "events": map[string]any{eventType: body},
	}, key)
	s.mu.Lock()
	s.queue = append(s.queue, txItem{jti, token})
	s.mu.Unlock()
	return jti
}

var ssfKey *rsa.PrivateKey
var ssfOther *rsa.PrivateKey
var ssfJWK map[string]any

func initSSFKeys(t *testing.T) {
	t.Helper()
	if ssfKey != nil {
		return
	}
	var err error
	ssfKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ssfOther, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ssfJWK = rsaJWK(ssfKey, "k1")
}

func randomJTI() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return B64URL(buf)
}

func startTransmitter(t *testing.T) *txState {
	t.Helper()
	initSSFKeys(t)
	state := &txState{errs: map[string]map[string]string{}, validToken: "GNAP app-token"}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		path := r.URL.Path
		state.mu.Lock()
		state.authorization = r.Header.Get("authorization")
		auth := state.authorization
		valid := state.validToken
		if strings.HasPrefix(path, "/ssf/poll/") {
			state.polls++
		}
		state.mu.Unlock()
		if auth != valid && path != "/.well-known/ssf-configuration" && !strings.HasPrefix(path, "/jwks") {
			writeJSON(w, 401, map[string]any{"error": "invalid_token"})
			return
		}
		switch {
		case path == "/.well-known/ssf-configuration" && r.Method == "GET":
			doc := map[string]any{
				"issuer": state.base, "jwks_uri": state.base + "/jwks",
				"configuration_endpoint":     state.base + "/ssf/stream",
				"verification_endpoint":      state.base + "/ssf/verify",
				"delivery_methods_supported": []string{pollMethod},
			}
			state.mu.Lock()
			if state.subjects {
				doc["add_subject_endpoint"] = state.base + "/ssf/add"
				doc["remove_subject_endpoint"] = state.base + "/ssf/remove"
			}
			state.mu.Unlock()
			writeJSON(w, 200, doc)
		case path == "/ssf/add" || path == "/ssf/remove":
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			subject, _ := body["subject"].(map[string]any)
			who := str(subject["sub"])
			if who == "" {
				who = str(subject["email"])
			}
			state.mu.Lock()
			if state.lastSubject == nil {
				state.lastSubject = map[string]string{}
			}
			state.lastSubject[who] = strings.TrimPrefix(path, "/ssf/")
			state.mu.Unlock()
			w.WriteHeader(204)
		case path == "/jwks":
			writeJSON(w, 200, map[string]any{"keys": []any{ssfJWK}})
		case path == "/ssf/stream" && r.Method == "GET":
			writeJSON(w, 200, []any{})
		case path == "/ssf/stream" && r.Method == "POST":
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			state.mu.Lock()
			state.streams++
			id := state.streams
			state.mu.Unlock()
			delivery, _ := body["delivery"].(map[string]any)
			stream := map[string]any{
				"stream_id": "s" + itoa(id), "iss": state.base, "aud": "my-app",
				"delivery":         map[string]any{"method": delivery["method"], "endpoint_url": state.base + "/ssf/poll/s" + itoa(id)},
				"events_requested": body["events_requested"],
				"events_delivered": body["events_requested"],
			}
			writeJSON(w, 201, stream)
		case path == "/ssf/verify":
			w.WriteHeader(204)
		case strings.HasPrefix(path, "/ssf/poll/"):
			var body struct {
				Ack     []string                     `json:"ack"`
				SetErrs map[string]map[string]string `json:"setErrs"`
			}
			_ = json.Unmarshal(raw, &body)
			state.mu.Lock()
			for _, jti := range body.Ack {
				state.acked = append(state.acked, jti)
				state.drop(jti)
			}
			for jti, errDoc := range body.SetErrs {
				state.errs[jti] = errDoc
				state.drop(jti)
			}
			payload := state.setsJSON()
			state.mu.Unlock()
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(payload))
		default:
			writeJSON(w, 404, map[string]any{"error": "not_found"})
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	state.base = "http://" + ln.Addr().String()
	server := &http.Server{Handler: mux}
	go server.Serve(ln)
	t.Cleanup(func() { _ = server.Close() })
	return state
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func (s *txState) drop(jti string) {
	var next []txItem
	for _, item := range s.queue {
		if item.jti != jti {
			next = append(next, item)
		}
	}
	s.queue = next
}

func (s *txState) setsJSON() string {
	var b strings.Builder
	b.WriteString(`{"sets":{`)
	for i, item := range s.queue {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(item.jti)
		val, _ := json.Marshal(item.token)
		b.Write(key)
		b.WriteByte(':')
		b.Write(val)
	}
	b.WriteString(`},"moreAvailable":false}`)
	return b.String()
}

func TestPollsWithTheGNAPTokenAndAcknowledges(t *testing.T) {
	state := startTransmitter(t)
	var ended [][]string
	var seen []*SignalEvent
	var signed []SSFRequest
	var mu sync.Mutex
	receiver, err := NewSignalsReceiver(state.base, func(ids []string, event *SignalEvent) {
		ended = append(ended, append([]string{}, ids...))
	}, ReceiverOpt{
		Headers: func(request SSFRequest) map[string]string {
			mu.Lock()
			signed = append(signed, request)
			mu.Unlock()
			return map[string]string{"authorization": "GNAP app-token"}
		},
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.On("*", func(event *SignalEvent) {
		seen = append(seen, event)
	})
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	state.mu.Lock()
	created := state.streams
	auth := state.authorization
	state.mu.Unlock()
	if created != 1 || auth != "GNAP app-token" || str(receiver.Stream()["stream_id"]) != "s1" {
		t.Fatalf("created %d auth %s stream %#v", created, auth, receiver.Stream())
	}
	mu.Lock()
	var createBody string
	for _, request := range signed {
		if request.Method == "POST" && strings.HasSuffix(request.URL, "/ssf/stream") {
			createBody = request.Body
		}
	}
	mu.Unlock()
	if !strings.Contains(createBody, `"delivery"`) {
		t.Fatal(createBody)
	}
	receiver.Track(TrackedSession{LocalID: "L-a1", Person: "urn:uuid:alice", Email: "alice@example.com", IDPSession: "IDP-A1"})
	receiver.Track(TrackedSession{LocalID: "L-a2", Person: "urn:uuid:alice", Email: "alice@example.com", IDPSession: "IDP-A2"})
	receiver.Track(TrackedSession{LocalID: "L-b1", Person: "urn:uuid:bob", Email: "bob@example.com", IDPSession: "IDP-B1"})
	revoked := state.deliver(EventSessionRevoked, map[string]any{
		"format":  "complex",
		"user":    map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"},
		"session": map[string]any{"format": "opaque", "id": "IDP-A1"},
	}, nil, ssfKey)
	state.deliver(EventCredentialChange, map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:bob"}, map[string]any{"credential_type": "password"}, ssfKey)
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 1 || len(ended[0]) != 1 || ended[0][0] != "L-a1" || len(seen) != 2 || !seen[0].Ended || seen[1].Type != EventCredentialChange || seen[1].Ended {
		t.Fatalf("ended %#v seen %d", ended, len(seen))
	}
	mu.Lock()
	var poll SSFRequest
	for _, request := range signed {
		if strings.Contains(request.URL, "/ssf/poll/") {
			poll = request
			break
		}
	}
	mu.Unlock()
	if poll.Method != "POST" || !strings.Contains(poll.Body, "maxEvents") {
		t.Fatalf("%#v", poll)
	}
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	state.mu.Lock()
	acked := append([]string{}, state.acked...)
	state.mu.Unlock()
	if len(acked) == 0 || acked[0] != revoked {
		t.Fatalf("acked %#v revoked %s", acked, revoked)
	}
	rest := []string{revoked}
	for _, item := range acked {
		if item != revoked {
			rest = append(rest, item)
		}
	}
	if !reflect.DeepEqual(acked, rest) {
		t.Fatalf("acked %#v", acked)
	}
	bad := state.deliver(EventAccountDisabled, map[string]any{"format": "email", "email": "alice@example.com"}, nil, ssfOther)
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	state.mu.Lock()
	errDoc := state.errs[bad]
	state.mu.Unlock()
	if errDoc["err"] != "invalid_key" {
		t.Fatalf("%#v", errDoc)
	}
	if err := receiver.Verify("abc"); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
}

// Keep crypto imported for the RSA signer used by signJWS in this file's tests.
var _ = crypto.SHA256

// grantCache is the application's own grant as a GNAP demo caches it: one token until the
// OnUnauthorized hook drops it, then a new one (#53).
type grantCache struct {
	mu      sync.Mutex
	current string
	issued  int
}

func (g *grantCache) headers(SSFRequest) map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current == "" {
		g.issued++
		g.current = "GNAP grant-" + itoa(g.issued)
	}
	return map[string]string{"authorization": g.current}
}

func TestA401GoesToOnUnauthorizedAndThePollSucceedsWithANewGrant(t *testing.T) {
	state := startTransmitter(t)
	state.mu.Lock()
	state.validToken = "GNAP grant-1"
	state.mu.Unlock()
	cache := &grantCache{}
	var told []SSFRequest
	var ended [][]string
	var mu sync.Mutex
	receiver, err := NewSignalsReceiver(state.base, func(ids []string, event *SignalEvent) {
		mu.Lock()
		ended = append(ended, append([]string{}, ids...))
		mu.Unlock()
	}, ReceiverOpt{
		Headers: cache.headers,
		OnUnauthorized: func(request SSFRequest) {
			mu.Lock()
			told = append(told, request)
			mu.Unlock()
			cache.mu.Lock()
			cache.current = ""
			cache.mu.Unlock()
		},
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetAddSubjects(false)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	receiver.Track(TrackedSession{LocalID: "L-a1", Person: "urn:uuid:alice", IDPSession: "IDP-A1"})
	if cache.issued != 1 || len(told) != 0 {
		t.Fatalf("issued %d told %#v", cache.issued, told)
	}
	// The transmitter stops taking grant-1 (its grant was finalized) and takes only a new one.
	state.mu.Lock()
	state.validToken = "GNAP grant-2"
	before := state.polls
	state.mu.Unlock()
	state.deliver(EventSessionRevoked, map[string]any{
		"format":  "complex",
		"user":    map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"},
		"session": map[string]any{"format": "opaque", "id": "IDP-A1"},
	}, nil, ssfKey)
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 1 || told[0].Method != "POST" || !strings.Contains(told[0].URL, "/ssf/poll/") {
		t.Fatalf("told %#v", told)
	}
	state.mu.Lock()
	polls, auth := state.polls-before, state.authorization
	state.mu.Unlock()
	if cache.issued != 2 || polls != 2 || auth != "GNAP grant-2" {
		t.Fatalf("issued %d polls %d auth %s", cache.issued, polls, auth)
	}
	if len(ended) != 1 || len(ended[0]) != 1 || ended[0][0] != "L-a1" {
		t.Fatalf("ended %#v", ended)
	}
}

func TestWithoutOnUnauthorizedA401IsAFailedPoll(t *testing.T) {
	state := startTransmitter(t)
	receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {}, ReceiverOpt{
		Headers:        func(SSFRequest) map[string]string { return map[string]string{"authorization": "GNAP app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.SetAddSubjects(false)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	state.mu.Lock()
	state.validToken = "GNAP another"
	state.mu.Unlock()
	if _, err := receiver.PollOnce(); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err %v", err)
	}
}

// The library's own removals run before the application's callback, which
// finds the sessions already gone; a callback that throws is logged, the
// sessions stay removed, and the SET is acknowledged.
func TestEndSessionsRemovesBeforeTheCallbackAndSurvivesAPanic(t *testing.T) {
	state := startTransmitter(t)
	var receiver *SignalsReceiver
	var stillTracked []bool
	receiver, err := NewSignalsReceiver(state.base, func(ids []string, _ *SignalEvent) {
		for _, id := range ids {
			receiver.mu.Lock()
			_, held := receiver.index.get(id)
			receiver.mu.Unlock()
			stillTracked = append(stillTracked, held)
		}
		panic("the application's callback failed")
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
	receiver.Stop()
	receiver.Track(TrackedSession{LocalID: "L-a1", Person: "urn:uuid:alice", IDPSession: "IDP-A1"})
	receiver.Track(TrackedSession{LocalID: "L-a2", Person: "urn:uuid:alice", IDPSession: "IDP-A2"})
	jti := state.deliver(EventAccountDisabled, map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"}, nil, ssfKey)
	for i := 0; i < 2; i++ {
		if _, err := receiver.PollOnce(); err != nil {
			t.Fatal(err)
		}
	}
	if len(stillTracked) != 2 || stillTracked[0] || stillTracked[1] {
		t.Fatalf("the callback ran before the removals: %v", stillTracked)
	}
	for _, id := range []string{"L-a1", "L-a2"} {
		receiver.mu.Lock()
		_, held := receiver.index.get(id)
		receiver.mu.Unlock()
		if held {
			t.Fatalf("%s is still tracked after the callback threw", id)
		}
	}
	state.mu.Lock()
	acked := append([]string{}, state.acked...)
	state.mu.Unlock()
	found := false
	for _, one := range acked {
		found = found || one == jti
	}
	if !found {
		t.Fatal("the SET was not acknowledged after the callback threw")
	}
}

// A delivered SET ends only the sessions created by its iat and a minute:
// with iat ten minutes ago, the session tracked before it ends and the one
// tracked now does not. Tracking the same session again keeps CreatedAt.
func TestDeliveredEventEndsOnlySessionsCreatedBeforeIt(t *testing.T) {
	state := startTransmitter(t)
	var mu sync.Mutex
	var ended []string
	receiver, err := NewSignalsReceiver(state.base, func(ids []string, _ *SignalEvent) {
		mu.Lock()
		ended = append(ended, ids...)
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
	receiver.Stop()
	earlier := float64(time.Now().Add(-20 * time.Minute).UnixMilli())
	receiver.Track(TrackedSession{LocalID: "L-old", Person: "urn:uuid:alice", CreatedAt: earlier})
	receiver.Track(TrackedSession{LocalID: "L-new", Person: "urn:uuid:alice"})
	receiver.Track(TrackedSession{LocalID: "L-old", Person: "urn:uuid:alice"})
	if kept, ok := receiver.index.get("L-old"); !ok || kept.CreatedAt != earlier {
		t.Fatalf("tracking again changed CreatedAt: %v %v", ok, kept.CreatedAt)
	}
	state.deliverAt(time.Now().Add(-10*time.Minute).Unix(), EventAccountDisabled,
		map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"}, nil, ssfKey)
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(ended, ",") != "L-old" {
		t.Fatalf("ended %v, want only L-old", ended)
	}
	if _, ok := receiver.index.get("L-new"); !ok {
		t.Fatal("the session created after the event is no longer tracked")
	}
}

// Between finding an event's sessions and removing them, a session tracked
// again after the cut-off is kept, and one untracked is not reported; with
// nothing ended the callback is not called and the event is not Ended.
func TestEndSessionsChecksAgainUnderTheLock(t *testing.T) {
	state := startTransmitter(t)
	var mu sync.Mutex
	calls := 0
	receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {
		mu.Lock()
		calls++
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
	receiver.Stop()
	var seen []*SignalEvent
	receiver.On("*", func(event *SignalEvent) { seen = append(seen, event) })
	earlier := float64(time.Now().Add(-20 * time.Minute).UnixMilli())
	receiver.Track(TrackedSession{LocalID: "L-a", Person: "urn:uuid:alice", CreatedAt: earlier})
	receiver.Track(TrackedSession{LocalID: "L-b", Person: "urn:uuid:alice", CreatedAt: earlier})
	receiver.beforeEndHook = func() {
		receiver.Track(TrackedSession{LocalID: "L-a", Person: "urn:uuid:alice", CreatedAt: float64(time.Now().UnixMilli())})
		receiver.Untrack("L-b")
	}
	state.deliverAt(time.Now().Add(-10*time.Minute).Unix(), EventAccountDisabled,
		map[string]any{"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:alice"}, nil, ssfKey)
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 || len(seen) != 1 || seen[0].Ended || len(seen[0].Sessions) != 0 {
		t.Fatalf("calls %d, seen %d, event %+v", calls, len(seen), seen)
	}
	if _, ok := receiver.index.get("L-a"); !ok {
		t.Fatal("the session tracked again after the cut-off was ended")
	}
}
