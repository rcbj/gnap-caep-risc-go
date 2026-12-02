// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package gnap

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbj/iya-pep-go"
)

const readOnlyPolicy = `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/><Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue><AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule></Policy>`

func testPerson(sub string, uid *string, preferred string, claims map[string]any) *Person {
	return &Person{
		Sub: sub, Claims: claims, AssertionVerified: true, Iss: "https://idp.example",
		Uid: uid, PreferredUsername: preferred,
	}
}

func TestThePDPURLIsTheGrantEndpointsRealm(t *testing.T) {
	if got := DefaultPDPURL("https://sts.example/realm/acme/gnap"); got != "https://sts.example/realm/acme" {
		t.Fatal(got)
	}
	if got := DefaultPDPURL("https://sts.example/realm/acme/as/gnap"); got != "https://sts.example/realm/acme" {
		t.Fatal(got)
	}
	if got := DefaultPDPURL("https://sts.example/gnap"); got != "https://sts.example" {
		t.Fatal(got)
	}
	if got := DefaultPDPURL("https://sts.example:8443/realm/acme/gnap/"); got != "https://sts.example:8443/realm/acme" {
		t.Fatal(got)
	}
	if got := DefaultPDPURL("http://127.0.0.1:9/realm/r/gnap"); got != "http://127.0.0.1:9/realm/r" {
		t.Fatal(got)
	}
	if got := DefaultPDPURL("not a url"); got != "" {
		t.Fatal(got)
	}
	if DefaultPDPURL("https://idp.example/realm/acme/gnap") == "https://idp.example" {
		t.Fatal("the realm was dropped")
	}
}

func TestSubjectIDPrefersAccountThenUsernameThenPreferredThenSub(t *testing.T) {
	ada := "ada"
	empty := ""
	if got := SubjectID(testPerson("pairwise", &ada, "Ada", map[string]any{"username": "from-token"})); got != "ada" {
		t.Fatal(got)
	}
	if got := SubjectID(testPerson("pairwise", nil, "Ada", map[string]any{"username": "from-token"})); got != "from-token" {
		t.Fatal(got)
	}
	if got := SubjectID(testPerson("pairwise", &empty, "Ada", map[string]any{"username": ""})); got != "Ada" {
		t.Fatal(got)
	}
	if got := SubjectID(testPerson("pairwise", nil, "Ada", map[string]any{})); got != "Ada" {
		t.Fatal(got)
	}
	if got := SubjectID(testPerson("pairwise", nil, "", map[string]any{})); got != "pairwise" {
		t.Fatal(got)
	}
	if got := SubjectID(testPerson("", nil, "", map[string]any{})); got != "" {
		t.Fatal(got)
	}
	withACR := testPerson("sub", &ada, "", map[string]any{"acr": "urn:example:loa2", "username": "from-token"})
	if got := SubjectID(withACR); got != "ada" {
		t.Fatal(got)
	}
	filled := &Person{Sub: "sub", Acr: "loa", Amr: []string{"pwd"}}
	subject := mustSubject(t, filled)
	if subject.ID != "sub" {
		t.Fatal(subject.ID)
	}
	acr, ok := subject.Properties.Get("acr")
	if !ok || !acr.IsText() || acr.Str != "loa" {
		t.Fatalf("acr %#v", acr)
	}
	amr, ok := subject.Properties.Get("amr")
	if !ok || !amr.IsArray() || len(amr.Arr) != 1 || !amr.Arr[0].IsText() || amr.Arr[0].Str != "pwd" {
		t.Fatalf("amr %#v", amr)
	}
	kept := mustSubject(t, testPerson("sub", &ada, "", map[string]any{"acr": "from-claim"}))
	if kept.ID != "ada" {
		t.Fatal(kept.ID)
	}
	claim, ok := kept.Properties.Get("acr")
	if !ok || claim.Str != "from-claim" {
		t.Fatal(claim.Str)
	}
}

func pepSection(privateKey, assertionKey string, mode any, extra map[string]any) map[string]any {
	section := map[string]any{
		"name": "pep-test", "assertionKey": assertionKey, "pdpUrl": "https://sts.example",
	}
	if mode != nil {
		section["mode"] = mode
	}
	for key, value := range extra {
		section[key] = value
	}
	return map[string]any{
		"grantEndpoint": "https://sts.example/realm/acme/gnap",
		"application":   "app",
		"privateKey":    privateKey,
		"keyProof":      "httpsig",
		"pep":           section,
	}
}

func TestTheAssertionKeyMustNotBeTheClientKey(t *testing.T) {
	clientKey, err := CreateSelfSignedKeyPair("app", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := CreateSelfSignedKeyPair("pep", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	same := filepath.Join(dir, "same.pem")
	different := filepath.Join(dir, "pep.pem")
	if err := os.WriteFile(same, []byte(clientKey.PrivateKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(different, []byte(other.PrivateKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Resolve(pepSection(clientKey.PrivateKeyPEM, same, "central", nil), dir)
	ge, ok := err.(*Error)
	if !ok || ge.Code != "config" || err.Error() != SameKeyMessage {
		t.Fatalf("%v", err)
	}
	resolved, err := Resolve(pepSection(clientKey.PrivateKeyPEM, different, "central", nil), dir)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Pep() == nil || WantsEvents(resolved.Pep()) {
		t.Fatal("central without a cache wants no events")
	}
	cached, err := Resolve(pepSection(clientKey.PrivateKeyPEM, different, "central", map[string]any{"permitCacheMs": 1000}), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !WantsEvents(cached.Pep()) {
		t.Fatal("a permit cache wants events")
	}
	local, err := Resolve(pepSection(clientKey.PrivateKeyPEM, different, nil, nil), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !WantsEvents(local.Pep()) {
		t.Fatal("local wants events")
	}
	view := StatusView(local.Pep())
	if view["mode"] != "local" {
		t.Fatalf("%#v", view)
	}
	ada := "ada"
	subject := mustSubject(t, testPerson("sub", &ada, "", map[string]any{"acr": "urn:example:loa2", "username": "from-token"}))
	if subject.ID != "ada" {
		t.Fatal(subject.ID)
	}
	resolved.Pep().Stop()
	cached.Pep().Stop()
	local.Pep().Stop()
}

func grantFor(person *Person, expiresAt *float64, continuation *Continuation) *Grant {
	return &Grant{AccessToken: "token", Access: []any{"ssf.read"}, ExpiresAt: expiresAt, Subject: person, Continuation: continuation}
}

func TestDecideGrantDeniesAnEndedGrantWithoutAsking(t *testing.T) {
	clientKey, err := CreateSelfSignedKeyPair("app", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Resolve(map[string]any{
		"grantEndpoint": "https://idp.example/gnap",
		"application":   "app",
		"privateKey":    clientKey.PrivateKeyPEM,
		"keyProof":      "httpsig",
	}, ".")
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	access := MakeAccess("read", "order", "42")
	ada := "ada"
	person := testPerson("sub", &ada, "", map[string]any{"acr": "1"})
	openAt := float64(time.Now().UnixMilli() + 120000)
	open := grantFor(person, &openAt, nil)
	none := client.DecideGrant(open, access)
	if none.HTTPStatus() != 403 || none.Why() != "no pep section is configured" {
		t.Fatalf("%s %d", none.Why(), none.HTTPStatus())
	}
	missing := client.DecideGrant(grantFor(nil, &openAt, nil), access)
	if missing.HTTPStatus() != 403 || missing.Why() != "the grant names no subject" {
		t.Fatal(missing.Why())
	}
	expiredAt := 1.0
	if why := client.DecideGrant(grantFor(person, &expiredAt, nil), access).Why(); why != "the grant's access token has expired" {
		t.Fatal(why)
	}
	revoked := grantFor(person, &openAt, &Continuation{URI: "https://idp.example/continue/1", AccessToken: "token"})
	client.RememberRevoked(revoked.Continuation.URI)
	denied := client.DecideGrant(revoked, access)
	if denied.Why() != "the grant was revoked" || denied.HTTPStatus() != 403 {
		t.Fatal(denied.Why())
	}
	for index := 0; index < 10000; index++ {
		client.RememberRevoked("https://idp.example/continue/" + itoa(index))
	}
	client.RememberRevoked("https://idp.example/continue/last")
	oldest := grantFor(person, &openAt, &Continuation{URI: "https://idp.example/continue/0", AccessToken: "token"})
	newest := grantFor(person, &openAt, &Continuation{URI: "https://idp.example/continue/last", AccessToken: "token"})
	if why := client.DecideGrant(oldest, access).Why(); why != "no pep section is configured" {
		t.Fatal(why)
	}
	if why := client.DecideGrant(newest, access).Why(); why != "the grant was revoked" {
		t.Fatal(why)
	}
}

func TestLocalModeFailsClosedThenDecidesInProcess(t *testing.T) {
	var policiesUp atomic.Bool
	var evaluations atomic.Int64
	var policyPulls atomic.Int64
	catalogue := map[string]any{
		"syncToken": "c1",
		"rows":      []any{map[string]any{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}},
		"settings":  map[string]any{"obligationsProfile": false},
	}
	policies := map[string]any{
		"syncToken": "p1",
		"policies": []any{map[string]any{
			"policyId": "orders", "kind": "Policy", "version": "1.0", "isRoot": true, "document": readOnlyPolicy,
		}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		path := r.URL.Path
		if r.Method == http.MethodPost && path == "/oauth2/token" {
			writeJSON(w, 200, map[string]any{"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") {
			writeJSON(w, 401, map[string]any{"error": "invalid_token"})
			return
		}
		switch {
		case r.Method == http.MethodPost && path == "/xacml/pep/register":
			writeJSON(w, 201, map[string]any{"registered": true})
		case r.Method == http.MethodPost && path == "/xacml/pep/heartbeat":
			writeJSON(w, 200, map[string]any{"acknowledged": true, "current": true})
		case r.Method == http.MethodGet && path == "/xacml/pep/authzen-catalogue":
			writeJSON(w, 200, catalogue)
		case path == "/xacml/pep/policies":
			policyPulls.Add(1)
			if r.Method != http.MethodGet || !policiesUp.Load() {
				writeJSON(w, 503, map[string]any{"error": "server_error", "error_description": "not now"})
				return
			}
			writeJSON(w, 200, policies)
		case r.Method == http.MethodPost && path == "/admin-api/pep-audit":
			writeJSON(w, 200, map[string]any{"acknowledged": 0})
		case r.Method == http.MethodPost && path == "/access/v1/evaluation":
			evaluations.Add(1)
			writeJSON(w, 200, map[string]any{"decision": true})
		default:
			writeJSON(w, 404, map[string]any{"error": "not_found"})
		}
	})
	server := serveLocal(t, mux)
	defer server.Close()
	base := "http://" + server.Addr
	clientKey, err := CreateSelfSignedKeyPair("app", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pepKey, err := CreateSelfSignedKeyPair("pep", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "pep-key.pem")
	if err := os.WriteFile(keyPath, []byte(pepKey.PrivateKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Resolve(map[string]any{
		"grantEndpoint": "https://idp.example/gnap",
		"application":   "app",
		"privateKey":    clientKey.PrivateKeyPEM,
		"keyProof":      "httpsig",
		"pep": map[string]any{
			"name": "pep-test", "mode": "local", "assertionKey": keyPath,
			"pdpUrl": base, "pollIntervalMs": 1000, "signals": false,
		},
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Pep().Stop()
	ada := "alice"
	who := testPerson("0b6e-pairwise", &ada, "alice.token", map[string]any{
		"acr": "urn:example:mfa", "amr": []any{"pwd", "otp"}, "auth_time": 1700000000,
	})
	closed := client.Decide(who, MakeAccess("read", "order", "42"))
	if !strings.EqualFold(string(closed.Kind()), "unavailable") || closed.HTTPStatus() != 403 {
		t.Fatalf("%s %d %s", closed.Kind(), closed.HTTPStatus(), closed.Why())
	}
	policiesUp.Store(true)
	deadline := time.Now().Add(12 * time.Second)
	held := false
	for time.Now().Before(deadline) {
		if StatusView(client.Pep())["holdsPolicy"] == true {
			held = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !held {
		t.Fatalf("the poll did not pull a policy: %v", StatusView(client.Pep())["lastError"])
	}
	permit := client.Decide(who, MakeAccess("read", "order", "42"))
	if !permit.IsPermit() || permit.HTTPStatus() != 200 {
		t.Fatalf("%s %s", permit.Kind(), permit.Why())
	}
	denied := client.Decide(who, MakeAccess("write", "order", "42"))
	if !strings.EqualFold(string(denied.Kind()), "deny") || denied.HTTPStatus() != 403 {
		t.Fatalf("%s %d", denied.Kind(), denied.HTTPStatus())
	}
	if evaluations.Load() != 0 {
		t.Fatal(evaluations.Load())
	}
	if policyPulls.Load() < 2 {
		t.Fatal(policyPulls.Load())
	}
}

type fakePolicy struct {
	mu      sync.Mutex
	cfg     *pep.PepConfig
	streams []string
	syncs   []string
}

func (f *fakePolicy) Config() *pep.PepConfig { return f.cfg }

func (f *fakePolicy) SetEventStream(state *pep.EventStream) {
	name := "none"
	if state != nil {
		name = state.AsString()
	}
	f.mu.Lock()
	f.streams = append(f.streams, name)
	f.mu.Unlock()
}

func (f *fakePolicy) OnPolicyEvent(node pep.Node) bool {
	f.mu.Lock()
	f.syncs = append(f.syncs, pep.TextField(node, "sync"))
	f.mu.Unlock()
	return true
}

func (f *fakePolicy) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string{}, f.streams...)
	return out
}

func (f *fakePolicy) events() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.syncs...)
}

type pepTx struct {
	mu       sync.Mutex
	queue    map[string]string
	streams  []map[string]any
	created  int
	adds     []map[string]any
	removes  []map[string]any
	patches  []map[string]any
	pollFail int
	base     string
}

func startPepTx(t *testing.T) (*http.Server, *pepTx) {
	t.Helper()
	initSSFKeys(t)
	state := &pepTx{queue: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		path := r.URL.Path
		var body map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		switch {
		case path == "/.well-known/ssf-configuration" && r.Method == http.MethodGet:
			writeJSON(w, 200, map[string]any{
				"issuer": state.base, "jwks_uri": state.base + "/jwks",
				"configuration_endpoint":     state.base + "/ssf/stream",
				"verification_endpoint":      state.base + "/ssf/verify",
				"add_subject_endpoint":       state.base + "/ssf/add",
				"remove_subject_endpoint":    state.base + "/ssf/remove",
				"delivery_methods_supported": []string{pollMethod},
			})
		case path == "/jwks" && r.Method == http.MethodGet:
			writeJSON(w, 200, map[string]any{"keys": []any{ssfJWK}})
		case path == "/ssf/stream" && r.Method == http.MethodGet:
			writeJSON(w, 200, state.streams)
		case path == "/ssf/stream" && r.Method == http.MethodPost:
			state.created++
			delivery, _ := body["delivery"].(map[string]any)
			stream := map[string]any{
				"stream_id": "s" + itoa(state.created), "iss": state.base, "aud": "my-app",
				"delivery": map[string]any{
					"method": delivery["method"], "endpoint_url": state.base + "/ssf/poll/s" + itoa(state.created),
				},
				"events_requested": body["events_requested"],
				"events_delivered": body["events_requested"],
			}
			state.streams = append(state.streams, stream)
			writeJSON(w, 201, stream)
		case path == "/ssf/stream" && r.Method == http.MethodPatch:
			copied := map[string]any{}
			for key, value := range body {
				copied[key] = value
			}
			state.patches = append(state.patches, copied)
			var updated map[string]any
			for _, stream := range state.streams {
				if str(stream["stream_id"]) == str(body["stream_id"]) {
					stream["events_requested"] = body["events_requested"]
					stream["events_delivered"] = body["events_requested"]
					updated = stream
				}
			}
			if updated == nil {
				updated = map[string]any{}
			}
			writeJSON(w, 200, updated)
		case path == "/ssf/add" && r.Method == http.MethodPost:
			state.adds = append(state.adds, body)
			w.WriteHeader(http.StatusNoContent)
		case path == "/ssf/remove" && r.Method == http.MethodPost:
			state.removes = append(state.removes, body)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(path, "/ssf/poll/") && r.Method == http.MethodPost:
			if state.pollFail > 0 {
				state.pollFail--
				writeJSON(w, 500, map[string]any{"error": "down"})
				return
			}
			writeJSON(w, 200, map[string]any{"sets": state.queue, "moreAvailable": false})
		default:
			writeJSON(w, 404, map[string]any{"error": "not_found"})
		}
	})
	server := serveLocal(t, mux)
	state.base = "http://" + server.Addr
	return server, state
}

func serveLocal(t *testing.T, handler http.Handler) *http.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(ln) }()
	server.Addr = ln.Addr().String()
	return server
}

func newPepReceiver(t *testing.T, state *pepTx, guard policyGuard) *SignalsReceiver {
	t.Helper()
	receiver, err := NewSignalsReceiver(state.base, func([]string, *SignalEvent) {}, ReceiverOpt{
		PollIntervalMs: 60000,
		Description:    "pep test",
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.UsePep(guard)
	return receiver
}

func TestTheReceiverAsksForThePolicyEventAndNamesTheApplication(t *testing.T) {
	server, state := startPepTx(t)
	defer server.Close()
	guard := &fakePolicy{cfg: &pep.PepConfig{Mode: pep.ModeLocal, Application: "demo-app"}}
	receiver := newPepReceiver(t, state, guard)
	receiver.Track(TrackedSession{LocalID: "local-1", Person: "urn:uuid:ada", Email: "ada@example.com", IDPSession: "sid-1"})
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	state.mu.Lock()
	created := state.streams[len(state.streams)-1]
	requested := plainStrings(created["events_requested"])
	adds := append([]map[string]any{}, state.adds...)
	state.mu.Unlock()
	if !containsString(requested, pep.PoliciesChangedEvent) {
		t.Fatalf("%#v", requested)
	}
	if len(adds) == 0 {
		t.Fatal("the application was not added")
	}
	first, _ := adds[0]["subject"].(map[string]any)
	if str(first["format"]) != "opaque" || str(first["id"]) != "demo-app" || adds[0]["verified"] != true {
		t.Fatalf("%#v", adds[0])
	}
	foundPerson := false
	for _, item := range adds[1:] {
		subject, _ := item["subject"].(map[string]any)
		if str(subject["format"]) == "iss_sub" && str(subject["iss"]) == state.base && str(subject["sub"]) == "urn:uuid:ada" {
			foundPerson = true
		}
	}
	if !foundPerson {
		t.Fatalf("%#v", adds)
	}
	if names := guard.names(); len(names) == 0 || names[0] != "requested" {
		t.Fatal(names)
	}
	jti := randomJTI()
	token := signJWS(map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}, map[string]any{
		"iss": state.base, "aud": "my-app", "jti": jti, "iat": 1,
		"events": map[string]any{pep.PoliciesChangedEvent: map[string]any{"sync": "p2"}},
	}, ssfKey)
	state.mu.Lock()
	state.queue[jti] = token
	state.mu.Unlock()
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if events := guard.events(); len(events) != 1 || events[0] != "p2" {
		t.Fatal(events)
	}
	receiver.Untrack("local-1")
	state.mu.Lock()
	removes := append([]map[string]any{}, state.removes...)
	state.mu.Unlock()
	removedPerson := false
	for _, item := range removes {
		subject, _ := item["subject"].(map[string]any)
		if str(subject["format"]) == "iss_sub" {
			removedPerson = true
		}
		if str(subject["format"]) == "opaque" {
			t.Fatal("the application was removed")
		}
	}
	if !removedPerson {
		t.Fatalf("%#v", removes)
	}
}

func TestAReusedStreamGetsThePolicyEventAdded(t *testing.T) {
	server, state := startPepTx(t)
	defer server.Close()
	state.mu.Lock()
	state.streams = append(state.streams, map[string]any{
		"stream_id": "old", "iss": state.base, "aud": "my-app",
		"delivery":         map[string]any{"method": pollMethod, "endpoint_url": state.base + "/ssf/poll/old"},
		"events_requested": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
		"events_delivered": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
	})
	state.mu.Unlock()
	guard := &fakePolicy{cfg: &pep.PepConfig{Mode: pep.ModeLocal, Application: "demo-app"}}
	receiver := newPepReceiver(t, state, guard)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	state.mu.Lock()
	patches := append([]map[string]any{}, state.patches...)
	created := state.created
	state.mu.Unlock()
	if len(patches) == 0 {
		t.Fatal("the reused stream was not updated")
	}
	if !containsString(plainStrings(patches[0]["events_requested"]), pep.PoliciesChangedEvent) {
		t.Fatalf("%#v", patches[0])
	}
	if created != 0 {
		t.Fatal(created)
	}
}

func TestThePEPsStreamStateFollowsThePolls(t *testing.T) {
	server, state := startPepTx(t)
	defer server.Close()
	state.mu.Lock()
	state.pollFail = 1
	state.mu.Unlock()
	guard := &fakePolicy{cfg: &pep.PepConfig{Mode: pep.ModeLocal, Application: "demo-app"}}
	receiver := newPepReceiver(t, state, guard)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	names := guard.names()
	if !containsString(names, "requested") || names[len(names)-1] != "down" {
		t.Fatal(names)
	}
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	names = guard.names()
	if names[len(names)-1] != "requested" {
		t.Fatal(names)
	}
	receiver.Stop()
	names = guard.names()
	if names[len(names)-1] != "down" {
		t.Fatal(names)
	}
	server.Close()
}

func TestCentralWithoutACacheDoesNotAskForThePolicyEvent(t *testing.T) {
	server, state := startPepTx(t)
	defer server.Close()
	guard := &fakePolicy{cfg: &pep.PepConfig{Mode: pep.ModeCentral, Application: "demo-app"}}
	receiver := newPepReceiver(t, state, guard)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	state.mu.Lock()
	requested := plainStrings(state.streams[len(state.streams)-1]["events_requested"])
	adds := len(state.adds)
	state.mu.Unlock()
	if containsString(requested, pep.PoliciesChangedEvent) {
		t.Fatal(requested)
	}
	if adds != 0 {
		t.Fatal(adds)
	}
	if names := guard.names(); len(names) != 0 {
		t.Fatal(names)
	}
}

func mustSubject(t *testing.T, person *Person) pep.Subject {
	t.Helper()
	subject, err := SubjectFor(person)
	if err != nil {
		t.Fatal(err)
	}
	return subject
}

// pep_hook.go keeps the event type and the stream states as strings so that
// a build without the tag does not import the package; they must be its.
func TestHookConstantsAreThePackages(t *testing.T) {
	if policiesChangedEvent != pep.PoliciesChangedEvent {
		t.Fatal(policiesChangedEvent)
	}
	for mine, theirs := range map[string]pep.EventStream{
		pepStreamRequested: pep.EventStreamRequested,
		pepStreamExcluded:  pep.EventStreamExcluded,
		pepStreamDown:      pep.EventStreamDown,
	} {
		if mine != string(theirs) {
			t.Fatal(mine, theirs)
		}
	}
}

// A claim the PEP cannot send makes the decision Unavailable, never a
// Permit decided on a subject that lost its claims.
func TestAClaimThatCannotBeSentIsUnavailable(t *testing.T) {
	clientKey, err := CreateSelfSignedKeyPair("app", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := CreateSelfSignedKeyPair("pep", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "pep.pem")
	if err := os.WriteFile(keyPath, []byte(other.PrivateKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Resolve(pepSection(clientKey.PrivateKeyPEM, keyPath, "central", nil), dir)
	if err != nil {
		t.Fatal(err)
	}
	// Not started: Decide needs only the PEP, and the claims fail first.
	client := &Client{Config: cfg, embedded: cfg.embedded}
	if _, err := SubjectFor(testPerson("sub", nil, "", map[string]any{"bad": make(chan int)})); err == nil {
		t.Fatal("a claim encoding/json cannot write was taken")
	}
	decision := client.Decide(testPerson("sub", nil, "", map[string]any{"bad": make(chan int)}), MakeAccess("read", "order", "1"))
	if decision.Kind() != pep.KindUnavailable || !strings.Contains(decision.Why(), "cannot be sent") {
		t.Fatalf("%+v", decision)
	}
}
