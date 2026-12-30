// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const pollMethod = "urn:ietf:rfc:8936"

var signatureRetry = regexp.MustCompile(`publishes no|signing key|does not verify`)

// Logger receives receiver progress. A nil logger prints.
type Logger interface {
	Info(string)
	Warn(string)
	Error(string)
}

type printLogger struct{}

func (printLogger) Info(message string)  { fmt.Println(message) }
func (printLogger) Warn(message string)  { fmt.Println(message) }
func (printLogger) Error(message string) { fmt.Println(message) }

// SSFRequest is one transmitter call. Body is set when the call has one.
type SSFRequest struct {
	Method string
	URL    string
	Body   string
}

// SignalEvent is one event from a Security Event Token.
type SignalEvent struct {
	Type     string
	Payload  any
	Subject  map[string]string
	JTI      string
	Sessions []string
	Ended    bool
	IAT      *float64
	Txn      string
}

// ReceiverOpt tunes one poll receiver.
type ReceiverOpt struct {
	TLS             TLSOpt
	Headers         func(SSFRequest) map[string]string
	EventsRequested []string
	EndOn           []string
	Description     string
	PollIntervalMs  int
	MaxEvents       int
	Log             Logger
	// OnUnauthorized is called when the transmitter answers a call 401: the credential Headers
	// supplied is unknown, revoked or expired (iya-sts says so for a GNAP token whose grant was
	// finalized, STS-GNAP-0541). The application drops what it cached for Headers (a GNAP
	// application its client-only grant); the receiver then asks Headers again and sends the same
	// call once more. Without it a 401 is a failed call, as before.
	OnUnauthorized func(SSFRequest)
}

type pollFlight struct {
	done chan struct{}
	more bool
	err  error
}

// SignalsReceiver polls one Shared Signals stream. Stop waits until the poll Start already had in flight has finished.
//
// Its transmitter configuration and stream are written by Start and read by
// every poll, Track, Untrack and Verify, always under mu.
type SignalsReceiver struct {
	stream      map[string]any
	transmitter string
	tls         TLSOpt
	headers     func(SSFRequest) map[string]string
	onUnauth    func(SSFRequest)
	events      []string
	endOn       []string
	// beforeEndHook runs between finding an event's sessions and removing
	// them. Only tests set it, and only before calling PollOnce, so it is
	// read without the lock.
	beforeEndHook func()
	description   string
	interval      int
	maxEvents     int
	log           Logger
	onEnd         func([]string, *SignalEvent)
	index         *memoryIndex
	config        map[string]any
	keys          []map[string]any
	keysAt        float64
	running       bool
	ack           []string
	errs          map[string]map[string]string
	handlers      map[string][]func(*SignalEvent)
	mu            sync.Mutex
	gate          sync.Mutex
	flight        *pollFlight
	stopCh        chan struct{}
	doneCh        chan struct{}
	stopOnce      sync.Once
	addSubjects   bool
	policy        pepEvents
	pepStream     string
	added         map[string]struct{}
	// personLocks holds one lock per person being tracked or untracked.
	personLocksMu sync.Mutex
	personLocks   map[string]*personLock
}

// NewSignalsReceiver builds a receiver. onEndSessions is required. The transmitter is an http(s) URL.
func NewSignalsReceiver(transmitter string, onEnd func([]string, *SignalEvent), opt ReceiverOpt) (*SignalsReceiver, error) {
	if onEnd == nil {
		return nil, fail("config", "onEndSessions is required")
	}
	if !strings.HasPrefix(transmitter, "https://") && !strings.HasPrefix(transmitter, "http://") {
		return nil, fail("config", "transmitter must be an http(s) URL")
	}
	events := opt.EventsRequested
	if events == nil {
		events = append([]string{}, DefaultEventsRequested...)
	}
	endOn := opt.EndOn
	if endOn == nil {
		endOn = append([]string{}, DefaultEndingEvents...)
	}
	interval := opt.PollIntervalMs
	if interval == 0 {
		interval = 5000
	}
	maxEvents := opt.MaxEvents
	if maxEvents == 0 {
		maxEvents = 50
	}
	logger := opt.Log
	if logger == nil {
		logger = printLogger{}
	}
	index := newMemoryIndex()
	index.warn = func(message string) { logger.Warn(message) }
	return &SignalsReceiver{
		transmitter: strings.TrimRight(transmitter, "/"),
		tls:         opt.TLS,
		headers:     opt.Headers,
		onUnauth:    opt.OnUnauthorized,
		events:      events,
		endOn:       endOn,
		description: opt.Description,
		interval:    interval,
		maxEvents:   maxEvents,
		log:         logger,
		onEnd:       onEnd,
		index:       index,
		errs:        map[string]map[string]string{},
		handlers:    map[string][]func(*SignalEvent){},
		addSubjects: true,
		added:       map[string]struct{}{},
	}, nil
}

// SetAddSubjects turns Add Subject and Remove Subject on or off. The default is on. Set it before Start.
func (r *SignalsReceiver) SetAddSubjects(add bool) {
	r.mu.Lock()
	r.addSubjects = add
	r.mu.Unlock()
}

// usePep attaches the embedded PEP whose policy events ride this stream
// (UsePep, pep.go, with the iyapep tag). A PEP that does not want events
// (not local, and no permit cache) is ignored.
func (r *SignalsReceiver) usePep(guard pepEvents) {
	if guard == nil || !guard.wantsEvents() {
		r.mu.Lock()
		r.policy = nil
		r.mu.Unlock()
		return
	}
	r.mu.Lock()
	r.policy = guard
	event := policiesChangedEvent
	found := false
	for _, one := range r.events {
		if one == event {
			found = true
			break
		}
	}
	if !found {
		next := append([]string{}, r.events...)
		r.events = append(next, event)
	}
	r.mu.Unlock()
	r.On(event, func(signal *SignalEvent) {
		defer func() {
			if recovered := recover(); recovered != nil {
				r.log.Error(fmt.Sprintf("ssf: the PEP refused a policy event: %v", recovered))
			}
		}()
		guard.onPolicyEvent(signal.Payload)
	})
}

// Track remembers a local session and, when Add Subject is on, names the person on the stream.
func (r *SignalsReceiver) Track(session TrackedSession) {
	unlock := r.lockPerson(session)
	r.mu.Lock()
	replaced, had := r.index.get(session.LocalID)
	if session.CreatedAt == 0 {
		// Tracking the same session again keeps when it began; anything
		// else is a new sign-in.
		if had && replaced.CreatedAt > 0 && replaced.Person == session.Person && normalEmail(replaced.Email) == normalEmail(session.Email) {
			session.CreatedAt = replaced.CreatedAt
		} else {
			session.CreatedAt = float64(time.Now().UnixMilli())
		}
	}
	r.index.add(session)
	r.mu.Unlock()
	r.subjectAdded(session)
	unlock()
	if had {
		unlockReplaced := r.lockPerson(replaced)
		r.subjectGone(replaced)
		unlockReplaced()
	}
}

// Untrack forgets a local session and removes its subject when no other sign-in maps to it.
func (r *SignalsReceiver) Untrack(localID string) {
	r.mu.Lock()
	gone, had := r.index.get(localID)
	if !had {
		// Nothing readable to end a subject for, but the slot (if any)
		// still goes: a sign-out never fails on a sealing problem, and
		// removing needs no decryption.
		r.index.remove(localID)
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	// The removal, the check for the person's other sessions and the
	// Remove Subject are one step under the person's lock, which Track's
	// Add Subject takes too, so the transmitter's last word about a person
	// is Add Subject exactly while a session of theirs is tracked.
	unlock := r.lockPerson(gone)
	defer unlock()
	r.mu.Lock()
	gone, had = r.index.get(localID)
	r.index.remove(localID)
	r.mu.Unlock()
	if had {
		r.subjectGone(gone)
	}
}

type personLock struct {
	mu   sync.Mutex
	refs int
}

// lockPerson serialises Track and Untrack for one person (or one email
// address when the session names no person) and returns the unlock.
func (r *SignalsReceiver) lockPerson(session TrackedSession) func() {
	key := ""
	if strings.TrimSpace(session.Person) != "" {
		key = "person:" + strings.TrimSpace(session.Person)
	} else if strings.TrimSpace(session.Email) != "" {
		key = "email:" + strings.ToLower(strings.TrimSpace(session.Email))
	}
	if key == "" {
		return func() {}
	}
	r.personLocksMu.Lock()
	if r.personLocks == nil {
		r.personLocks = map[string]*personLock{}
	}
	lock := r.personLocks[key]
	if lock == nil {
		lock = &personLock{}
		r.personLocks[key] = lock
	}
	lock.refs++
	r.personLocksMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		r.personLocksMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(r.personLocks, key)
		}
		r.personLocksMu.Unlock()
	}
}

// On registers a handler for one event type, or "*" for every event.
func (r *SignalsReceiver) On(eventType string, handler func(*SignalEvent)) *SignalsReceiver {
	r.mu.Lock()
	r.handlers[eventType] = append(r.handlers[eventType], handler)
	r.mu.Unlock()
	return r
}

func (r *SignalsReceiver) call(method, rawURL string, body any) (int, string, error) {
	var text *string
	if body != nil {
		dumped, err := Dump(body)
		if err != nil {
			return 0, "", err
		}
		text = &dumped
	}
	status, answer, err := r.sendOnce(method, rawURL, text)
	if err != nil || status != 401 || r.onUnauth == nil {
		return status, answer, err
	}
	// A 401: the application drops the credential Headers supplied, and the same call goes once
	// more with Headers asked again.
	req := SSFRequest{Method: method, URL: rawURL}
	if text != nil {
		req.Body = *text
	}
	r.tellUnauthorized(req)
	return r.sendOnce(method, rawURL, text)
}

// tellUnauthorized calls OnUnauthorized; a panic in it is logged, not propagated.
func (r *SignalsReceiver) tellUnauthorized(req SSFRequest) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Error(fmt.Sprintf("ssf: the OnUnauthorized hook panicked: %v", recovered))
		}
	}()
	r.onUnauth(req)
}

func (r *SignalsReceiver) sendOnce(method, rawURL string, text *string) (int, string, error) {
	headers := map[string]string{"accept": "application/json"}
	if r.headers != nil {
		req := SSFRequest{Method: method, URL: rawURL}
		if text != nil {
			req.Body = *text
		}
		for name, value := range r.headers(req) {
			headers[strings.ToLower(name)] = value
		}
	}
	if text != nil {
		if _, ok := headers["content-type"]; !ok {
			headers["content-type"] = "application/json"
		}
	}
	answer, err := Send(rawURL, method, headers, text, r.tls, "ssf")
	if err != nil {
		return 0, "", err
	}
	return answer.Status, answer.Body, nil
}

func (r *SignalsReceiver) discover() error {
	urls, err := WellKnown(r.transmitter, "ssf-configuration")
	if err != nil {
		return err
	}
	last := fmtFail("ssf", "no transmitter configuration at %s", strings.Join(urls, " or "))
	for i, one := range urls {
		status, raw, err := r.call("GET", one, nil)
		if err != nil {
			return err
		}
		if status == 404 && i != len(urls)-1 {
			continue
		}
		parsed, jerr := DecodeJSON(raw)
		doc, ok := AsMap(parsed)
		if jerr != nil || status != 200 || !ok || str(doc["configuration_endpoint"]) == "" || str(doc["jwks_uri"]) == "" {
			last = fmtFail("ssf", "%s answered %d without a usable transmitter configuration", one, status)
			continue
		}
		if methods, ok := AsList(doc["delivery_methods_supported"]); ok && len(methods) > 0 {
			found := false
			for _, item := range methods {
				if str(item) == pollMethod {
					found = true
					break
				}
			}
			if !found {
				return fail("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
			}
		}
		r.mu.Lock()
		r.config = doc
		r.mu.Unlock()
		return nil
	}
	return last
}

func (r *SignalsReceiver) jwks(force bool) ([]map[string]any, error) {
	r.mu.Lock()
	if !force && len(r.keys) > 0 && float64(time.Now().UnixMilli())-r.keysAt < 3600000 {
		keys := r.keys
		r.mu.Unlock()
		return keys, nil
	}
	uri := str(r.config["jwks_uri"])
	r.mu.Unlock()
	status, raw, err := r.call("GET", uri, nil)
	if err != nil {
		return nil, err
	}
	parsed, _ := DecodeJSON(raw)
	doc, _ := AsMap(parsed)
	list, ok := AsList(doc["keys"])
	if status != 200 || !ok {
		return nil, fmtFail("ssf", "the transmitter's JWKS answered %d", status)
	}
	keys := make([]map[string]any, 0, len(list))
	for _, item := range list {
		one, ok := AsMap(item)
		if ok {
			keys = append(keys, one)
		}
	}
	r.mu.Lock()
	r.keys = keys
	r.keysAt = float64(time.Now().UnixMilli())
	r.mu.Unlock()
	return keys, nil
}

func (r *SignalsReceiver) ensureStream() error {
	endpoint := str(r.configDoc()["configuration_endpoint"])
	status, raw, err := r.call("GET", endpoint, nil)
	if err != nil {
		return err
	}
	if status == 200 {
		parsed, _ := DecodeJSON(raw)
		var streams []any
		if list, ok := AsList(parsed); ok {
			streams = list
		} else if parsed != nil {
			streams = []any{parsed}
		}
		for _, item := range streams {
			stream, ok := AsMap(item)
			if !ok || str(stream["stream_id"]) == "" {
				continue
			}
			delivery, _ := AsMap(stream["delivery"])
			if str(delivery["method"]) == pollMethod {
				kept := r.withRequestedEvents(stream, endpoint)
				r.mu.Lock()
				r.stream = kept
				r.mu.Unlock()
				return nil
			}
		}
	} else if status != 404 {
		return fmtFail("ssf", "listing the streams at %s answered %d: %s", endpoint, status, clip(raw, 300))
	}
	payload := map[string]any{
		"delivery":         map[string]any{"method": pollMethod},
		"events_requested": r.events,
	}
	if r.description != "" {
		payload["description"] = r.description
	}
	status, raw, err = r.call("POST", endpoint, payload)
	if err != nil {
		return err
	}
	parsed, _ := DecodeJSON(raw)
	created, ok := AsMap(parsed)
	if (status != 200 && status != 201) || !ok || str(created["stream_id"]) == "" {
		return fmtFail("ssf", "creating a stream at %s answered %d: %s", endpoint, status, clip(raw, 300))
	}
	r.mu.Lock()
	r.stream = created
	r.mu.Unlock()
	return nil
}

// Start discovers the transmitter, opens one poll stream, and polls in the background.
func (r *SignalsReceiver) Start() error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	if err := r.discover(); err != nil {
		return err
	}
	if _, err := r.jwks(true); err != nil {
		return err
	}
	if err := r.ensureStream(); err != nil {
		return err
	}
	r.noteInitialStream()
	stream := r.streamDoc()
	delivery, _ := AsMap(stream["delivery"])
	endpoint := str(delivery["endpoint_url"])
	if endpoint == "" {
		return fail("ssf", "the stream has no poll endpoint_url")
	}
	r.addApplicationSubject()
	r.addKnownSessions()
	delivered, _ := AsList(stream["events_delivered"])
	r.log.Info(fmt.Sprintf("ssf: polling stream %s at %s, delivering %d event type(s)", str(stream["stream_id"]), endpoint, len(delivered)))
	entered := make(chan struct{})
	r.mu.Lock()
	r.running = true
	r.stopCh = make(chan struct{})
	r.doneCh = make(chan struct{})
	r.stopOnce = sync.Once{}
	r.mu.Unlock()
	go r.loop(entered)
	<-entered
	return nil
}

// Stop waits until the background poll has finished, so the next poll is a new one.
func (r *SignalsReceiver) Stop() {
	r.mu.Lock()
	done := r.doneCh
	if done == nil {
		r.running = false
		r.mu.Unlock()
		r.noteStreamDown()
		return
	}
	r.running = false
	stop := r.stopCh
	r.mu.Unlock()
	r.stopOnce.Do(func() { close(stop) })
	<-done
	r.noteStreamDown()
}

func (r *SignalsReceiver) loop(entered chan struct{}) {
	defer close(r.doneCh)
	first := true
	for {
		r.mu.Lock()
		running := r.running
		r.mu.Unlock()
		if !running {
			if first {
				close(entered)
			}
			return
		}
		delay := r.interval
		more, err := r.PollOnce()
		if first {
			first = false
			close(entered)
		}
		if err != nil {
			r.log.Warn("ssf: poll failed: " + err.Error())
			delay = r.interval * 4
			if delay > 60000 {
				delay = 60000
			}
		} else if more {
			delay = 0
		}
		r.mu.Lock()
		running = r.running
		stop := r.stopCh
		r.mu.Unlock()
		if !running {
			return
		}
		timer := time.NewTimer(time.Duration(delay) * time.Millisecond)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// PollOnce fetches one batch. A caller that arrives while a poll is running waits for that poll.
func (r *SignalsReceiver) PollOnce() (bool, error) {
	r.gate.Lock()
	if r.flight != nil {
		flight := r.flight
		r.gate.Unlock()
		<-flight.done
		return flight.more, flight.err
	}
	flight := &pollFlight{done: make(chan struct{})}
	r.flight = flight
	r.gate.Unlock()
	flight.more, flight.err = r.pollNow()
	r.gate.Lock()
	if r.flight == flight {
		r.flight = nil
	}
	close(flight.done)
	r.gate.Unlock()
	return flight.more, flight.err
}

func (r *SignalsReceiver) pollNow() (bool, error) {
	delivery, _ := AsMap(r.streamDoc()["delivery"])
	rawURL := str(delivery["endpoint_url"])
	r.mu.Lock()
	ack := append([]string{}, r.ack...)
	r.ack = nil
	setErrs := r.errs
	r.errs = map[string]map[string]string{}
	r.mu.Unlock()
	body := map[string]any{"maxEvents": r.maxEvents, "returnImmediately": true}
	if len(ack) > 0 {
		body["ack"] = ack
	}
	if len(setErrs) > 0 {
		body["setErrs"] = setErrs
	}
	status, raw, err := r.call("POST", rawURL, body)
	if err != nil {
		r.noteStreamDown()
		return false, err
	}
	if status != 200 {
		r.mu.Lock()
		r.ack = append(ack, r.ack...)
		for key, value := range setErrs {
			if _, exists := r.errs[key]; !exists {
				r.errs[key] = value
			}
		}
		r.mu.Unlock()
		r.noteStreamDown()
		return false, fmtFail("ssf", "the poll answered %d: %s", status, clip(raw, 300))
	}
	var envelope struct {
		Sets          json.RawMessage `json:"sets"`
		MoreAvailable bool            `json:"moreAvailable"`
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
			r.noteStreamDown()
			return false, failCause("ssf", "the poll answered 200 with a body that is not JSON", err)
		}
	}
	keys, sets, err := orderedSets(envelope.Sets)
	if err != nil {
		r.noteStreamDown()
		return false, err
	}
	for _, jti := range keys {
		if err := r.handle(jti, sets[jti]); err != nil {
			description := err.Error()
			r.log.Warn("ssf: SET " + jti + " refused: " + description)
			code := "invalid_request"
			if ge := asError(err); ge != nil && ge.Code == "signature" {
				code = "invalid_key"
			}
			r.mu.Lock()
			r.errs[jti] = map[string]string{"err": code, "description": description}
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		r.ack = append(r.ack, jti)
		r.mu.Unlock()
	}
	r.noteStreamHealthy()
	return envelope.MoreAvailable, nil
}

func orderedSets(raw json.RawMessage) ([]string, map[string]string, error) {
	sets := map[string]string{}
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, sets, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil {
		return nil, nil, failCause("ssf", "the poll sets are not a JSON object", err)
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return nil, nil, fail("ssf", "the poll sets are not a JSON object")
	}
	var keys []string
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil, nil, failCause("ssf", "the poll sets are not a JSON object", err)
		}
		key, _ := keyToken.(string)
		var value string
		if err := dec.Decode(&value); err != nil {
			return nil, nil, failCause("ssf", "the poll sets are not a JSON object", err)
		}
		keys = append(keys, key)
		sets[key] = value
	}
	return keys, sets, nil
}

func (r *SignalsReceiver) handle(jti, token string) error {
	keys, err := r.jwks(false)
	if err != nil {
		return err
	}
	verified, err := VerifyCompactJWS(token, keys)
	if err != nil && signatureRetry.MatchString(err.Error()) {
		keys, keyErr := r.jwks(true)
		if keyErr != nil {
			return keyErr
		}
		verified, err = VerifyCompactJWS(token, keys)
	}
	if err != nil {
		return err
	}
	header := verified.Header
	payload := verified.Payload
	if header["typ"] != nil && strings.ToLower(str(header["typ"])) != "secevent+jwt" {
		return fmtFail("validation", "the SET's typ is %s", toString(header["typ"]))
	}
	issuer := str(r.configDoc()["issuer"])
	if str(payload["iss"]) != issuer {
		return fmtFail("validation", "the SET was issued by %s, not %s", toString(payload["iss"]), issuer)
	}
	want := audienceList(r.streamDoc()["aud"])
	got := audienceList(payload["aud"])
	if len(want) > 0 {
		match := false
		for _, one := range got {
			if containsString(want, one) {
				match = true
				break
			}
		}
		if !match {
			return fail("validation", "the SET is for "+strings.Join(got, ", ")+", not this stream")
		}
	}
	if payload["jti"] != nil && str(payload["jti"]) != jti {
		return fail("validation", "the SET's jti is not the one it was delivered under")
	}
	events, ok := AsMap(payload["events"])
	if !ok || len(events) == 0 {
		return fail("validation", "the SET carries no events")
	}
	// An event ends only sessions created by its time (the earlier of its
	// iat and its arrival) and a minute: a sign-in after it is not one it
	// names.
	notAfter := float64(time.Now().UnixMilli())
	if iat, ok := AsFloat(payload["iat"]); ok && iat > 0 && iat*1000 < notAfter {
		notAfter = iat * 1000
	}
	notAfter += revocationSkewMs
	for eventType, eventBody := range events {
		subjectSource := payload["sub_id"]
		if subjectSource == nil {
			if body, ok := AsMap(eventBody); ok {
				subjectSource = body["subject"]
			}
		}
		subject := SubjectOf(subjectSource, issuer)
		sessions := r.createdBy(r.sessionsFor(eventType, subject), notAfter)
		ends := containsString(r.endOn, eventType) && len(sessions) > 0
		event := &SignalEvent{
			Type:     eventType,
			Payload:  eventBody,
			Subject:  subject,
			JTI:      jti,
			Sessions: sessions,
			Ended:    ends,
			Txn:      str(payload["txn"]),
		}
		if n, ok := AsFloat(payload["iat"]); ok {
			event.IAT = &n
		}
		if payload["txn"] == nil {
			event.Txn = ""
		}
		if ends {
			// The library's own removals first, so that a callback that
			// throws cannot leave the sessions tracked; then the
			// application's callback, which finds them already removed. A
			// callback that throws is logged, and the SET is still
			// acknowledged.
			if r.beforeEndHook != nil {
				r.beforeEndHook()
			}
			var gone []TrackedSession
			var ended []string
			r.mu.Lock()
			for _, localID := range sessions {
				session, ok := r.index.get(localID)
				if !ok {
					// No longer tracked (untracked meanwhile, or a
					// slot that does not open, which goes): not one
					// this event ended.
					r.index.remove(localID)
					continue
				}
				if session.CreatedAt > notAfter {
					// Tracked again since the cut-off was checked: a
					// sign-in after the event, which it does not end.
					continue
				}
				gone = append(gone, session)
				r.index.remove(localID)
				ended = append(ended, localID)
			}
			r.mu.Unlock()
			sessions = ended
			event.Sessions = ended
			event.Ended = len(ended) > 0
			for _, session := range gone {
				r.subjectGone(session)
			}
		}
		if event.Ended {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						r.log.Error(fmt.Sprintf("ssf: onEndSessions threw for %s (SET %s is still acknowledged): %v", eventType, jti, recovered))
					}
				}()
				r.onEnd(sessions, event)
			}()
		}
		r.mu.Lock()
		handlers := append([]func(*SignalEvent){}, r.handlers[eventType]...)
		handlers = append(handlers, r.handlers["*"]...)
		r.mu.Unlock()
		for _, handler := range handlers {
			func(handler func(*SignalEvent)) {
				defer func() {
					if recovered := recover(); recovered != nil {
						r.log.Error(fmt.Sprintf("ssf: a handler for %s threw (SET %s is still acknowledged): %v", eventType, jti, recovered))
					}
				}()
				handler(event)
			}(handler)
		}
	}
	return nil
}

func (r *SignalsReceiver) noteInitialStream() {
	r.mu.Lock()
	policy := r.policy
	r.mu.Unlock()
	if policy == nil {
		return
	}
	stream := r.streamDoc()
	carried := streamCarries(stream, "events_delivered")
	if carried == nil {
		carried = streamCarries(stream, "events_requested")
	}
	state := pepStreamExcluded
	if carried == nil || *carried {
		state = pepStreamRequested
	}
	r.mu.Lock()
	r.pepStream = state
	r.mu.Unlock()
	r.notePep(state)
}

func streamCarries(stream map[string]any, name string) *bool {
	if stream == nil {
		return nil
	}
	list, ok := AsList(stream[name])
	if !ok {
		return nil
	}
	found := false
	for _, item := range list {
		if text, ok := item.(string); ok && text == policiesChangedEvent {
			found = true
			break
		}
	}
	return &found
}

func (r *SignalsReceiver) notePep(state string) {
	r.mu.Lock()
	policy := r.policy
	r.mu.Unlock()
	if policy == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: the PEP did not take the stream state: %v", recovered))
		}
	}()
	policy.setEventStream(state)
}

func (r *SignalsReceiver) noteStreamDown() {
	r.notePep(pepStreamDown)
}

func (r *SignalsReceiver) noteStreamHealthy() {
	r.mu.Lock()
	state := r.pepStream
	policy := r.policy
	r.mu.Unlock()
	if policy == nil {
		return
	}
	policy.setEventStream(state)
}

func (r *SignalsReceiver) withRequestedEvents(stream map[string]any, endpoint string) map[string]any {
	requested := plainStrings(stream["events_requested"])
	if requested == nil {
		requested = plainStrings(stream["events_delivered"])
	}
	if requested == nil {
		return stream
	}
	have := map[string]struct{}{}
	for _, event := range requested {
		have[event] = struct{}{}
	}
	var missing []string
	for _, event := range r.events {
		if _, ok := have[event]; !ok {
			missing = append(missing, event)
		}
	}
	if len(missing) == 0 {
		return stream
	}
	streamID := str(stream["stream_id"])
	merged := append(append([]string{}, requested...), missing...)
	status, raw, err := r.call("PATCH", endpoint, map[string]any{
		"stream_id":        streamID,
		"events_requested": merged,
	})
	if err != nil {
		r.log.Warn(fmt.Sprintf("ssf: adding %s to stream %s failed: %v", strings.Join(missing, ", "), streamID, err))
		return stream
	}
	parsed, _ := DecodeJSON(raw)
	body, ok := AsMap(parsed)
	if status == 200 && ok && str(body["stream_id"]) == streamID {
		if _, present := body["delivery"]; !present && stream["delivery"] != nil {
			body["delivery"] = stream["delivery"]
		}
		return body
	}
	r.log.Warn(fmt.Sprintf("ssf: adding %s to stream %s answered %d", strings.Join(missing, ", "), streamID, status))
	return stream
}

func (r *SignalsReceiver) addApplicationSubject() {
	r.mu.Lock()
	if !r.addSubjects || r.policy == nil {
		r.mu.Unlock()
		return
	}
	application := r.policy.application()
	r.mu.Unlock()
	if application == "" {
		return
	}
	r.addSubject(map[string]string{"format": "opaque", "id": application}, "the application its PEP hears about")
}

func (r *SignalsReceiver) addKnownSessions() {
	r.mu.Lock()
	if !r.addSubjects {
		r.mu.Unlock()
		return
	}
	sessions := r.index.snapshot()
	r.mu.Unlock()
	for _, session := range sessions {
		unlock := r.lockPerson(session)
		r.mu.Lock()
		_, still := r.index.get(session.LocalID)
		r.mu.Unlock()
		if still {
			r.subjectAdded(session)
		}
		unlock()
	}
}

func (r *SignalsReceiver) subjectAdded(session TrackedSession) {
	r.mu.Lock()
	if !r.addSubjects {
		r.mu.Unlock()
		return
	}
	subject := r.subjectOfSession(session)
	r.mu.Unlock()
	if subject == nil {
		return
	}
	r.addSubject(subject, "a signed-in person")
}

func (r *SignalsReceiver) addSubject(subject map[string]string, what string) {
	key := subjectKey(subject)
	if key == "" {
		return
	}
	r.mu.Lock()
	if _, exists := r.added[key]; exists {
		r.mu.Unlock()
		return
	}
	endpoint, streamID, ok := r.subjectEndpoint("add_subject_endpoint")
	format := subject["format"]
	r.mu.Unlock()
	if !ok {
		return
	}
	status, _, err := r.call("POST", endpoint, map[string]any{
		"stream_id": streamID,
		"subject":   subject,
		"verified":  true,
	})
	if err != nil {
		r.log.Warn(fmt.Sprintf("ssf: Add Subject (%s) for %s on stream %s failed: %v", format, what, streamID, err))
		return
	}
	if status == 200 || status == 201 || status == 204 {
		r.mu.Lock()
		r.added[key] = struct{}{}
		r.mu.Unlock()
		return
	}
	r.log.Warn(fmt.Sprintf("ssf: Add Subject (%s) for %s on stream %s answered %d", format, what, streamID, status))
}

func (r *SignalsReceiver) subjectGone(session TrackedSession) {
	r.mu.Lock()
	if !r.addSubjects {
		r.mu.Unlock()
		return
	}
	subject := r.subjectOfSession(session)
	key := subjectKey(subject)
	if subject == nil || key == "" {
		r.mu.Unlock()
		return
	}
	if _, ok := r.added[key]; !ok {
		r.mu.Unlock()
		return
	}
	// Another session still names this subject: look among the sessions
	// filed under it, not through the whole table.
	var others []string
	if subject["format"] == "iss_sub" {
		others = r.index.byPerson(subject["sub"])
	} else {
		others = r.index.byEmail(subject["email"])
	}
	for _, localID := range others {
		other, ok := r.index.get(localID)
		if ok && subjectKey(r.subjectOfSession(other)) == key {
			r.mu.Unlock()
			return
		}
	}
	delete(r.added, key)
	endpoint, streamID, ok := r.subjectEndpoint("remove_subject_endpoint")
	format := subject["format"]
	r.mu.Unlock()
	if !ok {
		return
	}
	status, _, err := r.call("POST", endpoint, map[string]any{
		"stream_id": streamID,
		"subject":   subject,
	})
	if err != nil {
		r.log.Warn(fmt.Sprintf("ssf: Remove Subject (%s) for a signed-out person on stream %s failed: %v", format, streamID, err))
		return
	}
	if status == 200 || status == 204 {
		return
	}
	r.log.Warn(fmt.Sprintf("ssf: Remove Subject (%s) for a signed-out person on stream %s answered %d", format, streamID, status))
}

func (r *SignalsReceiver) subjectOfSession(session TrackedSession) map[string]string {
	if strings.TrimSpace(session.Person) != "" {
		issuer := ""
		if r.config != nil {
			issuer = strings.TrimSpace(str(r.config["issuer"]))
		}
		if issuer == "" {
			return nil
		}
		return map[string]string{"format": "iss_sub", "iss": issuer, "sub": session.Person}
	}
	email := strings.TrimSpace(session.Email)
	if email == "" {
		return nil
	}
	return map[string]string{"format": "email", "email": strings.ToLower(email)}
}

func (r *SignalsReceiver) subjectEndpoint(name string) (string, string, bool) {
	if r.config == nil || r.stream == nil {
		return "", "", false
	}
	endpoint := str(r.config[name])
	streamID := str(r.stream["stream_id"])
	if endpoint == "" || streamID == "" {
		return "", "", false
	}
	return endpoint, streamID, true
}

func subjectKey(subject map[string]string) string {
	if subject == nil {
		return ""
	}
	switch subject["format"] {
	case "iss_sub":
		return "iss_sub|" + subject["iss"] + "|" + subject["sub"]
	case "email":
		return "email|" + subject["email"]
	case "opaque":
		return "opaque|" + subject["id"]
	default:
		return ""
	}
}

func plainStrings(value any) []string {
	list, ok := AsList(value)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func audienceList(value any) []string {
	switch item := value.(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(item))
		for _, one := range item {
			out = append(out, toString(one))
		}
		return out
	case string:
		return []string{item}
	default:
		return []string{toString(value)}
	}
}

func (r *SignalsReceiver) sessionsFor(eventType string, subject map[string]string) []string {
	if eventType == EventVerification || eventType == EventStreamUpdated {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Only session-revoked is about one provider session. Every other
	// event (account disabled, credential compromise, ...) is about the
	// person, so it ends all of their sessions even when the subject also
	// names one session.
	if eventType == EventSessionRevoked && subject["idp_session"] != "" {
		return r.index.byIDP(subject["idp_session"])
	}
	if subject["person"] != "" {
		return r.index.byPerson(subject["person"])
	}
	if subject["email"] != "" {
		return r.index.byEmail(subject["email"])
	}
	if subject["idp_session"] != "" {
		// An account-wide event that names only a provider session ends
		// every session of the people who own the sessions filed under
		// it; only when no owner is known, the sessions of that sid.
		found := r.index.byIDP(subject["idp_session"])
		seen := map[string]bool{}
		var all []string
		for _, localID := range found {
			owner, ok := r.index.get(localID)
			if !ok {
				continue
			}
			var theirs []string
			if owner.Person != "" {
				theirs = r.index.byPerson(owner.Person)
			} else if owner.Email != "" {
				theirs = r.index.byEmail(owner.Email)
			}
			for _, id := range theirs {
				if !seen[id] {
					seen[id] = true
					all = append(all, id)
				}
			}
		}
		for _, id := range found {
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
		return all
	}
	return nil
}

// revocationSkewMs is how long after an event's time a session may have
// been created and still be one the event ends.
const revocationSkewMs = 60000.0

// createdBy keeps the sessions created at or before notAfter (Unix
// milliseconds); one whose creation time is not known is kept.
func (r *SignalsReceiver) createdBy(localIDs []string, notAfter float64) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, localID := range localIDs {
		session, ok := r.index.get(localID)
		if ok && session.CreatedAt > notAfter {
			continue
		}
		out = append(out, localID)
	}
	return out
}

// Stream is a copy of the poll stream, once Start has found or created it.
func (r *SignalsReceiver) Stream() map[string]any {
	stream := r.streamDoc()
	if stream == nil {
		return nil
	}
	copied := make(map[string]any, len(stream))
	for key, value := range stream {
		copied[key] = value
	}
	return copied
}

// streamDoc is the stream, read under mu. The map is replaced, never
// changed in place, so the caller may read it after the lock.
func (r *SignalsReceiver) streamDoc() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stream
}

// configDoc is the transmitter configuration, read under mu.
func (r *SignalsReceiver) configDoc() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.config
}

// Verify asks the transmitter to send a verification event.
func (r *SignalsReceiver) Verify(state string) error {
	endpoint := str(r.configDoc()["verification_endpoint"])
	if endpoint == "" {
		return fail("ssf", "the transmitter publishes no verification_endpoint")
	}
	body := map[string]any{"stream_id": str(r.streamDoc()["stream_id"])}
	if state != "" {
		body["state"] = state
	}
	status, _, err := r.call("POST", endpoint, body)
	if err != nil {
		return err
	}
	if status != 200 && status != 204 {
		return fmtFail("ssf", "verification answered %d", status)
	}
	return nil
}

func clip(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
