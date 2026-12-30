// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rcbj/gnap-caep-risc-go"
)

// The demo's cookie names, unique to this repository: browsers do not separate cookies by port, so
// two demos on one host under generic names (gsid, gpending) overwrote each other's sign-in (#53).
const (
	sessionCookie = "gnap_caep_risc_go_sid"
	pendingCookie = "gnap_caep_risc_go_pending"
)

func main() {
	public, given := publicURL(os.Args[1:])
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}
	demo := newDemo(public, given, port)
	server := &http.Server{Addr: "0.0.0.0:" + port, Handler: demo}
	fmt.Printf("gnap-caep-risc demo on port %s, configuration %s\n", port, demo.configPath)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func publicURL(argv []string) (string, bool) {
	public := strings.TrimRight(os.Getenv("PUBLIC_URL"), "/")
	given := os.Getenv("PUBLIC_URL") != ""
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--public-url" && i+1 < len(argv) {
			i++
			public = strings.TrimRight(argv[i], "/")
			given = true
		}
	}
	return public, given
}

type sessionRecord struct {
	person  *gnap.Person
	grant   *gnap.Grant
	started time.Time
}

type demoServer struct {
	configPath  string
	publicDir   string
	publicURL   string
	publicGiven bool
	port        string
	secret      []byte
	mu          sync.Mutex
	client      *gnap.Client
	clientErr   string
	sessions    map[string]sessionRecord
	receiver    *gnap.SignalsReceiver
	// receiverMu makes the receiver's start one step: concurrent first
	// sign-ins wait for one start rather than each starting a receiver.
	receiverMu sync.Mutex
	// ssfGrant is the application's own client-only grant, which the
	// receiver polls with; never a person's. ssfMu makes its request and
	// rotation single-flight.
	ssfMu    sync.Mutex
	ssfGrant *gnap.Grant
	// receiverState and liveEvents are for GET /live-status: the receiver's state, and the type and
	// jti of each event it accepted. No tokens.
	receiverState string
	liveEvents    []map[string]string
}

func newDemo(public string, given bool, port string) *demoServer {
	secret := make([]byte, 32)
	if env := os.Getenv("SESSION_SECRET"); env != "" {
		secret = []byte(env)
	} else {
		_, _ = rand.Read(secret)
	}
	configPath := os.Getenv("GNAP_CONFIG")
	if configPath == "" {
		configPath = filepath.Join("demo", "gnap.json")
	}
	return &demoServer{
		configPath:    configPath,
		publicDir:     filepath.Join(filepath.Dir(configPath), "public"),
		publicURL:     public,
		publicGiven:   given,
		port:          port,
		secret:        secret,
		sessions:      map[string]sessionRecord{},
		receiverState: "not started (no sign-in yet)",
		liveEvents:    []map[string]string{},
	}
}

func (d *demoServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Println(recovered)
			d.html(w, 500, "Error", "<h1>Something went wrong</h1><p>"+html.EscapeString(fmt.Sprint(recovered))+"</p><p><a href=\"/\">Home</a></p>", nil)
		}
	}()
	switch {
	case path == "/healthz" && r.Method == http.MethodGet:
		w.Header().Set("content-type", "text/plain")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok")
	case path == "/live-status" && r.Method == http.MethodGet:
		d.liveStatus(w, r)
	case path == "/styles.css" && r.Method == http.MethodGet:
		d.static(w, "styles.css", "text/css; charset=utf-8")
	case path == "/app.js" && r.Method == http.MethodGet:
		d.static(w, "app.js", "text/javascript; charset=utf-8")
	case path == "/" && r.Method == http.MethodGet:
		d.home(w, r)
	case path == "/login" && r.Method == http.MethodGet:
		d.login(w, r)
	case path == "/callback" && r.Method == http.MethodGet:
		d.callback(w, r)
	case path == "/logout" && r.Method == http.MethodPost:
		d.logout(w, r)
	case path == "/signals/verify" && r.Method == http.MethodPost:
		d.verify(w, r)
	case path == "/gnap/push" && r.Method == http.MethodPost:
		d.push(w, r)
	case path == "/pep-status" && r.Method == http.MethodGet:
		d.pepStatus(w, r)
	case path == "/attribute-protected" && r.Method == http.MethodGet:
		// attr1 is the resource the policy reads. An empty id is refused before the policy is asked.
		d.protected(w, r, "read", "attribute-protected", "attr1")
	case strings.HasPrefix(path, "/orders/"):
		orderID := strings.TrimPrefix(path, "/orders/")
		if orderID == "" || strings.Contains(orderID, "/") {
			d.html(w, 404, "Not found", "<h1>Not found</h1>", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			d.protected(w, r, "read", "order", orderID)
		case http.MethodPost:
			d.protected(w, r, "write", "order", orderID)
		default:
			d.html(w, 404, "Not found", "<h1>Not found</h1>", nil)
		}
	default:
		d.html(w, 404, "Not found", "<h1>Not found</h1>", nil)
	}
}

func (d *demoServer) static(w http.ResponseWriter, name, contentType string) {
	raw, err := os.ReadFile(filepath.Join(d.publicDir, name))
	if err != nil {
		d.html(w, 404, "Not found", "<h1>Not found</h1>", nil)
		return
	}
	w.Header().Set("content-type", contentType)
	w.Header().Set("cache-control", "max-age=300")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func (d *demoServer) html(w http.ResponseWriter, status int, title, body string, headers map[string][]string) {
	page := "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>" + html.EscapeString(title) + "</title>\n<link rel=\"stylesheet\" href=\"/styles.css\">\n</head>\n<body>\n<main>\n" + body + "\n</main>\n</body>\n</html>\n"
	for name, values := range headers {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if w.Header().Get("content-type") == "" {
		w.Header().Set("content-type", "text/html; charset=utf-8")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, page)
}

func (d *demoServer) shell(w http.ResponseWriter, status int, title, body, who string, headers map[string][]string) {
	links := `<a href="/">Demo home</a>`
	if d.pepOn() {
		links += `<a href="/attribute-protected">Attribute-protected</a><a href="/orders/42">Order 42</a>`
	}
	label := "Account"
	if who != "" {
		label = html.EscapeString(who)
	}
	page := "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>" + html.EscapeString(title) + "</title>\n<link rel=\"stylesheet\" href=\"/styles.css\">\n</head>\n<body>\n<header><nav class=\"site-nav\">" + links + "</nav><details class=\"acct-menu\"><summary>" + label + "</summary><form action=\"/logout\" method=\"post\"><button type=\"submit\">Sign out</button></form></details></header>\n<main>\n" + body + "\n</main>\n</body>\n</html>\n"
	d.writePage(w, status, page, headers)
}

func (d *demoServer) writePage(w http.ResponseWriter, status int, page string, headers map[string][]string) {
	for name, values := range headers {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if w.Header().Get("content-type") == "" {
		w.Header().Set("content-type", "text/html; charset=utf-8")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, page)
}

func (d *demoServer) pepOn() bool {
	return hasPep(d.tryClient())
}

func subjectLabel(person *gnap.Person) string {
	if person == nil {
		return ""
	}
	if person.Claims != nil {
		if username, ok := person.Claims["username"].(string); ok && username != "" {
			return username
		}
	}
	for _, value := range []string{person.PreferredUsername, person.Email, person.Name} {
		if value != "" {
			return value
		}
	}
	if person.Uid != nil && *person.Uid != "" {
		return *person.Uid
	}
	return person.Sub
}

// historicalRevocation is a session-revoked whose issue time is clearly
// before this sign-in. A new stream's first poll can deliver that old event
// for the same person; it must not end the session that just started.
func historicalRevocation(event *gnap.SignalEvent, record sessionRecord) bool {
	if event == nil || event.IAT == nil || record.started.IsZero() {
		return false
	}
	return *event.IAT+30 < float64(record.started.Unix())
}

func sectionTabs(active string) string {
	return `<nav class="page-tabs" role="tablist" aria-label="Sections">` +
		tabLink("identity", "Identity", active) +
		tabLink("events", "CAEP &amp; RISC events", active) +
		tabLink("pep", "Policy enforcement", active) +
		`</nav>`
}

func tabLink(id, label, active string) string {
	selected := "false"
	current := ""
	if id == active {
		selected = "true"
		current = ` aria-current="page"`
	}
	return `<a class="page-tab" role="tab" href="/?tab=` + id + `" aria-selected="` + selected + `"` + current + `>` + label + `</a>`
}

func identityPanel(session sessionRecord) string {
	person := session.person
	if person == nil {
		return "<p>Signed in.</p>"
	}
	rows := ""
	for _, row := range [][2]string{
		{"Subject", person.Sub},
		{"Email", person.Email},
		{"Name", person.Name},
		{"Username", subjectLabel(person)},
	} {
		if row[1] == "" {
			continue
		}
		rows += "<tr><th>" + html.EscapeString(row[0]) + "</th><td>" + html.EscapeString(row[1]) + "</td></tr>"
	}
	return `<table class="facts">` + rows + `</table>`
}

func (d *demoServer) eventsPanel(verify string) string {
	d.mu.Lock()
	events := append([]map[string]string{}, d.liveEvents...)
	state := d.receiverState
	d.mu.Unlock()
	notice := ""
	switch verify {
	case "sent":
		notice = `<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>`
	case "refused":
		notice = `<p class="problem">The transmitter refused the verification request.</p>`
	}
	items := ""
	for i := len(events) - 1; i >= 0; i-- {
		eventType := events[i]["type"]
		class := ""
		if strings.Contains(strings.ToLower(eventType), "verification") {
			class = ` class="log-item"`
		}
		items += "<li" + class + "><p>" + html.EscapeString(eventType) + "</p></li>"
	}
	if items == "" {
		items = `<li class="empty">No CAEP or RISC event yet.</li>`
	}
	return notice + "<p><small>Shared Signals: " + html.EscapeString(state) + "</small></p>" +
		`<form id="verify-form" method="post" action="/signals/verify"><button type="submit">Ask for a verification event</button></form>` +
		`<ul class="log" id="log">` + items + `</ul>`
}

func (d *demoServer) policyPanel() string {
	return policyFragment(pepStatus(d.tryClient()))
}

func policyFragment(status any) string {
	if status == nil {
		return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>"
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	local := false
	if mode, ok := doc["Mode"].(string); ok && mode == "local" {
		local = true
	}
	decisions := pepRow("Decisions", pepText(doc["Decisions"])) +
		pepRow("Allowed", pepText(doc["Allowed"])) +
		pepRow("Denied", pepText(doc["Refused"])) +
		pepRow("Unavailable (no decision; refused)", pepText(doc["Unavailable"])) +
		pepRow("Stopped by an obligation", pepText(doc["Undischargeable"])) +
		pepRow("Mean time per decision", pepMicros(doc["MeanDecisionMicros"])) +
		pepRow("Slowest decision", pepMicros(doc["MaxDecisionMicros"]))
	if !local {
		decisions += pepRow("Permit cache", pepText(doc["PermitCacheEntries"])+" held, "+pepText(doc["PermitCacheHits"])+" answered from it")
	}
	held := "— (central mode: iya-sts decides)"
	if local {
		held = pepText(doc["PolicyCount"])
	}
	policy := pepRow("Policies held", held) +
		pepRow("Last policy update", pepWhen(doc["SincePolicyUpdate"], true)) +
		pepRow("Last pull (changed or not)", pepWhen(doc["SinceLastPull"], true)) +
		pepRow("Next scheduled pull", pepWhen(doc["UntilNextPull"], false)) +
		pepRow("Pulls", pepText(doc["Pulls"])+" ("+pepText(doc["PullsChanged"])+" brought changes, "+pepText(doc["PullFailures"])+" failed)") +
		pepRow("Policy-change events", pepText(doc["EventsReceived"])+" acted on, "+pepText(doc["EventsIgnored"])+" for another PEP; last "+pepWhen(doc["SinceLastEvent"], true)) +
		pepRow("Catalogue claims sent", pepText(doc["CatalogueSubjectProperties"]))
	if local {
		policy += pepRow("Policy set version", pepText(doc["SyncToken"]))
	}
	policy += pepRow("Catalogue version", pepText(doc["CatalogueToken"]))
	up := strings.TrimPrefix(pepWhen(doc["Uptime"], false), "in ")
	thePEP := pepRow("Name", pepText(doc["Name"])) +
		pepRow("Mode", pepText(doc["Mode"])) +
		pepRow("Application", pepText(doc["Application"])) +
		pepRow("iya-sts", pepText(doc["PDPURL"])) +
		pepRow("Registered", pepText(doc["Registered"])) +
		pepRow("Running", pepText(doc["Running"])+" (up "+up+")") +
		pepRow("Policy-change events on the stream", pepText(doc["EventStream"])) +
		pepRow("Protocol version", pepText(doc["ProtocolVersion"])) +
		pepRow("Key thumbprint", pepText(doc["KeyThumbprint"]))
	control := pepRow("Heartbeats", pepText(doc["Heartbeats"])+" ("+pepText(doc["HeartbeatFailures"])+" failed)") +
		pepRow("Last heartbeat", pepWhen(doc["SinceLastHeartbeat"], true)) +
		pepRow("Next heartbeat", pepWhen(doc["UntilNextHeartbeat"], false)) +
		pepRow("Registrations", pepText(doc["Registrations"])) +
		pepRow("Decision records", pepText(doc["RecordsQueued"])+" queued, "+pepText(doc["RecordsShipped"])+" sent, "+pepText(doc["RecordsDropped"])+" dropped")
	out := "<h2>Policy enforcement</h2>"
	if text, ok := doc["LastError"].(string); ok && text != "" {
		out += `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary><p class="problem">` + html.EscapeString(text) + `</p></details>`
	}
	out += pepPane("pep-decisions", "Decisions", decisions)
	out += pepPane("pep-cached-policy", "Cached policy", policy)
	out += pepPane("pep-the-pep", "The PEP", thePEP)
	out += pepPane("pep-control-plane", "Control plane", control)
	return out
}

func pepPane(id, title, rows string) string {
	return `<details class="card pane" id="` + id + `" open><summary><h2>` + html.EscapeString(title) + `</h2></summary><table class="facts">` + rows + `</table></details>`
}

func pepRow(label, value string) string {
	return "<tr><th>" + html.EscapeString(label) + "</th><td>" + html.EscapeString(value) + "</td></tr>"
}

func pepText(value any) string {
	switch v := value.(type) {
	case nil:
		return "—"
	case string:
		if v == "" {
			return "—"
		}
		return v
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprint(v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func pepNumber(value any) (int64, bool) {
	switch n := value.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func pepWhen(value any, ago bool) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	seconds := n / 1000
	if seconds == 0 {
		if ago {
			return "just now"
		}
		return "now"
	}
	var text string
	if seconds < 120 {
		text = fmt.Sprintf("%d s", seconds)
	} else if seconds < 7200 {
		text = fmt.Sprintf("%d min %d s", seconds/60, seconds%60)
	} else {
		text = fmt.Sprintf("%d h %d min", seconds/3600, (seconds%3600)/60)
	}
	if ago {
		return text + " ago"
	}
	return "in " + text
}

func pepMicros(value any) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1f ms", float64(n)/1000)
	}
	return fmt.Sprintf("%d µs", n)
}

func verificationCount(events []map[string]string) int {
	count := 0
	for _, event := range events {
		if strings.Contains(strings.ToLower(event["type"]), "verification") {
			count++
		}
	}
	return count
}

// verify asks the transmitter for a verification event and waits briefly so
// the events tab that answers already shows the row.
func (d *demoServer) verify(w http.ResponseWriter, r *http.Request) {
	if d.session(r) == nil {
		w.Header().Set("location", "/")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	d.mu.Lock()
	before := verificationCount(d.liveEvents)
	receiver := d.receiver
	d.mu.Unlock()
	outcome := "refused"
	if receiver != nil {
		if err := receiver.Verify(fmt.Sprintf("demo-%d", time.Now().UnixNano())); err != nil {
			fmt.Fprintf(os.Stderr, "ssf: verification request refused: %v\n", err)
		} else {
			outcome = "sent"
		}
	}
	if outcome == "sent" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			d.mu.Lock()
			got := verificationCount(d.liveEvents)
			d.mu.Unlock()
			if got > before {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	w.Header().Set("location", "/?tab=events&verify="+outcome)
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

func (d *demoServer) readRaw() (map[string]any, error) {
	raw, err := os.ReadFile(d.configPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	display, _ := doc["display"].(map[string]any)
	displayURI := ""
	if display != nil {
		displayURI, _ = display["uri"].(string)
	}
	finish, _ := doc["finishUri"].(string)
	moved := redirectsFor(finish, displayURI, d.publicURL, d.publicGiven, d.port)
	if moved["finishUri"] != "" {
		doc["finishUri"] = moved["finishUri"]
	}
	if display != nil && moved["displayUri"] != "" {
		display["uri"] = moved["displayUri"]
		doc["display"] = display
	}
	return doc, nil
}

func (d *demoServer) gnap() (*gnap.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != nil {
		return d.client, nil
	}
	doc, err := d.readRaw()
	if err != nil {
		d.clientErr = err.Error()
		return nil, err
	}
	cfg, err := gnap.Resolve(doc, filepath.Dir(d.configPath))
	if err != nil {
		d.clientErr = err.Error()
		return nil, err
	}
	client, err := gnap.New(cfg)
	if err != nil {
		d.clientErr = err.Error()
		return nil, err
	}
	d.client = client
	d.clientErr = ""
	return d.client, nil
}

// liveStatus is JSON for scripts/live_iya_sts.py: whether this browser is signed in, as whom, the
// receiver's state, and the type and jti of every event received. It carries no tokens.
func (d *demoServer) liveStatus(w http.ResponseWriter, r *http.Request) {
	var subject any
	session := d.session(r)
	if session != nil && session.person != nil {
		if label := subjectLabel(session.person); label != "" {
			subject = label
		}
	}
	d.mu.Lock()
	events := append([]map[string]string{}, d.liveEvents...)
	state := d.receiverState
	d.mu.Unlock()
	body := map[string]any{
		"signedIn": session != nil,
		"subject":  subject,
		"receiver": state,
		"events":   events,
	}
	if client := d.tryClient(); hasPep(client) {
		body["pep"] = pepView(client)
	}
	raw, _ := json.Marshal(body)
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func (d *demoServer) pepStatus(w http.ResponseWriter, r *http.Request) {
	if d.session(r) == nil {
		raw, _ := json.Marshal(map[string]string{"error": "sign in first"})
		w.Header().Set("content-type", "application/json")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(raw)
		return
	}
	view := map[string]any{}
	if client := d.tryClient(); hasPep(client) {
		view = pepView(client)
	}
	mode, _ := view["mode"].(string)
	raw, _ := json.Marshal(map[string]any{
		"registered": view["registered"] == true,
		"mode":       mode,
		"policy":     map[string]any{"held": view["holdsPolicy"] == true},
	})
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func (d *demoServer) protected(w http.ResponseWriter, r *http.Request, action, resourceType, resourceID string) {
	session := d.session(r)
	if session == nil {
		d.html(w, http.StatusUnauthorized, "Sign in first", `<h1>Sign in first</h1><p><a class="button primary" href="/login">Sign in</a></p>`, map[string][]string{"cache-control": {"no-store"}})
		return
	}
	who := subjectLabel(session.person)
	client, err := d.gnap()
	if err != nil {
		d.shell(w, http.StatusForbidden, "Refused", "<h1>Refused</h1><p>"+html.EscapeString(err.Error())+"</p>", who, map[string][]string{"cache-control": {"no-store"}})
		return
	}
	status, decisionWhy := pepDecide(client, session.grant, action, resourceType, resourceID)
	var text, title string
	escapedID := html.EscapeString(resourceID)
	if resourceType == "attribute-protected" {
		title = "Attribute-protected"
		if status == 200 {
			text = "The PEP permitted it: your attr1 is abc123."
		} else {
			text = "The PEP denied it."
		}
	} else if action == "write" {
		title = "Order " + resourceID
		if status != 200 {
			text = "The PEP denied <code>write</code> on order " + escapedID
		} else {
			text = "The PEP permitted read."
		}
	} else {
		title = "Order " + resourceID
		if status == 200 {
			text = "The PEP permitted read."
		} else {
			text = "The PEP denied it."
		}
	}
	why := ""
	if status != 200 {
		why = "<p>" + html.EscapeString(decisionWhy) + "</p>"
	}
	d.shell(w, status, title, "<h1>"+html.EscapeString(title)+"</h1><p>"+text+"</p>"+why, who, map[string][]string{"cache-control": {"no-store"}})
}

// trackedID is the id the receiver knows a session by: the grant id, or the subject.
func trackedID(grant *gnap.Grant) string {
	if grant == nil {
		return ""
	}
	if grant.GrantID != "" {
		return grant.GrantID
	}
	if grant.Subject != nil {
		return grant.Subject.Sub
	}
	return ""
}

// endTracked ends every cookie session whose grant the receiver tracks under one of ids. The cookie
// id and the tracked id differ, so this looks the sessions up by grant.
func (d *demoServer) endTracked(ids []string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	ended := 0
	for local, record := range d.sessions {
		known := trackedID(record.grant)
		for _, id := range ids {
			if known != "" && known == id {
				delete(d.sessions, local)
				ended++
				break
			}
		}
	}
	return ended
}

// remember records an accepted event for /live-status; every signed-in user sees every event. A
// session-revoked event that ended no tracked session (the event can name the sign-on session by an id
// the grant did not carry) ends the local sessions whose person or email is the event's subject, and
// nobody else's.
func (d *demoServer) remember(event *gnap.SignalEvent) {
	d.mu.Lock()
	d.liveEvents = append(d.liveEvents, map[string]string{"type": event.Type, "jti": event.JTI})
	if len(d.liveEvents) > 100 {
		d.liveEvents = d.liveEvents[len(d.liveEvents)-100:]
	}
	var orphans []sessionRecord
	if event.Type == gnap.EventSessionRevoked && !event.Ended {
		for local, record := range d.sessions {
			if isSubject(record.person, event.Subject) && !historicalRevocation(event, record) {
				orphans = append(orphans, record)
				delete(d.sessions, local)
			}
		}
	}
	receiver := d.receiver
	d.mu.Unlock()
	if len(orphans) > 0 {
		fmt.Printf("ssf: session-revoked matched no tracked session; ended %d local session(s) of the person it names\n", len(orphans))
	}
	if receiver != nil {
		for _, orphan := range orphans {
			receiver.Untrack(trackedID(orphan.grant))
		}
	}
}

// isSubject reports whether an event's subject names person: their sub, or their email address.
func isSubject(person *gnap.Person, subject map[string]string) bool {
	if person == nil {
		return false
	}
	if sub := subject["person"]; sub != "" && sub == person.Sub {
		return true
	}
	if !person.EmailVerified {
		// An address is matched only when it was verified.
		return false
	}
	email := strings.ToLower(strings.TrimSpace(subject["email"]))
	return email != "" && email == strings.ToLower(strings.TrimSpace(person.Email))
}

func (d *demoServer) tryClient() *gnap.Client {
	client, err := d.gnap()
	if err != nil {
		return nil
	}
	return client
}

func (d *demoServer) home(w http.ResponseWriter, r *http.Request) {
	client := d.tryClient()
	if session := d.session(r); session != nil {
		who := subjectLabel(session.person)
		tab := r.URL.Query().Get("tab")
		if tab != "events" && tab != "pep" {
			tab = "identity"
		}
		content := identityPanel(*session)
		if tab == "events" {
			content = d.eventsPanel(r.URL.Query().Get("verify"))
		} else if tab == "pep" {
			content = d.policyPanel()
		}
		body := "<h1>Signed in as " + html.EscapeString(who) + "</h1>" + sectionTabs(tab) + `<div role="tabpanel" id="panel">` + content + `</div>`
		d.shell(w, 200, "Signed in", body, who, map[string][]string{"cache-control": {"no-store"}})
		return
	}
	problem := ""
	link := ""
	if client == nil {
		d.mu.Lock()
		msg := d.clientErr
		d.mu.Unlock()
		if msg == "" {
			msg = "the key could not be read"
		}
		problem = "<p>The GNAP client is not configured yet: " + html.EscapeString(msg) + ". Generate the key at the privateKey path, then run scripts/configure_iya_sts.py.</p>"
	} else {
		link = "<p><a class=\"button\" href=\"/login\">Sign in with GNAP</a></p>"
	}
	d.html(w, 200, "GNAP demo", "<h1>GNAP CAEP RISC demo</h1>"+problem+link, nil)
}

func (d *demoServer) login(w http.ResponseWriter, r *http.Request) {
	client, err := d.gnap()
	if err != nil {
		d.html(w, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>"+html.EscapeString(err.Error())+"</p><p><a href=\"/\">Start again</a></p>", nil)
		return
	}
	started, err := client.RequestGrant()
	if err != nil {
		d.html(w, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>"+html.EscapeString(err.Error())+"</p><p><a href=\"/\">Start again</a></p>", nil)
		return
	}
	if started.Grant != nil {
		d.place(w, started.Grant, "")
		return
	}
	pending := d.seal(map[string]any{"ids": []string{started.Pending.ID}})
	secure := ""
	if strings.HasPrefix(client.Config.FinishURI, "https:") {
		secure = "; Secure"
	}
	w.Header().Set("location", started.RedirectURL)
	w.Header().Set("set-cookie", pendingCookie+"="+pending+"; Path=/callback; Max-Age=600; HttpOnly; SameSite=Lax"+secure)
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(http.StatusFound)
}

func (d *demoServer) callback(w http.ResponseWriter, r *http.Request) {
	pending := d.unseal(cookieValue(r, pendingCookie))
	var ids []string
	if pending != nil {
		if list, ok := pending["ids"].([]any); ok {
			for _, item := range list {
				if text, ok := item.(string); ok {
					ids = append(ids, text)
				}
			}
		}
	}
	flat := map[string]string{}
	for key, values := range r.URL.Query() {
		if len(values) > 0 {
			flat[key] = values[0]
		}
	}
	clear := pendingCookie + "=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax"
	client, err := d.gnap()
	if err != nil {
		d.html(w, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>"+html.EscapeString(err.Error())+"</p><p><a href=\"/\">Start again</a></p>", map[string][]string{"set-cookie": {clear}})
		return
	}
	done, err := client.FinishRedirect(flat, ids)
	if err != nil || done.Grant.Subject == nil {
		if err == nil {
			err = fmt.Errorf("the grant has no subject")
		}
		fmt.Println("sign-in refused:", err)
		d.html(w, 400, "Sign-in failed", "<h1>Sign-in failed</h1><p>"+html.EscapeString(err.Error())+"</p><p><a href=\"/\">Start again</a></p>", map[string][]string{"set-cookie": {clear}})
		return
	}
	d.place(w, done.Grant, clear)
	d.watch(done.Grant, done.Grant.Subject)
}

func (d *demoServer) place(w http.ResponseWriter, grant *gnap.Grant, extra string) {
	local := randomToken()
	d.mu.Lock()
	d.sessions[local] = sessionRecord{person: grant.Subject, grant: grant, started: time.Now()}
	d.mu.Unlock()
	cookies := []string{sessionCookie + "=" + d.seal(map[string]any{"id": local}) + "; Path=/; HttpOnly; SameSite=Lax" + d.secure()}
	if extra != "" {
		cookies = append(cookies, extra)
	}
	w.Header().Set("location", "/")
	w.Header().Set("cache-control", "no-store")
	for _, cookie := range cookies {
		w.Header().Add("set-cookie", cookie)
	}
	w.WriteHeader(http.StatusSeeOther)
}

func (d *demoServer) logout(w http.ResponseWriter, r *http.Request) {
	opened := d.unseal(cookieValue(r, sessionCookie))
	if opened != nil {
		id, _ := opened["id"].(string)
		d.mu.Lock()
		session, ok := d.sessions[id]
		delete(d.sessions, id)
		receiver := d.receiver
		d.mu.Unlock()
		if ok && receiver != nil {
			if id := trackedID(session.grant); id != "" {
				receiver.Untrack(id)
			}
		}
		if ok {
			if client, err := d.gnap(); err == nil {
				if err := client.Revoke(session.grant); err != nil {
					fmt.Println("revoke:", err)
				}
			}
		}
	}
	w.Header().Set("location", "/")
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("set-cookie", sessionCookie+"=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"+d.secure())
	w.WriteHeader(http.StatusSeeOther)
}

func (d *demoServer) push(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	client, err := d.gnap()
	if err != nil {
		writeErr(w, err)
		return
	}
	var body any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			writeErr(w, err)
			return
		}
	}
	done, err := client.FinishPush(body)
	if err != nil {
		writeErr(w, err)
		return
	}
	if done.Grant.Subject != nil {
		d.watch(done.Grant, done.Grant.Subject)
	}
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func writeErr(w http.ResponseWriter, err error) {
	raw, _ := json.Marshal(map[string]string{"error": err.Error()})
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(400)
	_, _ = w.Write(raw)
}

func (d *demoServer) signalsWanted() map[string]any {
	raw, err := os.ReadFile(d.configPath)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	if doc["signals"] == false {
		return nil
	}
	ssf, _ := doc["ssf"].(map[string]any)
	if ssf == nil || ssf["transmitter"] == nil || ssf["transmitter"] == "" {
		return nil
	}
	return ssf
}

// secure is "; Secure" when the demo is served over https: the public URL says so, or the client's
// finish URI does.
func (d *demoServer) secure() string {
	if strings.HasPrefix(strings.ToLower(d.publicURL), "https:") {
		return "; Secure"
	}
	if client := d.tryClient(); client != nil && client.Config != nil && strings.HasPrefix(strings.ToLower(client.Config.FinishURI), "https:") {
		return "; Secure"
	}
	return ""
}

// watch tracks a signed-in person on the receiver, starting the receiver at the first sign-in.
func (d *demoServer) watch(grant *gnap.Grant, person *gnap.Person) {
	if receiver := d.receiverOnce(d.startReceiver); receiver != nil {
		receiver.Track(tracked(grant, person))
	}
}

// receiverOnce answers the running receiver, or starts one with start. Concurrent first sign-ins
// wait for that one start and share its receiver; a start that fails is tried again at the next
// sign-in.
func (d *demoServer) receiverOnce(start func() *gnap.SignalsReceiver) *gnap.SignalsReceiver {
	d.receiverMu.Lock()
	defer d.receiverMu.Unlock()
	d.mu.Lock()
	running := d.receiver
	d.mu.Unlock()
	if running != nil {
		return running
	}
	return start()
}

// receiverGrant is the application's own client-only grant, requested at the first poll and rotated
// when it is about to expire. Single-flight: concurrent polls share one request or rotation.
func (d *demoServer) receiverGrant(client *gnap.Client) (*gnap.Grant, error) {
	d.ssfMu.Lock()
	defer d.ssfMu.Unlock()
	if d.ssfGrant != nil {
		fresh, err := client.EnsureFresh(d.ssfGrant)
		if err == nil {
			d.ssfGrant = fresh
			return fresh, nil
		}
		fmt.Println("ssf: the application's grant could not be rotated; asking for a new one:", err)
		d.ssfGrant = nil
	}
	grant, err := client.RequestClientGrant([]any{"ssf.read", "ssf.manage"})
	if err != nil {
		return nil, err
	}
	d.ssfGrant = grant
	return grant, nil
}

// dropReceiverGrant forgets the application's grant after the transmitter answered it 401 (revoked,
// expired or finalized), so the next Shared Signals call requests a new one.
func (d *demoServer) dropReceiverGrant() {
	d.ssfMu.Lock()
	defer d.ssfMu.Unlock()
	if d.ssfGrant != nil {
		fmt.Println("ssf: the transmitter refused the application's grant (401); requesting a new one")
	}
	d.ssfGrant = nil
}

// startReceiver builds and starts the receiver. Called under receiverMu only.
func (d *demoServer) startReceiver() *gnap.SignalsReceiver {
	wanted := d.signalsWanted()
	if wanted == nil {
		d.mu.Lock()
		d.receiverState = "not configured (signals are off, or no ssf.transmitter)"
		d.mu.Unlock()
		return nil
	}
	interval := 5000
	switch n := wanted["pollIntervalMs"].(type) {
	case float64:
		if n != 0 {
			interval = int(n)
		}
	case json.Number:
		if f, err := n.Float64(); err == nil && f != 0 {
			interval = int(f)
		}
	}
	transmitter, _ := wanted["transmitter"].(string)
	client, err := d.gnap()
	if err != nil {
		return nil
	}
	tlsOpt, err := client.TLS()
	if err != nil {
		fmt.Println("ssf: not started:", err)
		return nil
	}
	receiver, err := gnap.NewSignalsReceiver(transmitter, func(ids []string, event *gnap.SignalEvent) {
		d.endTracked(ids)
	}, gnap.ReceiverOpt{
		TLS: tlsOpt,
		// Every transmitter call carries the application's own grant, never a person's: one
		// person signing out or their grant expiring must not cut the stream off for everybody.
		Headers: func(request gnap.SSFRequest) map[string]string {
			current, err := d.gnap()
			if err != nil {
				return map[string]string{}
			}
			grant, err := d.receiverGrant(current)
			if err != nil {
				fmt.Println("ssf: the application's grant:", err)
				return map[string]string{}
			}
			var body *string
			if request.Body != "" {
				text := request.Body
				body = &text
			}
			headers, err := current.AuthorizationHeaders(grant, request.Method, request.URL, body)
			if err != nil {
				return map[string]string{}
			}
			return headers
		},
		// A 401 means the transmitter no longer takes the cached grant: drop it, and the
		// receiver's retry asks Headers again, which requests a new one.
		OnUnauthorized: func(gnap.SSFRequest) { d.dropReceiverGrant() },
		PollIntervalMs: interval,
	})
	if err != nil {
		fmt.Println("ssf: not started:", err)
		return nil
	}
	receiver.On("*", d.remember)
	if client.Config != nil {
		receiver.SetAddSubjects(client.Config.AddSubjects)
	}
	usePep(receiver, client)
	if err := receiver.Start(); err != nil {
		fmt.Println("ssf: not started:", err)
		d.mu.Lock()
		d.receiverState = "not running: " + err.Error()
		d.mu.Unlock()
		return nil
	}
	d.mu.Lock()
	d.receiver = receiver
	d.receiverState = fmt.Sprintf("polling stream %v at %s", receiver.Stream()["stream_id"], transmitter)
	d.mu.Unlock()
	return receiver
}

func tracked(grant *gnap.Grant, person *gnap.Person) gnap.TrackedSession {
	local := grant.GrantID
	if local == "" && person != nil {
		local = person.Sub
	}
	var expires *float64
	if grant.ExpiresAt != nil {
		value := *grant.ExpiresAt
		expires = &value
	}
	return gnap.TrackedFromPerson(local, person, expires)
}

func (d *demoServer) session(r *http.Request) *sessionRecord {
	opened := d.unseal(cookieValue(r, sessionCookie))
	if opened == nil {
		return nil
	}
	id, _ := opened["id"].(string)
	d.mu.Lock()
	defer d.mu.Unlock()
	record, ok := d.sessions[id]
	if !ok {
		return nil
	}
	return &record
}

func cookieValue(r *http.Request, name string) string {
	for _, part := range strings.Split(r.Header.Get("cookie"), ";") {
		item := strings.TrimSpace(part)
		if strings.HasPrefix(item, name+"=") {
			return item[len(name)+1:]
		}
	}
	return ""
}

func (d *demoServer) seal(payload map[string]any) string {
	raw, _ := json.Marshal(payload)
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, d.secret)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + fmt.Sprintf("%x", mac.Sum(nil))
}

func (d *demoServer) unseal(token string) map[string]any {
	dot := strings.LastIndex(token, ".")
	if token == "" || dot <= 0 {
		return nil
	}
	raw := token[:dot]
	macText := token[dot+1:]
	mac := hmac.New(sha256.New, d.secret)
	_, _ = mac.Write([]byte(raw))
	if !hmac.Equal([]byte(fmt.Sprintf("%x", mac.Sum(nil))), []byte(macText)) {
		return nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(decoded, &doc); err != nil {
		return nil
	}
	return doc
}

func randomToken() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func redirectsFor(finishURI, displayURI, publicURL string, given bool, port string) map[string]string {
	out := map[string]string{}
	if finishURI != "" {
		out["finishUri"] = finishURI
	}
	if displayURI != "" {
		out["displayUri"] = displayURI
	}
	if given && publicURL != "" {
		base, err := url.Parse(publicURL + "/")
		if err != nil {
			return out
		}
		move := func(value string) string {
			if value == "" {
				return value
			}
			next, err := url.Parse(value)
			if err != nil {
				return value
			}
			path := next.Path
			if path == "" {
				path = "/"
			}
			return (&url.URL{Scheme: base.Scheme, Host: base.Host, Path: path, RawQuery: next.RawQuery, Fragment: next.Fragment}).String()
		}
		if finishURI != "" {
			out["finishUri"] = move(finishURI)
		}
		if displayURI != "" {
			out["displayUri"] = move(displayURI)
		}
		return out
	}
	if port != "" {
		if finishURI != "" {
			out["finishUri"] = onPort(finishURI, port)
		}
		if displayURI != "" {
			out["displayUri"] = onPort(displayURI, port)
		}
	}
	return out
}

func onPort(raw, port string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return raw
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return raw
	}
	shown := parsed.Hostname()
	if strings.Contains(shown, ":") && !strings.HasPrefix(shown, "[") {
		shown = "[" + shown + "]"
	}
	parsed.Host = shown + ":" + port
	return parsed.String()
}
