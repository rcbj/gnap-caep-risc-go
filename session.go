// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

// TrackedSession is one local session that a signal can end.
type TrackedSession struct {
	LocalID    string
	Person     string
	Email      string
	IDPSession string
	ExpiresAt  *float64
	// CreatedAt is when the session was first tracked (Unix
	// milliseconds), set by Track when left 0; an event ends only sessions
	// created by its time. 0 is not known, and counts as created before.
	CreatedAt float64
}

// TrackedFromPerson copies the identifiers a grant subject can be found by.
func TrackedFromPerson(localID string, person *Person, expiresAt *float64) TrackedSession {
	session := TrackedSession{LocalID: localID, ExpiresAt: expiresAt}
	if person != nil {
		session.Person = person.Sub
		if person.EmailVerified {
			// An address is matched only when it was verified, so an
			// unverified one never names another person's sessions.
			session.Email = person.Email
		}
		session.IDPSession = person.Sid
	}
	return session
}

// sessionNamespace keys the receiver's table of local sessions. Like the
// pending grants, it is held sealed: each session is AES-256-GCM under a
// random key made with the receiver, and every key of the table and of its
// lookups (by local id, subject, email and IdP session) is an HMAC-SHA-256
// under a second random key, never the identifier itself.
const sessionNamespace = "gnap-session"

type indexEntry struct {
	box       []byte
	expiresAt *float64
	// The lookup keys this session is filed under, so removing it needs
	// no decryption.
	person, email, idp string
}

type memoryIndex struct {
	// warn reports a session that could not be held; nil says nothing.
	warn     func(string)
	sealer   *pendingSealer
	sessions map[string]*indexEntry
	lookups  map[string]map[string]struct{}
	order    []string
	max      int
}

func newMemoryIndex() *memoryIndex {
	sealer, err := newPendingSealer()
	if err != nil {
		// crypto/rand does not fail on the platforms Go supports; a
		// receiver with no keys cannot hold anything, so this is fatal.
		panic("gnap: the session table could not be keyed: " + err.Error())
	}
	return &memoryIndex{sealer: sealer, sessions: map[string]*indexEntry{}, lookups: map[string]map[string]struct{}{}, max: 100000}
}

func (m *memoryIndex) String() string { return "gnap.memoryIndex{[redacted]}" }

func (m *memoryIndex) GoString() string { return m.String() }

func (m *memoryIndex) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(m.String())) }

func (m *memoryIndex) slot(localID string) string {
	return m.sealer.slotIn(sessionNamespace, "l\x00"+localID)
}

func (m *memoryIndex) lookupKey(kind, value string) string {
	if value == "" {
		return ""
	}
	return m.sealer.slotIn(sessionNamespace, kind+"\x00"+value)
}

func normalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func (m *memoryIndex) file(key, slot string) {
	if key == "" {
		return
	}
	set := m.lookups[key]
	if set == nil {
		set = map[string]struct{}{}
		m.lookups[key] = set
	}
	set[slot] = struct{}{}
}

func (m *memoryIndex) unfile(key, slot string) {
	if set := m.lookups[key]; set != nil {
		delete(set, slot)
		if len(set) == 0 {
			delete(m.lookups, key)
		}
	}
}

func (m *memoryIndex) add(session TrackedSession) {
	slot := m.slot(session.LocalID)
	if _, exists := m.sessions[slot]; !exists && len(m.sessions) >= m.max {
		now := float64(time.Now().UnixMilli())
		for key, value := range m.sessions {
			if value.expiresAt != nil && *value.expiresAt <= now {
				m.removeSlot(key)
			}
		}
		for len(m.sessions) >= m.max && len(m.order) > 0 {
			m.removeSlot(m.order[0])
		}
	}
	session.Email = normalEmail(session.Email)
	if session.ExpiresAt != nil && (math.IsNaN(*session.ExpiresAt) || math.IsInf(*session.ExpiresAt, 0)) {
		// Not a time: the session does not expire, as with nil.
		session.ExpiresAt = nil
	}
	plain, err := json.Marshal(session)
	if err != nil {
		if m.warn != nil {
			m.warn("ssf: a tracked session could not be held: " + err.Error())
		}
		return
	}
	box, err := m.sealer.sealIn(sessionNamespace, slot, plain)
	wipe(plain)
	if err != nil {
		return
	}
	if old, exists := m.sessions[slot]; exists {
		m.unfile(old.person, slot)
		m.unfile(old.email, slot)
		m.unfile(old.idp, slot)
	} else {
		m.order = append(m.order, slot)
	}
	entry := &indexEntry{
		box:       box,
		expiresAt: session.ExpiresAt,
		person:    m.lookupKey("p", session.Person),
		email:     m.lookupKey("e", session.Email),
		idp:       m.lookupKey("i", session.IDPSession),
	}
	m.sessions[slot] = entry
	m.file(entry.person, slot)
	m.file(entry.email, slot)
	m.file(entry.idp, slot)
}

func (m *memoryIndex) open(slot string) (TrackedSession, bool) {
	entry, ok := m.sessions[slot]
	if !ok {
		return TrackedSession{}, false
	}
	plain, err := m.sealer.openIn(sessionNamespace, slot, entry.box)
	if err != nil {
		return TrackedSession{}, false
	}
	defer wipe(plain)
	var session TrackedSession
	if json.Unmarshal(plain, &session) != nil {
		return TrackedSession{}, false
	}
	return session, true
}

func (m *memoryIndex) get(localID string) (TrackedSession, bool) {
	return m.open(m.slot(localID))
}

func (m *memoryIndex) snapshot() []TrackedSession {
	out := make([]TrackedSession, 0, len(m.order))
	for _, slot := range m.order {
		if session, ok := m.open(slot); ok {
			out = append(out, session)
		}
	}
	return out
}

func (m *memoryIndex) remove(localID string) {
	m.removeSlot(m.slot(localID))
}

func (m *memoryIndex) removeSlot(slot string) {
	entry, ok := m.sessions[slot]
	if !ok {
		return
	}
	m.unfile(entry.person, slot)
	m.unfile(entry.email, slot)
	m.unfile(entry.idp, slot)
	delete(m.sessions, slot)
	next := m.order[:0]
	for _, id := range m.order {
		if id != slot {
			next = append(next, id)
		}
	}
	m.order = next
}

// find opens only the sessions filed under a lookup key, in no set order.
func (m *memoryIndex) find(key string) []TrackedSession {
	if key == "" {
		return nil
	}
	now := float64(time.Now().UnixMilli())
	var out []TrackedSession
	slots := make([]string, 0, len(m.lookups[key]))
	for slot := range m.lookups[key] {
		slots = append(slots, slot)
	}
	for _, slot := range slots {
		entry := m.sessions[slot]
		if entry.expiresAt != nil && *entry.expiresAt <= now {
			m.removeSlot(slot)
			continue
		}
		if session, ok := m.open(slot); ok {
			out = append(out, session)
		}
	}
	return out
}

func localIDs(sessions []TrackedSession) []string {
	var out []string
	for _, session := range sessions {
		out = append(out, session.LocalID)
	}
	return out
}

func (m *memoryIndex) byPerson(person string) []string {
	return localIDs(m.find(m.lookupKey("p", person)))
}

func (m *memoryIndex) byEmail(email string) []string {
	return localIDs(m.find(m.lookupKey("e", normalEmail(email))))
}

func (m *memoryIndex) byIDP(idp string) []string {
	return localIDs(m.find(m.lookupKey("i", idp)))
}
