// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

// The library keeps one kind of state that holds a credential: the grants
// whose browser interaction has not finished, each with its continuation
// access token and the two interaction nonces, for TransactionTTLSec. The
// application keeps the grants it is given; the library caches none.
//
// That table is encrypted. Each entry's secrets are sealed with AES-256-GCM
// (crypto/aes, crypto/cipher) under a random 32-byte key made with the
// client and held only in its memory, with a fresh nonce per entry and the
// additional data "iya-token-cache/v1", the namespace and the slot,
// length-prefixed. The table is keyed by an HMAC-SHA-256 of the pending
// identifier under a second random key, never by the identifier.

const (
	cacheAADLabel    = "iya-token-cache/v1"
	pendingNamespace = "gnap-pending"
)

// pendingSealer holds the two random keys. Nothing exports or prints them.
type pendingSealer struct {
	aead  cipher.AEAD
	key   []byte
	index []byte
}

func newPendingSealer() (*pendingSealer, error) {
	key := make([]byte, 32)
	index := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if _, err := rand.Read(index); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &pendingSealer{aead: aead, key: key, index: index}, nil
}

func (s *pendingSealer) String() string { return "gnap.pendingSealer{[redacted]}" }

func (s *pendingSealer) GoString() string { return s.String() }

func (s *pendingSealer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

// slot is the table key for a pending identifier.
func (s *pendingSealer) slot(id string) string {
	return s.slotIn(pendingNamespace, id)
}

// slotIn is the key in a namespace's table for an identifier: an HMAC of
// it, never the identifier.
func (s *pendingSealer) slotIn(namespace, id string) string {
	mac := hmac.New(sha256.New, s.index)
	mac.Write([]byte(namespace + "\x00" + id))
	return namespace + "/" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func pendingAAD(slot string) []byte {
	return aadIn(pendingNamespace, slot)
}

func aadIn(namespace, slot string) []byte {
	var out []byte
	for _, part := range []string{cacheAADLabel, namespace, slot} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

// pendingSecrets are the members of a Pending the table holds sealed.
type pendingSecrets struct {
	ID          string `json:"id"`
	ClientNonce string `json:"cn"`
	ServerNonce string `json:"sn"`
	ContToken   string `json:"ct"`
	// Context is the application's own value, kept with the grant: it is
	// sealed with the rest, and given back as a value of its own type.
	Context json.RawMessage `json:"cx,omitempty"`
}

// sealedPending is one entry: the Pending without its secrets, and them.
type sealedPending struct {
	pending *Pending
	box     []byte
	// contextType is the Go type of Pending.Context, which is not secret,
	// so that open gives back a value of the same type.
	contextType reflect.Type
}

func (s *pendingSealer) seal(slot string, pending *Pending) (sealedPending, error) {
	secrets := pendingSecrets{ID: pending.ID, ClientNonce: pending.ClientNonce, ServerNonce: pending.ServerNonce}
	if pending.Continuation != nil {
		secrets.ContToken = pending.Continuation.AccessToken
	}
	var contextType reflect.Type
	if pending.Context != nil {
		encoded, err := json.Marshal(pending.Context)
		if err != nil {
			return sealedPending{}, errors.New("a pending grant's context must encode as JSON: " + err.Error())
		}
		defer wipe(encoded)
		secrets.Context = encoded
		contextType = reflect.TypeOf(pending.Context)
	}
	plain, err := json.Marshal(secrets)
	if err != nil {
		return sealedPending{}, err
	}
	defer wipe(plain)
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return sealedPending{}, err
	}
	box := append(nonce, s.aead.Seal(nil, nonce, plain, pendingAAD(slot))...)
	stripped := *pending
	stripped.ID, stripped.ClientNonce, stripped.ServerNonce = "", "", ""
	stripped.Context = nil
	if pending.Continuation != nil {
		cont := *pending.Continuation
		cont.AccessToken = ""
		stripped.Continuation = &cont
	}
	return sealedPending{pending: &stripped, box: box, contextType: contextType}, nil
}

var errPendingSeal = errors.New("a pending grant did not open")

// open gives back the whole Pending.
func (s *pendingSealer) open(slot string, entry sealedPending) (*Pending, error) {
	size := s.aead.NonceSize()
	if len(entry.box) < size {
		return nil, errPendingSeal
	}
	plain, err := s.aead.Open(nil, entry.box[:size], entry.box[size:], pendingAAD(slot))
	if err != nil {
		return nil, errPendingSeal
	}
	defer wipe(plain)
	var secrets pendingSecrets
	if json.Unmarshal(plain, &secrets) != nil {
		return nil, errPendingSeal
	}
	whole := *entry.pending
	whole.ID, whole.ClientNonce, whole.ServerNonce = secrets.ID, secrets.ClientNonce, secrets.ServerNonce
	if entry.contextType != nil && len(secrets.Context) > 0 {
		target := reflect.New(entry.contextType)
		err := json.Unmarshal(secrets.Context, target.Interface())
		wipe(secrets.Context)
		if err != nil {
			return nil, errPendingSeal
		}
		whole.Context = target.Elem().Interface()
	}
	if entry.pending.Continuation != nil {
		cont := *entry.pending.Continuation
		cont.AccessToken = secrets.ContToken
		whole.Continuation = &cont
	}
	return &whole, nil
}

// sealIn is the nonce (fresh per call) and the ciphertext of plain, bound
// to its namespace and slot.
func (s *pendingSealer) sealIn(namespace, slot string, plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, s.aead.Seal(nil, nonce, plain, aadIn(namespace, slot))...), nil
}

// openIn gives back what sealIn sealed for that namespace and slot.
func (s *pendingSealer) openIn(namespace, slot string, box []byte) ([]byte, error) {
	size := s.aead.NonceSize()
	if len(box) < size {
		return nil, errPendingSeal
	}
	plain, err := s.aead.Open(nil, box[:size], box[size:], aadIn(namespace, slot))
	if err != nil {
		return nil, errPendingSeal
	}
	return plain, nil
}

// wipe overwrites b. Go copies strings and may move memory, so this is a
// best effort: it shortens the time a plaintext buffer lives, no more.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// destroy lets an entry go. The box is ciphertext under a key held in
// memory only, and a finish may be opening this same entry outside the
// table's lock, so it is not overwritten: dropping the reference is all.
func (e sealedPending) destroy() {}
