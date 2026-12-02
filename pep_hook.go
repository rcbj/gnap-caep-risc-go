// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"net/url"
	"strings"
)

// The embedded iya-sts PEP is OPTIONAL (rcbj/iya-sts#1206). It is compiled
// only with the build tag iyapep, which is what links
// github.com/rcbj/iya-pep-go: pep.go holds it, and pep_off.go refuses a pep
// section in a build without it, as the Rust library refuses one without
// its `pep` feature. This file is what the rest of the library sees of it,
// so nothing outside pep.go names the package.

// pepTag is the build tag that compiles the embedded PEP.
const pepTag = "iyapep"

// policiesChangedEvent is the Shared Signals event that tells the PEP its
// policies changed (iya-pep-go's pep.PoliciesChangedEvent; pep_test.go
// holds the two equal).
const policiesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed"

// What the host's signal stream can do for the PEP (iya-pep-go's
// pep.EventStream values).
const (
	pepStreamRequested = "requested"
	pepStreamExcluded  = "excluded"
	pepStreamDown      = "down"
)

// SameKeyMessage is the refusal when pep.assertionKey is this client's instance key.
const SameKeyMessage = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own"

const revokedRemembered = 10000

// embeddedPEP is the PEP as the client holds it.
type embeddedPEP interface {
	Start() error
}

// pepEvents is the PEP as the signals receiver uses it.
type pepEvents interface {
	// wantsEvents: local mode, or a central Permit cache, is helped by
	// pep-policies-changed.
	wantsEvents() bool
	// application is the application the PEP is bound to.
	application() string
	onPolicyEvent(payload any)
	setEventStream(state string)
}

func (c *Client) startPep() error {
	if c == nil || c.embedded == nil {
		return nil
	}
	return c.embedded.Start()
}

// DefaultPDPURL is the iya-sts base a GNAP grant endpoint belongs to, realm prefix kept.
// https://sts/realm/acme/gnap and https://sts/realm/acme/as/gnap both give
// https://sts/realm/acme. https://sts/gnap gives https://sts. An unparseable URL gives "".
func DefaultPDPURL(grantEndpoint string) string {
	parsed, err := url.Parse(grantEndpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	origin := parsed.Scheme + "://" + parsed.Host
	var segments []string
	for _, part := range strings.Split(parsed.Path, "/") {
		if part != "" {
			segments = append(segments, part)
		}
	}
	if len(segments) >= 2 && segments[0] == "realm" && segments[1] != "" {
		return origin + "/realm/" + segments[1]
	}
	return origin
}

// SubjectID is the id iya-sts's PIP resolves: a non-empty account uid, else the
// assertion's username claim, else preferred_username, else sub (kept even when empty).
func SubjectID(person *Person) string {
	if person == nil {
		return ""
	}
	if person.Uid != nil && *person.Uid != "" {
		return *person.Uid
	}
	if person.Claims != nil {
		if username, ok := person.Claims["username"].(string); ok && username != "" {
			return username
		}
	}
	if person.PreferredUsername != "" {
		return person.PreferredUsername
	}
	return person.Sub
}

// RememberRevoked records a continuation URI DecideGrant treats as revoked.
// The ring keeps 10000 URIs and forgets the oldest.
func (c *Client) RememberRevoked(uri string) {
	if c == nil || uri == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.revoked) >= revokedRemembered {
		c.revoked = append([]string{}, c.revoked[1:]...)
	}
	c.revoked = append(c.revoked, uri)
}

func (c *Client) revokedContains(uri string) bool {
	if uri == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, one := range c.revoked {
		if one == uri {
			return true
		}
	}
	return false
}
