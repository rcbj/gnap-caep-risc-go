// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/rcbj/iya-pep-go"
)

// SameKeyMessage is the refusal when pep.assertionKey is this client's instance key.
const SameKeyMessage = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own"

const revokedRemembered = 10000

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

// SubjectFor is the PEP's subject for the person a GNAP grant names. No request header is read.
func SubjectFor(person *Person) pep.Subject {
	return pep.Subject{}.User(SubjectID(person), claimsObject(person))
}

func claimsObject(person *Person) *pep.Object {
	claims := map[string]any{}
	if person != nil {
		for key, value := range person.Claims {
			claims[key] = value
		}
		if _, present := claims["acr"]; !present && person.Acr != "" {
			claims["acr"] = person.Acr
		}
		if _, present := claims["amr"]; !present && len(person.Amr) > 0 {
			items := make([]any, len(person.Amr))
			for i, item := range person.Amr {
				items[i] = item
			}
			claims["amr"] = items
		}
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return pep.NewObject()
	}
	obj, ok := pep.ParseObject(string(raw))
	if !ok || obj == nil {
		return pep.NewObject()
	}
	return obj
}

// WantsEvents reports whether a receiver given this PEP asks for pep-policies-changed.
func WantsEvents(built *pep.Pep) bool {
	if built == nil {
		return false
	}
	return wantsEvents(built)
}

func wantsEvents(guard policyGuard) bool {
	if guard == nil {
		return false
	}
	cfg := guard.Config()
	if cfg == nil {
		return false
	}
	return cfg.Mode == pep.ModeLocal || cfg.PermitCacheMS > 0
}

// MakeAccess is an access Decide accepts.
func MakeAccess(action, resourceType, resourceID string) pep.Access {
	return pep.Access{}.Of(action, resourceType, resourceID)
}

// StatusView is the camelCase fields GET /live-status reads. It holds no secret.
func StatusView(built *pep.Pep) map[string]any {
	if built == nil {
		return map[string]any{}
	}
	status := built.Status()
	mode := status.Mode.AsString()
	if mode == "" && built.Config() != nil {
		mode = built.Config().Mode.AsString()
	}
	return map[string]any{
		"mode":           mode,
		"registered":     status.Registered,
		"holdsPolicy":    status.HoldsPolicy,
		"policyCount":    status.PolicyCount,
		"eventsReceived": status.EventsReceived,
		"syncToken":      status.SyncToken,
		"lastError":      status.LastError,
	}
}

func pepFail(err error) *Error {
	if err == nil {
		return nil
	}
	if ge := asError(err); ge != nil {
		return ge
	}
	var pe *pep.PepException
	if errors.As(err, &pe) {
		detail := strings.TrimSpace(pe.Detail())
		if detail == "" {
			detail = strings.TrimSpace(pe.Error())
		}
		if detail == "" {
			detail = "the PEP rejected the configuration"
		}
		return failCause("config", detail, err)
	}
	text := strings.TrimSpace(err.Error())
	if text == "" {
		text = "the PEP rejected the configuration"
	}
	return failCause("config", text, err)
}

func buildPep(section any, grantEndpoint, application string, signals bool, tlsCA, baseDir string, clientKey *ClientKey) (*pep.Pep, error) {
	mapped, ok := AsMap(section)
	if !ok {
		return nil, fail("config", "pep must be an object")
	}
	raw, err := json.Marshal(mapped)
	if err != nil {
		return nil, failCause("config", "pep must be an object", err)
	}
	obj, ok := pep.ParseObject(string(raw))
	if !ok || obj == nil {
		return nil, fail("config", "pep must be an object")
	}
	if _, present := obj.Get("signals"); !present {
		obj.Set("signals", pep.BoolNode(signals))
	}
	if _, present := obj.Get("tlsCa"); !present && strings.Contains(tlsCA, "-----BEGIN") {
		obj.Set("tlsCa", pep.StringNode(tlsCA))
	}
	if node, present := obj.Get("assertionKey"); present && node.IsText() && node.Str != "" && !filepath.IsAbs(node.Str) {
		base := baseDir
		if base == "" {
			base = "."
		}
		abs, absErr := filepath.Abs(filepath.Join(base, node.Str))
		if absErr != nil {
			return nil, failCause("config", absErr.Error(), absErr)
		}
		obj.Set("assertionKey", pep.StringNode(abs))
	}
	cfg, err := (*pep.PepConfig)(nil).FromJSON(obj, DefaultPDPURL(grantEndpoint), application)
	if err != nil {
		return nil, pepFail(err)
	}
	built, err := pep.Create(cfg)
	if err != nil {
		return nil, pepFail(err)
	}
	if sameInstanceKey(clientKey, built) {
		return nil, fail("config", SameKeyMessage)
	}
	return built, nil
}

func sameInstanceKey(clientKey *ClientKey, built *pep.Pep) bool {
	if clientKey == nil || built == nil {
		return false
	}
	pemText, err := clientKey.PrivatePEM()
	if err != nil || pemText == "" {
		return false
	}
	thumb, ok := pep.PEMThumbprint(pemText)
	if !ok || thumb == "" {
		return false
	}
	pepThumb := built.KeyThumbprint()
	return pepThumb != "" && thumb == pepThumb
}

// Pep is the embedded PEP, or nil when the configuration has no pep section.
func (c *Client) Pep() *pep.Pep {
	if c == nil {
		return nil
	}
	return c.embedded
}

func (c *Client) startPep() error {
	if c == nil || c.embedded == nil {
		return nil
	}
	if err := c.embedded.Start(); err != nil {
		return pepFail(err)
	}
	return nil
}

// Decide answers one access for a person. It does not return an error.
// With no pep section the answer is unavailable.
func (c *Client) Decide(person *Person, access pep.Access) (decision pep.Decision) {
	defer func() {
		if recovered := recover(); recovered != nil {
			why := strings.TrimSpace(toString(recovered))
			if why == "" {
				why = "the PEP could not decide"
			}
			decision = pep.Unavailable(why)
		}
	}()
	if person == nil {
		return pep.Deny("the grant names no subject")
	}
	if c == nil || c.embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	return c.embedded.Decide(SubjectFor(person), access)
}

// DecideGrant is Decide for a grant's subject. An ended grant is denied without asking.
func (c *Client) DecideGrant(grant *Grant, access pep.Access) pep.Decision {
	if grant == nil || grant.Subject == nil {
		return pep.Deny("the grant names no subject")
	}
	if grant.Continuation != nil && c.revokedContains(grant.Continuation.URI) {
		return pep.Deny("the grant was revoked")
	}
	if grant.ExpiresAt != nil && *grant.ExpiresAt <= float64(time.Now().UnixMilli()) {
		return pep.Deny("the grant's access token has expired")
	}
	return c.Decide(grant.Subject, access)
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
