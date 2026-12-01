// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package gnap

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/rcbj/iya-pep-go"
)

// The embedded PEP, compiled with the iyapep build tag (pep_hook.go).

// SubjectFor is the PEP's subject for the person a GNAP grant names. No request header is read.
// A claim that cannot be written as JSON is an error, and Decide answers Unavailable for it.
func SubjectFor(person *Person) (pep.Subject, error) {
	return pep.Subject{}.UserOf(SubjectID(person), claimsOf(person))
}

func claimsOf(person *Person) map[string]any {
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
	return claims
}

// policyGuard is the embedded PEP surface the receiver uses. *pep.Pep satisfies it.
type policyGuard interface {
	Config() *pep.PepConfig
	SetEventStream(*pep.EventStream)
	OnPolicyEvent(pep.Node) bool
}

// guardEvents is a policyGuard as pepEvents (pep_hook.go).
type guardEvents struct{ g policyGuard }

func (e guardEvents) wantsEvents() bool { return wantsEvents(e.g) }

func (e guardEvents) application() string {
	cfg := e.g.Config()
	if cfg == nil {
		return ""
	}
	return cfg.Application
}

func (e guardEvents) onPolicyEvent(payload any) {
	if built, ok := e.g.(*pep.Pep); ok {
		mapped, _ := payload.(map[string]any)
		built.OnPolicyEventMap(mapped)
		return
	}
	node, err := pep.NodeOf(payload)
	if err != nil {
		node = pep.ObjectNode(pep.NewObject())
	}
	e.g.OnPolicyEvent(node)
}

func (e guardEvents) setEventStream(state string) {
	stream := pep.EventStream(state)
	e.g.SetEventStream(&stream)
}

// UsePep attaches the embedded PEP whose policy events ride this stream. Call it before Start.
// A PEP that does not want events (not local, and no permit cache) is ignored.
func (r *SignalsReceiver) UsePep(guard policyGuard) {
	if built, ok := guard.(*pep.Pep); guard == nil || (ok && built == nil) {
		r.usePep(nil)
		return
	}
	r.usePep(guardEvents{g: guard})
}

// pepGuard is iya-pep-go's PEP as embeddedPEP (pep_hook.go).
type pepGuard struct{ p *pep.Pep }

func (g *pepGuard) Start() error {
	if err := g.p.Start(); err != nil {
		return pepFail(err)
	}
	return nil
}

// Pep is the embedded PEP Resolve built, or nil when the configuration has no pep section.
func (c *Config) Pep() *pep.Pep {
	if c == nil {
		return nil
	}
	if guard, ok := c.embedded.(*pepGuard); ok && guard != nil {
		return guard.p
	}
	return nil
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
		"name":           status.Name,
		"mode":           mode,
		"registered":     status.Registered,
		"holdsPolicy":    status.HoldsPolicy,
		"policyCount":    status.PolicyCount,
		"decisions":      status.Decisions,
		"allowed":        status.Allowed,
		"refused":        status.Refused,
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

func buildPep(section any, grantEndpoint, application string, signals bool, tlsCA, baseDir string, clientKey *ClientKey) (embeddedPEP, error) {
	mapped, ok := AsMap(section)
	if !ok || mapped == nil {
		return nil, fail("config", "pep must be an object")
	}
	given := make(map[string]any, len(mapped)+2)
	for key, value := range mapped {
		given[key] = value
	}
	if _, present := given["signals"]; !present {
		given["signals"] = signals
	}
	if _, present := given["tlsCa"]; !present && strings.Contains(tlsCA, "-----BEGIN") {
		given["tlsCa"] = tlsCA
	}
	if key, isText := given["assertionKey"].(string); isText && key != "" && !filepath.IsAbs(key) {
		base := baseDir
		if base == "" {
			base = "."
		}
		abs, absErr := filepath.Abs(filepath.Join(base, key))
		if absErr != nil {
			return nil, failCause("config", absErr.Error(), absErr)
		}
		given["assertionKey"] = abs
	}
	cfg, err := new(pep.PepConfig).FromMap(given, DefaultPDPURL(grantEndpoint), application)
	if err != nil {
		return nil, pepFail(err)
	}
	built, err := pep.Create(cfg)
	if err != nil {
		return nil, pepFail(err)
	}
	if sameInstanceKey(clientKey, built) {
		built.Close()
		return nil, fail("config", SameKeyMessage)
	}
	return &pepGuard{p: built}, nil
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
	if guard, ok := c.embedded.(*pepGuard); ok && guard != nil {
		return guard.p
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
	embedded := c.Pep()
	if embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	subject, err := SubjectFor(person)
	if err != nil {
		return pep.Unavailable("the grant's claims cannot be sent: " + err.Error())
	}
	return embedded.Decide(subject, access)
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
