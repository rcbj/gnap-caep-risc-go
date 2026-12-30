// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"fmt"
	"strings"
)

// Redaction: no access token, continuation or manage token, interaction
// nonce or private key is printed by fmt, whatever the verb (%v, %+v, %#v,
// %s, %q). Each type that holds one implements fmt.Formatter, Stringer and
// GoStringer. JSON is left alone on purpose: an application that keeps a
// Grant in its own session store may serialise it with encoding/json.

const redacted = "[redacted]"

func secretField(name, value string) string {
	if value == "" {
		return name + ":"
	}
	return name + ":" + redacted
}

func writeRedacted(f fmt.State, text string) {
	_, _ = f.Write([]byte(text))
}

func (c Continuation) String() string {
	return "gnap.Continuation{URI:" + c.URI + " " + secretField("AccessToken", c.AccessToken) + "}"
}

func (c Continuation) GoString() string { return c.String() }

func (c Continuation) Format(f fmt.State, _ rune) { writeRedacted(f, c.String()) }

func optionalString(value fmt.Stringer, present bool) string {
	if !present {
		return "<nil>"
	}
	return value.String()
}

func (g Grant) String() string {
	subject := "<nil>"
	if g.Subject != nil {
		subject = g.Subject.Sub
	}
	parts := []string{
		secretField("AccessToken", g.AccessToken),
		fmt.Sprintf("Bearer:%v", g.Bearer),
		"Manage:" + optionalString(g.Manage, g.Manage != nil),
		"Continuation:" + optionalString(g.Continuation, g.Continuation != nil),
		"GrantID:" + g.GrantID,
		"Subject:" + subject,
	}
	if g.ExpiresAt != nil {
		parts = append(parts, fmt.Sprintf("ExpiresAt:%v", *g.ExpiresAt))
	}
	return "gnap.Grant{" + strings.Join(parts, " ") + "}"
}

func (g Grant) GoString() string { return g.String() }

func (g Grant) Format(f fmt.State, _ rune) { writeRedacted(f, g.String()) }

func (p Pending) String() string {
	return "gnap.Pending{" + strings.Join([]string{
		secretField("ID", p.ID),
		secretField("ClientNonce", p.ClientNonce),
		secretField("ServerNonce", p.ServerNonce),
		"Continuation:" + optionalString(p.Continuation, p.Continuation != nil),
		"GrantEndpoint:" + p.GrantEndpoint,
	}, " ") + "}"
}

func (p Pending) GoString() string { return p.String() }

func (p Pending) Format(f fmt.State, _ rune) { writeRedacted(f, p.String()) }

func (k *ClientKey) String() string {
	if k == nil {
		return "gnap.ClientKey(nil)"
	}
	return "gnap.ClientKey{Proof:" + k.Proof + " Alg:" + k.Alg + " Kid:" + k.Kid + " Thumb:" + k.Thumb + " Private:" + redacted + "}"
}

func (k *ClientKey) GoString() string { return k.String() }

func (k *ClientKey) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

func (k *KeyPair) String() string {
	if k == nil {
		return "gnap.KeyPair(nil)"
	}
	return "gnap.KeyPair{Fingerprint:" + k.Fingerprint + " Private:" + redacted + "}"
}

func (k *KeyPair) GoString() string { return k.String() }

func (k *KeyPair) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

func (k *signingKey) String() string { return "gnap.signingKey{" + redacted + "}" }

func (k *signingKey) GoString() string { return k.String() }

func (k *signingKey) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

// The client holds its key and the pending grants; it prints as its
// application and grant endpoint only.
func (c *Client) String() string {
	if c == nil || c.Config == nil {
		return "gnap.Client(nil)"
	}
	return "gnap.Client{Application:" + c.Config.Application + " GrantEndpoint:" + c.Config.GrantEndpoint + " secrets:" + redacted + "}"
}

func (c *Client) GoString() string { return c.String() }

func (c *Client) Format(f fmt.State, _ rune) { writeRedacted(f, c.String()) }

// The configuration holds the client key and, with the iyapep tag, the
// embedded PEP and its key.
func (c *Config) String() string {
	if c == nil {
		return "gnap.Config(nil)"
	}
	return "gnap.Config{Application:" + c.Application + " GrantEndpoint:" + c.GrantEndpoint + " Key:" + c.Key.String() + "}"
}

func (c *Config) GoString() string { return c.String() }

func (c *Config) Format(f fmt.State, _ rune) { writeRedacted(f, c.String()) }
