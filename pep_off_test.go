// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package gnap

import (
	"strings"
	"testing"
)

// Without the iyapep tag a pep section is refused at load, with a message
// naming the tag, and a configuration without one works and links no PEP.
func TestAPepSectionWithoutTheTagIsRefused(t *testing.T) {
	clientKey, err := CreateSelfSignedKeyPair("app", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]any{
		"grantEndpoint": "https://sts.example/realm/acme/gnap",
		"application":   "app",
		"privateKey":    clientKey.PrivateKeyPEM,
		"keyProof":      "httpsig",
		"pep":           map[string]any{"name": "pep-test", "assertionKey": "/nowhere/pep.pem"},
	}
	_, err = Resolve(raw, t.TempDir())
	ge, ok := err.(*Error)
	if !ok || ge.Code != "config" || !strings.Contains(err.Error(), "-tags iyapep") {
		t.Fatalf("%v", err)
	}
	delete(raw, "pep")
	cfg, err := Resolve(raw, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.embedded != nil {
		t.Fatal("a build without the tag holds a PEP")
	}
	client, err := New(cfg)
	if err != nil || client.embedded != nil {
		t.Fatal(client, err)
	}
}
