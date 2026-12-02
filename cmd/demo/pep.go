// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package main

import "github.com/rcbj/gnap-caep-risc-go"

// The demo's protected resources, with the embedded PEP compiled in (the
// iyapep build tag; the demo image builds with it). pep_off.go is the build
// without.

func hasPep(client *gnap.Client) bool { return client != nil && client.Pep() != nil }

func pepView(client *gnap.Client) map[string]any { return gnap.StatusView(client.Pep()) }

func pepStatus(client *gnap.Client) any {
	if !hasPep(client) {
		return nil
	}
	return client.Pep().Status()
}

// pepDecide is the HTTP status the PEP chose for the grant's subject (200 for
// a Permit, 403 for anything else) and why.
func pepDecide(client *gnap.Client, grant *gnap.Grant, action, resourceType, resourceID string) (int, string) {
	decision := client.DecideGrant(grant, gnap.MakeAccess(action, resourceType, resourceID))
	return decision.HTTPStatus(), decision.Why()
}

func usePep(receiver *gnap.SignalsReceiver, client *gnap.Client) {
	if hasPep(client) {
		receiver.UsePep(client.Pep())
	}
}
