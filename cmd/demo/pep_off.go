// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package main

import (
	"net/http"

	"github.com/rcbj/gnap-caep-risc-go"
)

// A demo built without the iyapep tag has no PEP: its protected resources
// are 403, and a pep section in its configuration is refused at load.

func hasPep(*gnap.Client) bool { return false }

func pepView(*gnap.Client) map[string]any { return map[string]any{} }

func pepStatus(*gnap.Client) any { return nil }

func pepDecide(*gnap.Client, *gnap.Grant, string, string, string) (int, string) {
	return http.StatusForbidden, "this build has no embedded PEP"
}

func usePep(*gnap.SignalsReceiver, *gnap.Client) {}
