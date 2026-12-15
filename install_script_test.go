// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package gnap

import (
	"os/exec"
	"testing"
)

// TestTheInstallScriptSendsATransactionIDOnMarkedCalls runs scripts/test_admin_transactions.py: the
// Iya-Transaction-ID on a marked /admin-api call (and none on an unmarked one), a fresh identifier
// per call made with the call's own token, and the fallback without it (#53). The test image
// carries python3.
func TestTheInstallScriptSendsATransactionIDOnMarkedCalls(t *testing.T) {
	out, err := exec.Command("python3", "-I", "scripts/test_admin_transactions.py").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
