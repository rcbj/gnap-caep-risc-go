// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package gnap

func hardenProcess() error {
	return fail("config", "HardenProcess is not supported on this operating system")
}

func lockMemory(_ []byte) error {
	return fail("config", "LockMemory is not supported on this operating system")
}
