// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package gnap

// pepMissingMessage refuses a pep section in a build without the embedded
// PEP, and says how to get one.
const pepMissingMessage = "pep is configured, and this build has no embedded PEP: build with -tags " +
	pepTag + " (github.com/rcbj/iya-pep-go)"

// buildPep: without the iyapep tag a pep section is refused at load, never
// ignored, because ignoring it would leave the resources it guards open. A
// section that is not an object is refused as the tagged build refuses it.
func buildPep(section any, _, _ string, _ bool, _, _ string, _ *ClientKey) (embeddedPEP, error) {
	if mapped, ok := AsMap(section); !ok || mapped == nil {
		return nil, fail("config", "pep must be an object")
	}
	return nil, fail("config", pepMissingMessage)
}
