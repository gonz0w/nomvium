// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-initial-timer.patch
var initialTimerPatch []byte

// InitialTimerFoundation returns the cumulative PARTIAL research patch with
// independent reviewed identities. It adds only initial-timer operations to the
// service foundation; it does not qualify native resolver or complete probe work.
func InitialTimerFoundation() ([]byte, Plan) {
	_, plan := ServiceFoundation()
	plan.PatchSHA256 = serviceDigest("e58c541eeffe37de450d0067a79047ac58e3e020ad7aaf0056211c97def91b18")
	for name, after := range map[string]string{
		"services/outside_network.c": "9ffb7ee46610b77bfd958ca04fe009eb2f9261f53310aae6620ca7f4eb7bc43e",
		"util/netevent.c":            "f3782e778539dd77974693d21beafc12b853b9851d77892488371b457d7f1ac1",
		"util/netevent.h":            "0a3e24a949b428e6117d27ebe22937f4cc6d24cfe483309adc3d2d1510c8b352",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), initialTimerPatch...), plan
}
