// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import (
	_ "embed"
	"encoding/hex"
)

//go:embed fixtures/udp-service.patch
var servicePatch []byte

// ServiceFoundation returns the reviewed PARTIAL research patch and independent
// identities. It omits pending/timer/socket/reply/action probes and is not a
// qualified resolver or full-probe candidate. No caller-supplied manifest is used.
// Returned bytes/maps are independent; changing them cannot change later calls.
func ServiceFoundation() ([]byte, Plan) {
	return append([]byte(nil), servicePatch...), Plan{
		PatchSHA256: serviceDigest("01ef99d22bf8480390f6305e662c428aa4150697cb6c89359860f4a1e62ea994"),
		Files: map[string]Identity{
			"services/outside_network.c": {
				Before: serviceDigest("2beea5f6b6d951d27db4a3e39e77e37923677ee89be3ffd0f3e62fa5cb3e86b2"),
				After:  serviceDigest("cb4f1bc669dba98181120d7b1f57d004eace8c12e514d9eace7e33771f5f85a3"),
			},
			"services/outside_network.h": {
				Before: serviceDigest("998398413aac7ba7c73d004b911243ce431da479d7f069e5810f327ee9ace0a0"),
				After:  serviceDigest("23230cc6ff26301ab2c2c9fc08cc8f007c5f2380945630072345743336d143c3"),
			},
			"util/netevent.c": {
				Before: serviceDigest("5740792d1f019b678584641228e8c2b37e6ba4b7611d4ba6aa0436941ec3f486"),
				After:  serviceDigest("ed4230a0dbf2fbab23d319ae59516b65f4ed7b4ad2130d3602321194fec0b83e"),
			},
			"util/netevent.h": {
				Before: serviceDigest("bfa8d9f19c6959bb2dcebbf2be6dfa0d16b5c023131d1ee0a2df07ac9c277875"),
				After:  serviceDigest("aa7d42712a057be5be114ca6d1b528c8a44030ccfd866cc19c9b409a637999a7"),
			},
			"daemon/worker.c": {
				Before: serviceDigest("dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30"),
				After:  serviceDigest("ebe2d2330c27992dcd382c229541ffe450dafb534f310570e894217294dbfe57"),
			},
			"daemon/unbound.c": {
				Before: serviceDigest("25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e"),
				After:  serviceDigest("544653cbb02e566bc3204460dfe87d51a195dcd21efce07d42b4ec34e048ce24"),
			},
		},
	}
}

func serviceDigest(value string) [32]byte {
	data, err := hex.DecodeString(value)
	if err != nil || len(data) != 32 {
		panic("invalid compiled-in service probe digest")
	}
	return [32]byte(data)
}
