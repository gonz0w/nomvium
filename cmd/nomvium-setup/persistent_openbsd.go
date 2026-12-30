// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && !nomvium_observer_lab

package main

import _ "embed"

//go:embed persistent-rc.sh
var persistentRC []byte

var automaticRC = append([]byte("NV_RECOVER=1\nexport NV_RECOVER\n"), persistentRC...)
