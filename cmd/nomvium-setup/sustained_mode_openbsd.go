// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && nomvium_observer_lab && nomvium_crash_lab && nomvium_sustained_lab && !nomvium_repeat_lab && !nomvium_failover_lab

package main

import _ "embed"

const crashLimit = "4"

//go:embed sustained-mode.sh
var crashMode []byte
