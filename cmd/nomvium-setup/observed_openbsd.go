// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && nomvium_observer_lab && !nomvium_crosshost_lab

package main

import _ "embed"

//go:embed persistent-rc.sh
var serviceRC []byte

//go:embed persistent-observer.sh
var witnessRC []byte

var automaticRC = append(serviceRC, witnessRC...)
