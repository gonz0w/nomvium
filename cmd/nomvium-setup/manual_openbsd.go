// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && !nomvium_auto_lab

package main

func installAutomatic(_ [32]byte, _ func(labFile) bool, _ []labFile) bool { return true }
