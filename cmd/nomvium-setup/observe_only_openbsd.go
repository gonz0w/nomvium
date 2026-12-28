// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && !nomvium_handoff_lab

package main

import "time"

func finishLab(*stockProbe, []byte, func() bool, time.Time) error { return stopStock }
func runHandoffRole() bool                                        { return false }
