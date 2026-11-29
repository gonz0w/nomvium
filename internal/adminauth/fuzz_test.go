// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"encoding/base64"
	"testing"
)

func FuzzSessionCore(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6})
	f.Add([]byte("public malformed transfer input"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		// Only fixed public patterns feed the private entropy seam, even when
		// fuzz input is arbitrary. No production New or RNG is called.
		var now int64
		draw := 0
		m, err := newManager("admin", literalDigest("dd71ad913172606bd805aa4c4b55ee8e268dcce4ed47b6624be7e5ce938d9666"), func() (int64, error) { return now, nil }, func(dst []byte) error {
			draw++
			for i := range dst {
				dst[i] = byte(draw)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		p := publicPattern("ascending")
		encoded := base64.RawURLEncoding.EncodeToString(p[:])
		var session *Session
		var context *Context
		for i, v := range data {
			if i == 32 {
				break
			}
			now += int64(v) * 1_000_000_000
			channel := Channel(1 + v%2)
			switch v % 6 {
			case 0:
				s, e := m.Login(channel, encoded, nil)
				if e != nil && s != nil {
					t.Fatal("failed login returned session")
				}
				if e == nil {
					if s.Context().Principal() != "admin" {
						t.Fatal("principal substitution")
					}
					session = s
					context = s.Context()
				}
			case 1:
				input := string(data[:min(len(data), 43)])
				c, e := m.Lookup(channel, input)
				if e != nil && c != nil {
					t.Fatal("failed lookup returned identity")
				}
			case 2:
				c, e := m.Lookup(channel, session.Token())
				if e != nil && c != nil {
					t.Fatal("failed lookup returned identity")
				}
				if e == nil {
					context = c
				}
			case 3:
				if err := m.Logout(context); err == nil && m.Admit(context, true) != ErrUnauthenticated {
					t.Fatal("logout resurrected row")
				}
			case 4:
				_ = m.CheckCSRF(context, session.CSRF())
			case 5:
				_ = m.Admit(context, v&1 == 1)
			}
		}
	})
}
