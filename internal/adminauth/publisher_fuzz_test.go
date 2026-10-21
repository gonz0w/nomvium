// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"testing"
)

func FuzzPublisherFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, '{'})
	f.Add([]byte{0, 1, 32, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > publisherWireLimit+4 {
			return
		}
		m, err := publisherRead(bytes.NewReader(data))
		if err != nil {
			return
		}
		var b bytes.Buffer
		if publisherWrite(&b, *m) != nil {
			t.Fatal("accepted frame not writable")
		}
		n, err := publisherRead(&b)
		if err != nil || !n.valid() {
			t.Fatal("accepted frame failed round trip")
		}
	})
}
