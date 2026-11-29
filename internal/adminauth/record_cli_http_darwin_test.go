// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/nomvium/internal/records"
)

// Developer protocol driver only: private in-memory transport, never a
// production/default network client or endpoint-identity proof.
func runRecordCLI(ctx context.Context, client *http.Client, authority string, input io.Reader, candidate []byte, out io.Writer) error {
	if ctx == nil || client == nil || client.Transport == nil || !httpAuthority(authority) || input == nil || out == nil {
		return ErrCLIUnavailable
	}
	ownedClient := *client
	ownedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ownedClient.Timeout = 10 * time.Second
	client = &ownedClient
	var draft *records.Draft
	if candidate != nil {
		var err error
		draft, err = records.ParseDraft(candidate)
		if err != nil {
			return ErrCLIUnavailable
		}
	}
	var line [44]byte
	used := 0
	for range len(line) {
		n, err := input.Read(line[used:])
		if n < 0 || n > len(line)-used || n == 0 {
			return ErrCLIUnavailable
		}
		used += n
		if used == len(line) {
			break
		}
		if err != nil {
			return ErrCLIUnavailable
		}
	}
	if used != 44 || line[43] != '\n' {
		return ErrCLIUnavailable
	}
	secret := string(line[:43])
	if _, err := decode(secret); err != nil {
		return ErrCLIUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	login, err := cliCall(ctx, client, authority, "POST", "/auth/cli/login", "", []byte(`{"secret":"`+secret+`"}`), 1024)
	if err != nil {
		return ErrCLIUnavailable
	}
	value, ok := strings.CutPrefix(string(login), `{"session":"`)
	if !ok {
		return ErrCLIUnavailable
	}
	token, ok := strings.CutSuffix(value, `","expires_in":30}`+"\n")
	if !ok {
		return ErrCLIUnavailable
	}
	if _, err := decode(token); err != nil {
		return ErrCLIUnavailable
	}
	logoutAttempted := false
	logout := func() error {
		logoutAttempted = true
		body, err := cliCall(ctx, client, authority, "POST", "/auth/cli/logout", token, []byte("{}"), 1024)
		if err != nil || !bytes.Equal(body, []byte("{\"signed_out\":true}\n")) {
			return ErrCLIUnavailable
		}
		return nil
	}
	defer func() {
		if !logoutAttempted {
			_ = logout()
		}
	}()
	current, err := cliCall(ctx, client, authority, "GET", "/records/cli/current", token, nil, 66560)
	if err != nil {
		return ErrCLIUnavailable
	}
	stamp, catalog, status := parseCurrentRecordCLI(current)
	if status != 0 {
		return ErrCLIUnavailable
	}
	base, err := records.ParseDraft(catalog)
	if err != nil || base.Revision() != stamp.Revision {
		return ErrCLIUnavailable
	}
	result := current
	if draft != nil {
		body, err := json.Marshal(struct {
			Incarnation string          `json:"incarnation"`
			Generation  uint64          `json:"generation"`
			Revision    string          `json:"revision"`
			Candidate   json.RawMessage `json:"candidate"`
		}{stamp.Incarnation, stamp.Generation, stamp.Revision, draft.Export()})
		if err != nil || len(body) > 66560 {
			return ErrCLIUnavailable
		}
		result, err = cliCall(ctx, client, authority, "POST", "/records/cli/review", token, body, 262144)
		if err != nil {
			return ErrCLIUnavailable
		}
		expected, err := records.PreviewManualChange(base, draft)
		if err != nil || !bytes.Equal(result, expected.Export()) {
			return ErrCLIUnavailable
		}
	}
	if logout() != nil {
		return ErrCLILogoutUnknown
	}
	result = append(bytes.Clone(result), '\n')
	n, err := out.Write(result)
	if err != nil || n != len(result) {
		return ErrCLIUnavailable
	}
	return nil
}

func parseCurrentRecordCLI(data []byte) (records.AuthorityStamp, []byte, int) {
	// Same closed identity envelope as review, with a distinct fixed payload key.
	s := strings.Replace(string(data), `,"catalog":`, `,"candidate":`, 1)
	return parseCLIRecordReview([]byte(s))
}

func cliCall(ctx context.Context, client *http.Client, authority, method, path, token string, body []byte, limit int) ([]byte, error) {
	if client == nil || client.Transport == nil {
		return nil, ErrCLIUnavailable
	}
	var input io.Reader
	if body != nil {
		input = bytes.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, "https://"+authority+path, input)
	if err != nil {
		return nil, ErrCLIUnavailable
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, ErrCLIUnavailable
	}
	if resp.Body == nil {
		return nil, ErrCLIUnavailable
	}
	closed := false
	defer func() {
		if !closed {
			_ = resp.Body.Close()
		}
	}()
	if resp.StatusCode != 200 || resp.ContentLength < 1 || resp.ContentLength > int64(limit) || len(resp.TransferEncoding) != 0 || resp.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		return nil, ErrCLIUnavailable
	}
	data := make([]byte, limit+1)
	used := 0
	for range limit + 1 {
		n, e := resp.Body.Read(data[used:])
		if n < 0 || n > len(data)-used {
			return nil, ErrCLIUnavailable
		}
		used += n
		if used > limit || int64(used) > resp.ContentLength {
			return nil, ErrCLIUnavailable
		}
		if e == io.EOF {
			if int64(used) != resp.ContentLength {
				return nil, ErrCLIUnavailable
			}
			closed = true
			if resp.Body.Close() != nil {
				return nil, ErrCLIUnavailable
			}
			return data[:used], nil
		}
		if e != nil || n == 0 {
			return nil, ErrCLIUnavailable
		}
	}
	return nil, ErrCLIUnavailable
}
