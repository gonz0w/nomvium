// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/nomvium/internal/records"
)

const currentRecordHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium records</title></head><body><main><h1>Current intended records</h1><p>Review only. DNS publication is unavailable.</p><form method="post" action="/records/browser/review"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="incarnation" value="{{.Incarnation}}"><input type="hidden" name="generation" value="{{.Generation}}"><input type="hidden" name="revision" value="{{.Revision}}"><label for="candidate">Complete candidate record catalog (JSON)</label><textarea id="candidate" name="candidate" rows="20" cols="80" required>{{.Catalog}}</textarea><button type="submit">Review candidate</button></form></main></body></html>`
const reviewedRecordHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium record review</title></head><body><main><h1>Candidate record review</h1><p>Review only. No records have been published or persisted.</p><pre>{{.}}</pre><p><a href="/records/browser/current">Current intended records</a></p></main></body></html>`

var currentRecordTemplate = template.Must(template.New("records").Parse(currentRecordHTML))
var reviewedRecordTemplate = template.Must(template.New("review").Parse(reviewedRecordHTML))

func parseRecordStamp(incarnation, generation, revision string) (records.AuthorityStamp, bool) {
	if !identifier(incarnation) || len(generation) < 1 || len(generation) > 20 || generation[0] == '0' || !httpDigits(generation) || len(revision) != 71 || !strings.HasPrefix(revision, "sha256:") {
		return records.AuthorityStamp{}, false
	}
	for _, c := range revision[7:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return records.AuthorityStamp{}, false
		}
	}
	n, err := strconv.ParseUint(generation, 10, 64)
	return records.AuthorityStamp{Incarnation: incarnation, Generation: n, Revision: revision}, err == nil && n != 0
}

func parseCLIRecordReview(data []byte) (records.AuthorityStamp, []byte, int) {
	bad := func() (records.AuthorityStamp, []byte, int) { return records.AuthorityStamp{}, nil, 400 }
	if len(data) > 66560 || !utf8.Valid(data) {
		return bad()
	}
	s := strings.TrimSuffix(string(data), "\n")
	s, ok := strings.CutPrefix(s, `{"incarnation":"`)
	if !ok {
		return bad()
	}
	inc, s, ok := strings.Cut(s, `","generation":`)
	if !ok {
		return bad()
	}
	gen, s, ok := strings.Cut(s, `,"revision":"`)
	if !ok {
		return bad()
	}
	rev, s, ok := strings.Cut(s, `","candidate":`)
	if !ok {
		return bad()
	}
	candidate, ok := strings.CutSuffix(s, "}")
	if !ok || len(candidate) > 65536 {
		return bad()
	}
	stamp, ok := parseRecordStamp(inc, gen, rev)
	if !ok {
		return bad()
	}
	return stamp, []byte(candidate), 0
}

func (h *HTTPHandler) recordResponse(r *http.Request, e httpEnvelope, ctx *Context, timing *httpTiming) httpResponse {
	o := h.recordOwner
	var body []byte
	if e.operation == recordCurrent {
		stamp := o.cell.authority.Stamp()
		catalog := o.cell.current.Export()
		if e.channel == CLI {
			body, _ = json.Marshal(struct {
				Incarnation string          `json:"incarnation"`
				Generation  uint64          `json:"generation"`
				Revision    string          `json:"revision"`
				Catalog     json.RawMessage `json:"catalog"`
			}{stamp.Incarnation, stamp.Generation, stamp.Revision, catalog})
			return recordResponse(body, false, 66560)
		}
		_, csrf, err := h.shared.manager.httpStatusData(ctx)
		if err != nil {
			return errorHTTP(statusHTTP(err), nil, "")
		}
		var out bytes.Buffer
		if currentRecordTemplate.Execute(&out, struct{ CSRF, Incarnation, Generation, Revision, Catalog string }{csrf, stamp.Incarnation, strconv.FormatUint(stamp.Generation, 10), stamp.Revision, string(catalog)}) != nil {
			return errorHTTP(503, nil, "")
		}
		return recordResponse(out.Bytes(), true, 2097152)
	}
	data, status := readHTTPBodyLimit(r, timing, httpBodyLimit(e))
	if status != 0 {
		return errorHTTP(status, nil, "")
	}
	var stamp records.AuthorityStamp
	var candidateBytes []byte
	if e.channel == CLI {
		stamp, candidateBytes, status = parseCLIRecordReview(data)
		if status != 0 {
			return errorHTTP(status, nil, "")
		}
	} else {
		// Exactly five form members: bound allocation before ParseQuery builds
		// any map/slices. Encoded candidate ampersands are percent-escaped.
		if bytes.Count(data, []byte("&")) != 4 {
			return errorHTTP(400, nil, "")
		}
		values, err := url.ParseQuery(string(data))
		if err != nil || len(values) != 5 {
			return errorHTTP(400, nil, "")
		}
		for _, key := range []string{"csrf", "incarnation", "generation", "revision", "candidate"} {
			if len(values[key]) != 1 {
				return errorHTTP(400, nil, "")
			}
		}
		if err := h.shared.manager.CheckCSRF(ctx, values.Get("csrf")); err != nil {
			return errorHTTP(403, nil, "")
		}
		var ok bool
		stamp, ok = parseRecordStamp(values.Get("incarnation"), values.Get("generation"), values.Get("revision"))
		if !ok {
			return errorHTTP(400, nil, "")
		}
		candidateBytes = []byte(values.Get("candidate"))
	}
	candidate, err := records.ParseDraft(candidateBytes)
	if err != nil {
		return errorHTTP(400, nil, "")
	}
	preview, err := o.cell.authority.ReviewManualChange(ctx.Principal(), stamp, candidate, candidate.Revision())
	if err != nil {
		status = 400
		if err == records.ErrStaleAuthority {
			status = 409
		} else if err == records.ErrUnauthorized || err == records.ErrOwnership {
			status = 403
		} else if err == records.ErrPreviewLimit {
			status = 503
		}
		return errorHTTP(status, nil, "")
	}
	body = preview.Export()
	if e.channel == CLI {
		return recordResponse(body, false, 262144)
	}
	var out bytes.Buffer
	if reviewedRecordTemplate.Execute(&out, string(body)) != nil {
		return errorHTTP(503, nil, "")
	}
	return recordResponse(out.Bytes(), true, 2097152)
}

func recordResponse(body []byte, html bool, limit int) httpResponse {
	if len(body) > limit {
		return errorHTTP(503, nil, "")
	}
	r := responseHTTP(200, body, html, nil, "")
	r.limit = limit
	return r
}
