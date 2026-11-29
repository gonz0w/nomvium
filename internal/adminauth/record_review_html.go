// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"encoding/json"
	"html/template"
)

type browserReviewRecord struct {
	ID     string `json:"id"`
	ZoneID string `json:"zone_id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	TTL    uint32 `json:"ttl"`
	Owner  struct {
		Kind   string `json:"kind"`
		Source string `json:"source"`
	} `json:"owner"`
}

type browserRecordReview struct {
	Version           int    `json:"version"`
	BaseRevision      string `json:"base_revision"`
	CandidateRevision string `json:"candidate_revision"`
	Changes           []struct {
		ID     string               `json:"id"`
		Before *browserReviewRecord `json:"before"`
		After  *browserReviewRecord `json:"after"`
	} `json:"changes"`
	ProtectedRecords []browserReviewRecord `json:"protected_records"`
}

var reviewedRecordTemplate = template.Must(template.New("review").Funcs(template.FuncMap{"tokenParts": recordTokenParts}).Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Nomvium record review</title>
</head>
<body><main>
  <h1>Candidate record review</h1>
  <p>No records have been published or persisted by this review.</p>
  <p><a href="/records/browser/current">Current intended records</a></p>
  <dl>
    <dt>Current revision</dt><dd>{{template "token" .BaseRevision}}</dd>
    <dt>Candidate revision</dt><dd>{{template "token" .CandidateRevision}}</dd>
  </dl>

  <h2>Record changes</h2>
  {{if .Changes}}<ul>
    {{range .Changes}}<li>
      <h3>{{if not .Before}}Add{{else if not .After}}Remove{{else}}Update{{end}} {{.ID}}</h3>
      {{with .Before}}<h4>Before</h4>{{template "record" .}}{{end}}
      {{with .After}}<h4>After</h4>{{template "record" .}}{{end}}
    </li>{{end}}
  </ul>{{else}}<p>No record changes.</p>{{end}}

  {{if .ProtectedRecords}}<h2>Unchanged externally owned records</h2>
  <ul>{{range .ProtectedRecords}}<li>
    <h3>{{.ID}}</h3>
    {{template "record" .}}
  </li>{{end}}</ul>{{end}}
</main></body>
</html>
{{define "record"}}<dl>
  <dt>Zone</dt><dd>{{template "token" .ZoneID}}</dd>
  <dt>Name</dt><dd>{{template "token" .Name}}</dd>
  <dt>Type</dt><dd>{{template "token" .Type}}</dd>
  <dt>Value</dt><dd>{{template "token" .Value}}</dd>
  <dt>TTL</dt><dd>{{.TTL}} seconds</dd>
  <dt>Owner</dt><dd>{{.Owner.Kind}}</dd>
  {{if .Owner.Source}}<dt>Source</dt><dd>{{template "token" .Owner.Source}}</dd>{{end}}
</dl>{{end}}
{{define "token"}}<code>{{range $index, $part := tokenParts .}}{{if $index}}<wbr>{{end}}{{$part}}{{end}}</code>{{end}}`))

func recordTokenParts(value string) []string {
	const width = 24
	var parts []string
	start, widthUsed := 0, 0
	for offset := range value {
		if widthUsed == width {
			parts = append(parts, value[start:offset])
			start, widthUsed = offset, 0
		}
		widthUsed++
	}
	return append(parts, value[start:])
}

const recordHTMLLimit = 2097152

type recordHTMLBuffer struct {
	buffer bytes.Buffer
}

func (w *recordHTMLBuffer) Write(data []byte) (int, error) {
	if len(data) > recordHTMLLimit-w.buffer.Len() {
		return 0, ErrUnavailable
	}
	return w.buffer.Write(data)
}

func renderRecordHTML(page *template.Template, data any) httpResponse {
	var out recordHTMLBuffer
	if err := page.Execute(&out, data); err != nil {
		return errorHTTP(503, nil, "")
	}
	return recordResponse(out.buffer.Bytes(), true, recordHTMLLimit)
}

// Render only the existing authorized preview. The CLI continues to send the
// canonical export directly, and the caller still performs final admission.
func renderBrowserRecordReview(body []byte) httpResponse {
	if len(body) > recordPreviewJSONLimit {
		return errorHTTP(503, nil, "")
	}
	var review browserRecordReview
	if err := json.Unmarshal(body, &review); err != nil || review.Version != 1 {
		return errorHTTP(503, nil, "")
	}
	return renderRecordHTML(reviewedRecordTemplate, review)
}
