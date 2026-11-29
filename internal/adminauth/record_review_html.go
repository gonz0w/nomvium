// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"encoding/json"
	"html/template"
)

type browserRecordRow struct {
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
		ID     string            `json:"id"`
		Before *browserRecordRow `json:"before"`
		After  *browserRecordRow `json:"after"`
	} `json:"changes"`
	ProtectedRecords []browserRecordRow `json:"protected_records"`
	JSON             string             `json:"-"`
}

var reviewedRecordTemplate = recordPageTemplate("review", `<!doctype html>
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
    <dt>Publication</dt><dd>Unavailable</dd>
    <dt>Observation</dt><dd>Unavailable</dd>
    <dt>Current revision</dt><dd>{{template "token" .BaseRevision}}</dd>
    <dt>Candidate revision</dt><dd>{{template "token" .CandidateRevision}}</dd>
  </dl>

  <h2>Record changes</h2>
  {{if .Changes}}{{range .Changes}}
    <h3>{{if not .Before}}Add{{else if not .After}}Remove{{else}}Update{{end}} {{.ID}}</h3>
    <table>
      <caption>Snapshots for {{.ID}}</caption>
      <thead><tr><th scope="col">Snapshot</th><th scope="col">Record ID</th>{{template "record-columns"}}</tr></thead>
      <tbody>
        <tr><th scope="row">Before</th>{{with .Before}}<td>{{template "token" .ID}}</td>{{template "record-cells" .}}{{else}}<td colspan="8">Absent in current catalog.</td>{{end}}</tr>
        <tr><th scope="row">After</th>{{with .After}}<td>{{template "token" .ID}}</td>{{template "record-cells" .}}{{else}}<td colspan="8">Absent in candidate catalog.</td>{{end}}</tr>
      </tbody>
    </table>
  {{end}}{{else}}<p>No record changes.</p>{{end}}

  {{if .ProtectedRecords}}<h2>Unchanged externally owned records</h2>
  <table>
    <caption>Protected external records</caption>
    <thead><tr><th scope="col">Record ID</th>{{template "record-columns"}}</tr></thead>
    <tbody>{{range .ProtectedRecords}}<tr>
      <th scope="row">{{template "token" .ID}}</th>{{template "record-cells" .}}
    </tr>{{end}}</tbody>
  </table>{{end}}
  <details><summary>Complete review JSON</summary><pre>{{.JSON}}</pre></details>
</main></body>
</html>`)

const recordTableParts = `
{{define "record-columns"}}<th scope="col">Zone ID</th><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Value</th><th scope="col">TTL (seconds)</th><th scope="col">Owner</th><th scope="col">Source</th>{{end}}
{{define "record-cells"}}<td>{{template "token" .ZoneID}}</td>
<td>{{template "token" .Name}}</td><td>{{template "token" .Type}}</td>
<td>{{template "token" .Value}}</td><td>{{.TTL}}</td><td>{{.Owner.Kind}}</td>
<td>{{if .Owner.Source}}{{template "token" .Owner.Source}}{{else}}None{{end}}</td>{{end}}
{{define "token"}}<code>{{range $index, $part := tokenParts .}}{{if $index}}<wbr>{{end}}{{$part}}{{end}}</code>{{end}}`

func recordPageTemplate(name, page string) *template.Template {
	return template.Must(template.New(name).Funcs(template.FuncMap{"tokenParts": recordTokenParts}).Parse(page + recordTableParts))
}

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
	review.JSON = string(body)
	return renderRecordHTML(reviewedRecordTemplate, review)
}
