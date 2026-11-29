// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"encoding/json"

	"github.com/gonz0w/nomvium/internal/records"
)

type browserRecordCatalog struct {
	Version int                `json:"version"`
	Records []browserRecordRow `json:"records"`
	Zones   []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"zones"`
}

var currentRecordTemplate = recordPageTemplate("current", `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Nomvium records</title>
</head>
<body><main>
  <h1>Current intended records</h1>
  <dl>
    <dt>Publication</dt><dd>Unavailable</dd>
    <dt>Observation</dt><dd>Unavailable</dd>
    <dt>Intended revision</dt><dd>{{template "token" .Stamp.Revision}}</dd>
  </dl>
  <table>
    <caption>Assigned intended zones</caption>
    <thead><tr><th scope="col">Zone ID</th><th scope="col">Name</th><th scope="col">Kind</th></tr></thead>
    <tbody>{{range .Zones}}<tr>
      <th scope="row">{{template "token" .ID}}</th>
      <td>{{template "token" .Name}}</td><td>{{.Kind}}</td>
    </tr>{{end}}</tbody>
  </table>
  <table>
    <caption>Current intended records</caption>
    <thead><tr><th scope="col">Record ID</th>{{template "record-columns"}}</tr></thead>
    <tbody>{{range .Records}}<tr>
      <th scope="row">{{template "token" .ID}}</th>{{template "record-cells" .}}
    </tr>{{else}}<tr><td colspan="8">No intended records.</td></tr>{{end}}</tbody>
  </table>
  <h2>Review a candidate</h2>
  <form method="post" action="/records/browser/review">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <input type="hidden" name="incarnation" value="{{.Stamp.Incarnation}}">
    <input type="hidden" name="generation" value="{{.Stamp.Generation}}">
    <input type="hidden" name="revision" value="{{.Stamp.Revision}}">
    <label for="candidate">Complete candidate record catalog (JSON)</label>
    <textarea id="candidate" name="candidate" rows="20" cols="36" spellcheck="false" required>{{.Catalog}}</textarea>
    <button type="submit">Review candidate</button>
  </form>
</main></body>
</html>`)

// The catalog comes from the admitted current owner, not a submitted candidate.
func renderBrowserRecordCurrent(catalog []byte, stamp records.AuthorityStamp, csrf string) httpResponse {
	const catalogLimit = 65536
	if len(catalog) > catalogLimit {
		return errorHTTP(503, nil, "")
	}
	var view browserRecordCatalog
	if err := json.Unmarshal(catalog, &view); err != nil || view.Version != 1 {
		return errorHTTP(503, nil, "")
	}
	return renderRecordHTML(currentRecordTemplate, struct {
		browserRecordCatalog
		Stamp   records.AuthorityStamp
		CSRF    string
		Catalog string
	}{view, stamp, csrf, string(catalog)})
}
