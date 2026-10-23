// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"net/url"
	"strings"
)

type EnrolledSource struct {
	Source Source
	URL    string
}

// EnrollmentHost validates data supplied by the root enrollment path. It does
// not enroll a source. Query/userinfo credentials, redirects, IP literals and
// alternate ports are outside the first supported public-feed profile.
func EnrollmentHost(s EnrolledSource) (string, error) {
	u, e := url.Parse(s.URL)
	if !validSource(s.Source) || len(s.URL) > 2048 || e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Host != u.Hostname() || u.RawPath != "" || u.Path == "" || !strings.HasPrefix(u.Path, "/") || u.String() != s.URL {
		return "", ErrInput
	}
	n, e := Name(u.Hostname())
	if e != nil || strings.TrimSuffix(n, ".") != u.Hostname() {
		return "", ErrInput
	}
	return n, nil
}
