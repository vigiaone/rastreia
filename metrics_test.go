package main

import (
	"bytes"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
)

// /metrics has the health's checks and the requests by route, never a path; and the app's own
// port does not have it (only the metrics.listen listener does).
func TestMetrics(t *testing.T) {
	testServer(t)
	s := lastServer
	m := s.newMetrics()
	h := m.HTTP(s.routes())
	for _, path := range []string{"/api/v1/cve/CVE-2026-1234", "/no-such-page-xyz", "/metrics"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("%s: 200 without a sign-in", path)
		}
	}
	var b bytes.Buffer
	if err := m.Write(t.Context(), &b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{
		`app_health_status{check="last_check"} `,
		`http_requests_total{method="GET",route="/api/v1/cve/{id}",code="`,
		`http_requests_total{method="GET",route="/",code="404"} 2`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	for _, no := range []string{"CVE-2026-1234", "no-such-page-xyz"} {
		if strings.Contains(got, no) {
			t.Errorf("the path %q reached the metrics", no)
		}
	}
}

// A failed web product is in the run log by its name, typed on the panel: never on /metrics.
func TestMetricChecksHaveFixedNames(t *testing.T) {
	ok, bad := api.Check{Status: api.StatusOK}, api.Check{Status: api.StatusDegraded}
	got := metricChecks(map[string]api.Check{
		"last_check": ok, "source:nvd": bad, "source:kev": ok,
		`source:web product "secret-client"`: bad, `source:web product "other-client"`: ok,
		"source:notify mastodon": bad,
	})
	want := map[string]api.Check{"last_check": ok, "source:nvd": bad, "source:kev": ok,
		"source:web_products": bad, "source:other": bad}
	if !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}
