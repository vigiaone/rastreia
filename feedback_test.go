package main

import (
	"net/http"
	"strings"
	"testing"
)

// saysWhereToReport: the link in the header and the block above the footer, once each, for this app.
func saysWhereToReport(t *testing.T, where, body string) {
	t.Helper()
	link := `href="https://relata.gutocarvalho.net/new/rastreia?lang=`
	if strings.Count(body, "report-top") != 1 || strings.Count(body, `<section class="report"`) != 1 || strings.Count(body, link) != 2 || strings.Count(body, `target="_blank" rel="noopener noreferrer"`) < 3 {
		t.Errorf("%s: link %d, block %d", where, strings.Count(body, "report-top"), strings.Count(body, `<section class="report"`))
	}
}

// Every page says where to report a problem: signed out, signed in, on goweb's own pages and where nothing was found.
func TestReportLinks(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	anon := &http.Client{Transport: ts.Client().Transport}
	for _, p := range []string{"/login", "/release-notes"} {
		_, body := getWith(t, anon, ts.URL+p)
		saysWhereToReport(t, "signed out "+p, body)
	}
	for _, p := range []string{"/", "/products", "/settings", "/api-docs", "/release-notes", "/account", "/nope"} {
		_, body := get(t, ts.URL+p)
		saysWhereToReport(t, p, body)
	}
}
