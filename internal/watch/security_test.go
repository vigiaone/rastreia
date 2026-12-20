package watch

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeTracker streams a Debian tracker document: filler packages before and after the
// one we watch, one huge irrelevant package, and other CVEs inside the watched package.
// sample runs between writes, while the client is decoding.
func writeTracker(w io.Writer, sample func()) {
	cve := func(id, rel, status, fixed string) string {
		return fmt.Sprintf(`%q:{"description":"filler text for %s","scope":"local","releases":{%q:{"status":%q,"repositories":{%q:"1.0-1"},"fixed_version":%q,"urgency":"not yet assigned"}}}`,
			id, id, rel, status, rel, fixed)
	}
	var buf bytes.Buffer
	flush := func() {
		if buf.Len() > 64<<10 {
			_, _ = w.Write(buf.Bytes())
			buf.Reset()
			sample()
		}
	}
	buf.WriteString("{")
	filler := func(prefix string, n int) {
		for i := range n {
			fmt.Fprintf(&buf, `%q:{%s,%s},`, fmt.Sprintf("%s%05d", prefix, i),
				cve(fmt.Sprintf("CVE-2026-%d", i), "trixie", "resolved", "1.0-1"),
				cve(fmt.Sprintf("CVE-2025-%d", i), "bookworm", "open", ""))
			flush()
		}
	}
	filler("aaa-", 20000)
	// one package far larger than everything we keep: it must be skipped, not held
	buf.WriteString(`"huge":{`)
	for i := range 120000 {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString(cve(fmt.Sprintf("CVE-2024-%d", i), "trixie", "open", ""))
		flush()
	}
	buf.WriteString(`},`)
	buf.WriteString(`"nginx":{` + cve("CVE-2026-1", "trixie", "resolved", "1.26.3-3") + "," +
		cve("CVE-2026-999", "trixie", "open", "") + "," +
		`"CVE-2026-2":{"releases":{"bookworm":{"status":"open","fixed_version":null},"trixie":{"status":"resolved","fixed_version":"0"}}}},`)
	filler("zzz-", 20000)
	buf.WriteString(`"zzz-last":{}}`)
	_, _ = w.Write(buf.Bytes())
	sample()
}

// The tracker (about 100 MB) is decoded as it arrives: only the watched packages' CVEs
// are kept, and memory stays small (the worker has 256 MiB; reading it whole took 247).
func TestEnrichDebianStreams(t *testing.T) {
	var size atomic.Int64
	var peak atomic.Uint64
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	sample := func() {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > peak.Load() {
			peak.Store(m.HeapAlloc)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := &countWriter{w: w}
		writeTracker(cw, sample)
		size.Store(cw.n)
	}))
	defer srv.Close()

	f1 := &Finding{ID: "CVE-2026-1", Product: "nginx"}
	f2 := &Finding{ID: "CVE-2026-2", Product: "nginx"}
	other := &Finding{ID: "CVE-2026-5", Product: "Forgejo"} // no debian_packages
	products := []*Product{{Name: "nginx", DebianPackages: []string{"nginx"}}, {Name: "Forgejo"}}
	var log bytes.Buffer
	EnrichDebian([]*Finding{f1, f2, other}, products, Table{"url": srv.URL}, &log)

	if log.Len() > 0 {
		t.Fatalf("log: %s", log.String())
	}
	if !slices.Equal(f1.Debian, []string{"trixie 1.26.3-3"}) || !slices.Equal(f2.Debian, []string{"bookworm not yet"}) || other.Debian != nil {
		t.Fatalf("debian: %q %q %q", f1.Debian, f2.Debian, other.Debian)
	}
	n := size.Load()
	if n < 32<<20 {
		t.Fatalf("the test document is only %d bytes", n)
	}
	// HeapAlloc includes garbage not yet collected, so the bound is loose; holding the
	// document (or its largest package) would pass it several times over
	grew := int64(peak.Load()) - int64(base.HeapAlloc)
	t.Logf("document %d MB, heap grew at most %d MB", n>>20, grew>>20)
	if grew > 24<<20 {
		t.Fatalf("heap grew %d MB while decoding a %d MB document", grew>>20, n>>20)
	}
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// A broken or oversized tracker only logs: the findings go on unchanged.
func TestEnrichDebianFailureOnlyLogs(t *testing.T) {
	defer NoRetryWaits()()
	for name, body := range map[string]string{
		"bad JSON":   `{"nginx":{"CVE-2026-1":`,
		"not object": `[1,2]`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		f := &Finding{ID: "CVE-2026-1", Product: "nginx"}
		var log bytes.Buffer
		EnrichDebian([]*Finding{f}, []*Product{{Name: "nginx", DebianPackages: []string{"nginx"}}}, Table{"url": srv.URL}, &log)
		srv.Close()
		if f.Debian != nil || !strings.Contains(log.String(), "debian tracker failed") {
			t.Errorf("%s: %q, log %q", name, f.Debian, log.String())
		}
	}
}

// The size cap holds on a streamed body too, and is not retried.
func TestStreamLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, strings.Repeat("x", 11))
	}))
	defer srv.Close()
	if _, data, err := do(srv.URL, req{limit: 11}); err != nil || len(data) != 11 {
		t.Fatalf("at the limit: %v %d", err, len(data))
	}
	hits.Store(0)
	_, _, err := do(srv.URL, req{limit: 10})
	if err == nil || !strings.Contains(err.Error(), "larger than 10 bytes") || hits.Load() != 1 {
		t.Fatalf("past the limit: %v, %d requests", err, hits.Load())
	}
}

// A redirect to another host is refused: Go would drop Authorization there but send
// NVD's apiKey along. It is our refusal, not an outage, so no retry.
func TestRedirectToOtherHostRefused(t *testing.T) {
	var seen atomic.Value
	seen.Store("")
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("apiKey"))
		io.WriteString(w, "{}")
	}))
	defer other.Close()
	_, port, _ := strings.Cut(other.Listener.Addr().String(), ":")
	target := "http://localhost:" + port // another host name for the same listener
	var hits atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		if r.URL.Path == "/ok" {
			io.WriteString(w, `{"ok":true}`)
			return
		}
		http.Redirect(w, r, target+"/x", http.StatusFound)
	}))
	defer first.Close()

	_, _, err := do(first.URL+"/away", req{headers: map[string]string{"apiKey": "NVDKEY"}})
	if err == nil || !strings.Contains(err.Error(), "redirect to http://localhost:"+port+" refused") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "NVDKEY") || strings.Contains(err.Error(), "/away") {
		t.Fatalf("the error repeats the request: %v", err)
	}
	if seen.Load() != "" || hits.Load() != 1 || Unavailable(err) {
		t.Fatalf("target saw apiKey %q; %d requests; unavailable %v", seen.Load(), hits.Load(), Unavailable(err))
	}
	// on the same host a redirect is still followed (GitHub's renamed repositories)
	var v struct{ OK bool }
	if err := getJSON(first.URL+"/same", req{headers: map[string]string{"apiKey": "NVDKEY"}}, &v); err != nil || !v.OK {
		t.Fatalf("same host: %v %+v", err, v)
	}
}

func TestCheckRedirect(t *testing.T) {
	r := func(raw string) *http.Request { u, _ := url.Parse(raw); return &http.Request{URL: u} }
	for _, c := range []struct {
		from, to string
		ok       bool
	}{
		{"https://api.github.com/a", "https://api.github.com/b", true},
		{"https://api.github.com/a", "https://API.github.com/b", true},
		{"http://example.org/a", "https://example.org/a", true},
		{"https://api.github.com/a", "http://api.github.com/a", false},
		{"https://api.github.com/a", "https://evil.example/a", false},
		{"https://services.nvd.nist.gov/a", "https://services.nvd.nist.gov:8443/a", false},
	} {
		err := checkRedirect(r(c.to), []*http.Request{r(c.from)})
		if (err == nil) != c.ok {
			t.Errorf("%s -> %s: %v", c.from, c.to, err)
		}
	}
	// every hop is held against the first request, not the one before it
	if err := checkRedirect(r("https://b.example/"), []*http.Request{r("https://a.example/"), r("https://a.example/x")}); err == nil {
		t.Error("second hop to another host followed")
	}
}

// "." and ".." as owner or repo would let the API host resolve the path elsewhere with
// the GitHub token (`../orgs` reaches /orgs/...): refused before any request.
func TestGHSADotSegments(t *testing.T) {
	var got atomic.Value
	got.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.RequestURI)
		io.WriteString(w, "[]")
	}))
	defer srv.Close()
	cfg := Table{"url": srv.URL + "/repos/%s/security-advisories", keyField: "tok"}
	for _, repo := range []string{"../orgs", "./x", "x/..", "owner/.", "../..", "a/b/c", "a"} {
		if GitHubRepo(repo) {
			t.Errorf("GitHubRepo(%q) = true", repo)
		}
		p := &Product{Name: "x", GitHubRepos: []string{repo}}
		if _, err := fetchGHSA([]*Product{p}, time.Now(), cfg); err == nil || !strings.Contains(err.Error(), "owner/repo") {
			t.Errorf("%q: %v", repo, err)
		}
	}
	if got.Load() != "" {
		t.Fatalf("a refused repo was asked for: %q", got.Load())
	}
	for _, repo := range []string{"a.b/c-d", "...x/y..", "_/-"} {
		if !GitHubRepo(repo) {
			t.Errorf("GitHubRepo(%q) = false", repo)
		}
	}
	p := &Product{Name: "x", GitHubRepos: []string{"go-gitea/gitea.io"}}
	if _, err := fetchGHSA([]*Product{p}, time.Now(), cfg); err != nil || got.Load() != "/repos/go-gitea/gitea.io/security-advisories" {
		t.Fatalf("valid repo: %v %q", err, got.Load())
	}
}
