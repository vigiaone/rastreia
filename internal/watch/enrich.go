package watch

import (
	"fmt"
	"io"
	"strings"
	"time"
)

var debianJSON = "https://security-tracker.debian.org/tracker/data/json"

// debianData is package -> CVE -> {releases: release -> status}.
type debianData map[string]map[string]struct {
	Releases map[string]struct {
		Status       string  `json:"status"`
		FixedVersion *string `json:"fixed_version"`
	} `json:"releases"`
}

// EnrichDebian adds the fixed package version (or "not yet") per Debian release for
// findings whose product lists debian_packages. Best effort: a failure is only logged.
func EnrichDebian(findings []*Finding, products []*Product, cfg Table, log io.Writer) {
	pkgs := map[string][]string{}
	for _, p := range products {
		if len(p.DebianPackages) > 0 {
			pkgs[p.Name] = p.DebianPackages
		}
	}
	var todo []*Finding
	for _, f := range findings {
		if strings.HasPrefix(f.ID, "CVE-") && len(pkgs[f.Product]) > 0 {
			todo = append(todo, f)
		}
	}
	if len(todo) == 0 {
		return
	}
	var data debianData
	// The whole tracker is one large JSON document.
	if err := getJSON(cfg.Str("url", debianJSON), req{timeout: 180 * time.Second, limit: 1 << 30}, &data); err != nil {
		fmt.Fprintf(log, "debian tracker failed: %v\n", err)
		return
	}
	releases := cfg.Strings("releases", []string{"bookworm", "trixie"})
	for _, f := range todo {
		for _, pkg := range pkgs[f.Product] {
			rels := data[pkg][f.ID].Releases
			for _, rel := range releases {
				r, ok := rels[rel]
				if !ok {
					continue
				}
				switch {
				case r.Status == "resolved" && r.FixedVersion != nil && *r.FixedVersion != "0":
					f.Debian = append(f.Debian, rel+" "+*r.FixedVersion)
				case r.Status == "open":
					f.Debian = append(f.Debian, rel+" not yet")
				}
			}
		}
	}
}

// EnrichNVD fills publication date and CVSS for findings that came only from KEV/GHSA.
func EnrichNVD(findings []*Finding, cfg Table, log io.Writer) {
	for _, f := range findings {
		if !strings.HasPrefix(f.ID, "CVE-") || (!f.Published.IsZero() && f.Score > 0) {
			continue
		}
		c, err := nvdLookup(f.ID, cfg)
		if err != nil {
			fmt.Fprintf(log, "nvd lookup %s failed: %v\n", f.ID, err)
			continue
		}
		if c == nil {
			continue
		}
		score, _ := c.score()
		if score > 0 && f.Score < score {
			f.Score = score // keep the vendor severity: it may rate higher than NVD
		}
		if published, err := parseTime(c.Published); err == nil {
			f.Published = earliest(f.Published, published)
		}
	}
}
