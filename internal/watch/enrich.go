package watch

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

var debianJSON = "https://security-tracker.debian.org/tracker/data/json"

// debianLimit caps the tracker download (about 100 MB in 2026): it is read as it
// arrives, so the cap is on the stream, not on memory.
const debianLimit = 256 << 20

// debianCVE is one CVE of one package in the tracker.
type debianCVE struct {
	Releases map[string]struct {
		Status       string  `json:"status"`
		FixedVersion *string `json:"fixed_version"`
	} `json:"releases"`
}

// debianData is package -> CVE -> its releases, only for the packages and CVEs asked for.
type debianData map[string]map[string]debianCVE

// EnrichDebian adds the fixed package version (or "not yet") per Debian release for
// findings whose product lists debian_packages. Best effort: a failure is only logged,
// and the findings go on to be sent and recorded without it.
func EnrichDebian(findings []*Finding, products []*Product, cfg Table, log io.Writer) {
	pkgs := map[string][]string{}
	for _, p := range products {
		if len(p.DebianPackages) > 0 {
			pkgs[p.Name] = p.DebianPackages
		}
	}
	want := map[string]map[string]bool{} // package -> CVEs
	var todo []*Finding
	for _, f := range findings {
		if strings.HasPrefix(f.ID, "CVE-") && len(pkgs[f.Product]) > 0 {
			todo = append(todo, f)
			for _, pkg := range pkgs[f.Product] {
				if want[pkg] == nil {
					want[pkg] = map[string]bool{}
				}
				want[pkg][f.ID] = true
			}
		}
	}
	if len(todo) == 0 {
		return
	}
	// The whole tracker is one large JSON document: decode it as it arrives and keep
	// only what was asked for, so memory stays small (the worker runs in 256 MiB).
	var data debianData
	rawURL := cfg.Str("url", debianJSON)
	_, err := doStream(rawURL, req{timeout: 180 * time.Second, limit: debianLimit}, func(r io.Reader) error {
		var err error
		if data, err = decodeDebian(r, want); err != nil {
			return fmt.Errorf("%s: bad JSON: %v", Where(rawURL), err)
		}
		return nil
	})
	if err != nil {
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

// decodeDebian reads the tracker ({package: {CVE: {...}}}) token by token, decoding only
// the CVEs in want and skipping everything else without keeping it.
func decodeDebian(r io.Reader, want map[string]map[string]bool) (debianData, error) {
	dec := json.NewDecoder(r)
	data := debianData{}
	if err := expectDelim(dec, '{'); err != nil {
		return nil, err
	}
	for dec.More() {
		pkg, err := objectKey(dec)
		if err != nil {
			return nil, err
		}
		cves := want[pkg]
		if cves == nil {
			if err := skipValue(dec); err != nil {
				return nil, err
			}
			continue
		}
		if err := expectDelim(dec, '{'); err != nil {
			return nil, err
		}
		for dec.More() {
			id, err := objectKey(dec)
			if err != nil {
				return nil, err
			}
			if !cves[id] {
				if err := skipValue(dec); err != nil {
					return nil, err
				}
				continue
			}
			var c debianCVE
			if err := dec.Decode(&c); err != nil {
				return nil, err
			}
			if data[pkg] == nil {
				data[pkg] = map[string]debianCVE{}
			}
			data[pkg][id] = c
		}
		if err := expectDelim(dec, '}'); err != nil {
			return nil, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	return data, nil
}

func expectDelim(dec *json.Decoder, d json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != d {
		return fmt.Errorf("expected %v, got %v", d, t)
	}
	return nil
}

func objectKey(dec *json.Decoder) (string, error) {
	t, err := dec.Token()
	if err != nil {
		return "", err
	}
	k, ok := t.(string)
	if !ok {
		return "", fmt.Errorf("expected a key, got %v", t)
	}
	return k, nil
}

// skipValue reads the next value, of any size, a token at a time and drops it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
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
