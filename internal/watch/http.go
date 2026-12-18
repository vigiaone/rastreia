package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Version is set by main so the User-Agent says which build is asking.
var Version = "dev"

func userAgent() string {
	return "rastreia/" + Version + " (+https://gitlab.gutocarvalho.net/open/gcn/rastreia)"
}

// Where is scheme://host only: webhook and push URLs carry their secret in the path,
// so errors never print more than this.
func Where(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(bad url)"
	}
	return u.Scheme + "://" + u.Host
}

// request options; zero values mean the defaults below.
type req struct {
	ctx     context.Context // nil = no deadline (the worker); the panel's test passes its own
	method  string
	data    any // JSON body
	headers map[string]string
	timeout time.Duration
	retries int
	retryOn []int
	limit   int64 // response size cap
}

var defaultRetryOn = []int{403, 429, 500, 502, 503, 504}

// sleep is replaceable in tests.
var sleep = time.Sleep

// sleepCtx waits d or until ctx ends (replaceable in tests, like sleep).
var sleepCtx = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pause is sleep for a request with no context, and a wait that stops when ctx ends
// otherwise: a test the panel gave up on must not go on waiting and retrying.
func pause(ctx context.Context, d time.Duration) error {
	if ctx == nil {
		sleep(d)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return sleepCtx(ctx, d)
}

// errHTTP is a final HTTP status error.
type errHTTP struct {
	code int
	at   string
}

func (e *errHTTP) Error() string { return fmt.Sprintf("HTTP %d from %s", e.code, e.at) }

// errUnreachable is the network giving up (timeout, refused, DNS) after every retry.
type errUnreachable struct{ msg string }

func (e *errUnreachable) Error() string { return e.msg }

// Unavailable says err is the other side being down for now (timeout, network, HTTP 429
// or 5xx after every retry), not a mistake of ours (a bad token, a repo that does not
// exist): the check goes on, says so, and re-scans the same window next time.
func Unavailable(err error) bool {
	var u *errUnreachable
	if errors.As(err, &u) {
		return true
	}
	var h *errHTTP
	return errors.As(err, &h) && (h.code == 429 || h.code >= 500)
}

// do sends one request with the same retry rules as the Python version: a status in
// retryOn waits 6 s × attempt and tries again; a network error waits 3 s × attempt.
func do(rawURL string, o req) (int, []byte, error) {
	if o.timeout == 0 {
		o.timeout = 30 * time.Second
	}
	if o.retries == 0 {
		o.retries = 3
	}
	if o.retryOn == nil {
		o.retryOn = defaultRetryOn
	}
	if o.limit == 0 {
		o.limit = 64 << 20
	}
	var body []byte
	if o.data != nil {
		var err error
		if body, err = json.Marshal(o.data); err != nil {
			return 0, nil, err
		}
	}
	client := &http.Client{Timeout: o.timeout}
	var last error
	for attempt := range o.retries {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		method := o.method
		if method == "" {
			method = http.MethodGet
			if body != nil {
				method = http.MethodPost
			}
		}
		ctx := o.ctx
		if ctx == nil {
			ctx = context.Background()
		} else if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		r, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
		if err != nil {
			return 0, nil, fmt.Errorf("%s: bad request", Where(rawURL))
		}
		r.Header.Set("User-Agent", userAgent())
		r.Header.Set("Accept", "application/json")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range o.headers {
			r.Header.Set(k, v)
		}
		resp, err := client.Do(r) // #nosec G107 -- URLs come from the operator's config and fixed APIs
		if err != nil {
			last = errors.Unwrap(err)
			if last == nil {
				last = err
			}
			if o.ctx != nil && o.ctx.Err() != nil {
				return 0, nil, o.ctx.Err()
			}
			if err := pause(o.ctx, time.Duration(3*(attempt+1))*time.Second); err != nil {
				return 0, nil, err
			}
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, o.limit+1))
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			if slices.Contains(o.retryOn, resp.StatusCode) && attempt+1 < o.retries {
				if err := pause(o.ctx, time.Duration(6*(attempt+1))*time.Second); err != nil {
					return 0, nil, err
				}
				continue
			}
			return resp.StatusCode, nil, &errHTTP{resp.StatusCode, Where(rawURL)}
		}
		if err != nil {
			last = err
			if err := pause(o.ctx, time.Duration(3*(attempt+1))*time.Second); err != nil {
				return 0, nil, err
			}
			continue
		}
		if int64(len(data)) > o.limit {
			return resp.StatusCode, nil, fmt.Errorf("%s: response larger than %d bytes", Where(rawURL), o.limit)
		}
		return resp.StatusCode, data, nil
	}
	return 0, nil, &errUnreachable{fmt.Sprintf("%s: %v", Where(rawURL), redact(last, rawURL))}
}

// redact keeps a secret-bearing URL out of a network error message.
func redact(err error, rawURL string) string {
	if err == nil {
		return "failed"
	}
	return string(bytes.ReplaceAll([]byte(err.Error()), []byte(rawURL), []byte(Where(rawURL))))
}

func getJSON(rawURL string, o req, v any) error {
	_, data, err := do(rawURL, o)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: bad JSON: %v", Where(rawURL), err)
	}
	return nil
}

// parseTime reads the date formats the sources use: RFC 3339 (GitHub), NVD's
// zone-less "2006-01-02T15:04:05.000" and KEV's plain date. No zone means UTC.
func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unknown date format %q", s)
}

// NoRetryWaits turns off the waits between retries until the returned func is called
// (tests in other packages, which cannot reach sleep).
func NoRetryWaits() (restore func()) {
	old, oldCtx := sleep, sleepCtx
	sleep = func(time.Duration) {}
	sleepCtx = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return func() { sleep, sleepCtx = old, oldCtx }
}
