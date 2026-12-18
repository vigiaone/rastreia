package watch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A test runs at most PreviewParallel searches at once, sends nothing after it returns
// (no request, no retry), and a second test while one runs is refused.
func TestPreviewBoundedAndNothingOutlivesIt(t *testing.T) {
	defer NoRetryWaits()()
	var cur, peak, total atomic.Int32
	first := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := cur.Add(1)
		defer cur.Add(-1)
		total.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		select {
		case first <- struct{}{}:
		default:
		}
		select { // slow, then a retryable answer: a leaked job would keep retrying
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	old := nvdAPI
	nvdAPI = srv.URL
	defer func() { nvdAPI = old }()
	p := &Product{Name: "x"}
	for i := range 10 {
		p.CPEs = append(p.CPEs, fmt.Sprintf("cpe:2.3:a:v:p%d", i))
		p.Keywords = append(p.Keywords, fmt.Sprintf("kw%d", i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	type out struct {
		pv  *Preview
		err error
	}
	done := make(chan out, 1)
	start := time.Now()
	go func() {
		pv, err := RunPreview(ctx, p, Keys{})
		done <- out{pv, err}
	}()
	<-first
	if _, err := RunPreview(context.Background(), &Product{Name: "y", Keywords: []string{"y"}}, Keys{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second test while one runs: %v", err)
	}
	r := <-done
	if took := time.Since(start); took > 1100*time.Millisecond { // 600 ms budget, and its end stops everything
		t.Errorf("the test took %v: its requests and retries did not stop with it", took)
	}
	if r.err == nil && len(r.pv.Errors) == 0 {
		t.Fatalf("every search failed or was cut: %+v", r.pv)
	}
	at := total.Load()
	time.Sleep(500 * time.Millisecond)
	if got := total.Load(); got != at {
		t.Errorf("%d requests after the test returned", got-at)
	}
	if got := peak.Load(); got > PreviewParallel {
		t.Errorf("%d searches at once, want at most %d", got, PreviewParallel)
	}
	// the lock is let go: the next test runs
	quick, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	if _, err := RunPreview(quick, &Product{Name: "z", Keywords: []string{"z"}}, Keys{}); errors.Is(err, ErrBusy) {
		t.Fatal("the lock outlived the test")
	}
}
