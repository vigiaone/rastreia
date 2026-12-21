package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func scheduleForm() url.Values {
	return url.Values{"every": {"3"}, "minute": {"5"}, "summary": {"1"}, "summary_hour": {"9"}, "tz": {"America/Sao_Paulo"}, "mute": {"none"}}
}

func TestSettingsPermissions(t *testing.T) {
	ts := testServerAs(t, "gcn", "viewer")
	res, body := get(t, ts.URL+"/settings")
	if res.StatusCode != 200 || !strings.Contains(body, "<fieldset disabled>") || strings.Contains(body, `action="/settings/run"`) {
		t.Fatalf("viewer sees the schedule read-only, no check-now: %d", res.StatusCode)
	}
	if !strings.Contains(body, "the worker has not run yet") {
		t.Error("a worker that never ran must show")
	}
	if res, _ := post(t, ts.URL+"/settings/save", scheduleForm()); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer save: %d", res.StatusCode)
	}
	if res, _ := post(t, ts.URL+"/settings/run", url.Values{}); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer run: %d", res.StatusCode)
	}

	es := testServerAs(t, "gcn", "editor")
	if _, body := get(t, es.URL+"/settings"); !strings.Contains(body, `action="/settings/run"`) || !strings.Contains(body, "<fieldset disabled>") {
		t.Error("editor: check-now yes, schedule read-only")
	}
	if res, _ := post(t, es.URL+"/settings/save", scheduleForm()); res.StatusCode != http.StatusForbidden {
		t.Errorf("editor save: %d", res.StatusCode)
	}
	if res, _ := post(t, es.URL+"/settings/run", url.Values{}); res.Header.Get("Location") != "/settings?done=queued" {
		t.Fatalf("editor run: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := post(t, es.URL+"/settings/run", url.Values{}); res.Header.Get("Location") != "/settings?done=already" {
		t.Error("one manual check at a time")
	}
	jobs, _ := lastDB.Jobs(5)
	if len(jobs) != 1 || jobs[0].CreatedBy != "ana" || jobs[0].Kind != "check" {
		t.Fatalf("queued: %+v", jobs)
	}
	if _, body := get(t, es.URL+"/settings"); !strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("the page refreshes while a job is queued")
	}
}

func TestSettingsAdminSaves(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	if _, body := get(t, ts.URL+"/settings"); strings.Contains(body, "<fieldset disabled>") || !strings.Contains(body, `action="/settings/save"`) {
		t.Fatal("admin edits the schedule")
	}
	res, _ := post(t, ts.URL+"/settings/save", scheduleForm())
	if res.Header.Get("Location") != "/settings?done=saved" {
		t.Fatalf("save: %d", res.StatusCode)
	}
	sc, ok, _ := lastDB.Schedule()
	if !ok || sc.EveryHours != 3 || sc.Minute != 5 || sc.DailyHour != 9 || sc.TZ != "America/Sao_Paulo" || !sc.MuteUntil.IsZero() {
		t.Fatalf("stored: %+v", sc)
	}
	log, _ := lastDB.ScheduleLog(5)
	if len(log) != 1 || log[0].By != "ana" {
		t.Fatalf("log: %+v", log)
	}
	// hold alerts for 2 hours, then the 36 h cap on anything longer is not reachable from the form
	v := scheduleForm()
	v.Set("mute", "2h")
	post(t, ts.URL+"/settings/save", v)
	if sc, _, _ = lastDB.Schedule(); time.Until(sc.MuteUntil) < 110*time.Minute || time.Until(sc.MuteUntil) > 2*time.Hour {
		t.Fatalf("mute: %v", sc.MuteUntil)
	}
	if _, body := get(t, ts.URL+"/settings"); !strings.Contains(body, "Alerts held until") || !strings.Contains(body, `value="keep" checked`) {
		t.Error("held alerts show, with keep selected")
	}
	for _, bad := range []func(url.Values){
		func(v url.Values) { v.Set("every", "2") },
		func(v url.Values) { v.Set("minute", "61") },
		func(v url.Values) { v.Set("tz", "Mars/Base") },
		func(v url.Values) { v.Set("mute", "forever") },
	} {
		v := scheduleForm()
		bad(v)
		if res, _ := post(t, ts.URL+"/settings/save", v); res.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("invalid accepted: %v -> %d", v, res.StatusCode)
		}
	}
	// the schedule's zone drives the times on the pages
	if _, body := get(t, ts.URL+"/settings"); !strings.Contains(body, `<option selected>America/Sao_Paulo</option>`) {
		t.Error("zone")
	}
}

func TestSettingsCSRF(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/settings/save", strings.NewReader(scheduleForm().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site save: %d", res.StatusCode)
	}
	if _, ok, _ := lastDB.Schedule(); ok {
		t.Fatal("saved from another site")
	}
}

// TestFormBodyLimit: a form's body is capped (maxForm) before goweb's CSRF check reads it,
// which alone would parse up to 1 MiB. The same form, small, goes through.
func TestFormBodyLimit(t *testing.T) {
	es := testServerAs(t, "gcn", "editor")
	_, page := get(t, es.URL+"/settings")
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF field on the settings page")
	}
	send := func(pad int) *http.Response {
		body := url.Values{"csrf": {m[1]}, "pad": {strings.Repeat("a", pad)}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, es.URL+"/settings/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded") // no Sec-Fetch-Site: the token is read from the body
		c := *testClient
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := send(maxForm); res.StatusCode == http.StatusSeeOther {
		t.Fatalf("a form over %d bytes was read: %d %s", maxForm, res.StatusCode, res.Header.Get("Location"))
	}
	if jobs, _ := lastDB.Jobs(5); len(jobs) != 0 {
		t.Fatalf("an oversized form queued a check: %+v", jobs)
	}
	if res := send(10); res.Header.Get("Location") != "/settings?done=queued" {
		t.Fatalf("a small form: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}
