package main

import (
	"errors"
	"net/http"
	"path"
	"slices"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The settings pages. 0.7.0 has the schedule ("Agenda"): administrators change it,
// editors may queue a check now, everyone signed in sees it and the worker's state.

// scheduleStore is what these pages need from the store.
type scheduleStore interface {
	Schedule() (watch.Schedule, bool, error)
	ScheduleChanged() (store.ScheduleMeta, error)
	SaveSchedule(sc watch.Schedule, by, change string, at time.Time) error
	ScheduleLog(limit int) ([]store.LogEntry, error)
	Jobs(limit int) ([]store.Job, error)
	Pending() (bool, error)
	Enqueue(kind, key, by string, runAt, now time.Time) error
	WorkerLastSeen() (time.Time, error)
}

// workerAlive: the worker ticks every 30 s; two minutes of silence means it is down.
const workerAlive = 2 * time.Minute

// tzChoices are offered in the time zone list (plus the current one).
var tzChoices = []string{"America/Campo_Grande", "America/Cuiaba", "America/Sao_Paulo", "America/Manaus", "America/Fortaleza", "UTC", "Europe/Lisbon"}

// schedule is the saved schedule, or the default the worker will write on its first tick.
func (s *server) schedule() (watch.Schedule, bool) {
	if sc, ok, err := s.sched.Schedule(); err == nil && ok {
		return sc, true
	}
	return watch.DefaultSchedule(&watch.Config{DailySummary: map[string]string{"timezone": s.cfg.tz.String()}}), false
}

// loc is where dates on the pages are shown: the schedule's zone, else panel.timezone.
func (s *server) loc() *time.Location {
	if sc, ok, err := s.sched.Schedule(); err == nil && ok {
		return sc.Loc()
	}
	return s.cfg.tz
}

type settingsPage struct {
	S          watch.Schedule
	Saved      bool // a schedule is stored (else the default is shown)
	Changed    store.ScheduleMeta
	Next       []time.Time
	SummaryAt  time.Time
	Muted      bool
	Alive      bool
	LastSeen   time.Time
	Jobs       []store.Job
	Log        []store.LogEntry
	Pending    bool
	CanEdit    bool // administrators
	CanRun     bool // editors and up
	Every      []int
	Minutes    []int
	Hours      []int
	TZs        []string
	KumaWarn   bool
	Msg        string
	ErrKey     string
	Tomorrow08 time.Time
	Config     store.ConfigStatus // the config file as the worker reported it
	ConfigOK   bool               // a report exists (a 0.20+ worker)
	ConfigFile string             // the file's name, without the directory
}

func (s *server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, r.URL.Query().Get("done"), "")
}

func (s *server) renderSettings(w http.ResponseWriter, r *http.Request, status int, msg, errKey string) {
	p := s.newPage(w, r)
	p.Nav = "settings"
	sc, saved := s.schedule()
	now := s.now()
	d := settingsPage{S: sc, Saved: saved, Next: sc.NextSlots(now, 4), Muted: sc.Muted(now), Every: watch.EveryChoices,
		ErrKey: errKey, KumaWarn: sc.EveryHours > 6}
	if sc.Daily {
		d.SummaryAt = sc.DailyAt(now)
		if !d.SummaryAt.After(now) {
			d.SummaryAt = d.SummaryAt.AddDate(0, 0, 1)
		}
	}
	u := s.user(r)
	d.CanEdit, d.CanRun = u.Level >= auth.Admin, u.Level >= auth.Editor
	var err error
	if d.Changed, err = s.sched.ScheduleChanged(); err != nil {
		s.fail(w, r, "schedule", err)
		return
	}
	if d.LastSeen, err = s.sched.WorkerLastSeen(); err != nil {
		s.fail(w, r, "worker", err)
		return
	}
	d.Alive = !d.LastSeen.IsZero() && now.Sub(d.LastSeen) < workerAlive
	if d.Jobs, err = s.sched.Jobs(15); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	if d.Log, err = s.sched.ScheduleLog(10); err != nil {
		s.fail(w, r, "schedule log", err)
		return
	}
	if d.Pending, err = s.sched.Pending(); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	if d.Config, d.ConfigOK, err = s.db.GetConfigStatus(); err != nil {
		s.fail(w, r, "config status", err)
		return
	}
	d.ConfigFile = path.Base(d.Config.Path)
	if d.Pending {
		p.Refresh = 5 // reload while a job is queued or running (no script needed)
	}
	for i := 0; i < 60; i++ {
		d.Minutes = append(d.Minutes, i)
	}
	for i := 0; i < 24; i++ {
		d.Hours = append(d.Hours, i)
	}
	d.TZs = tzChoices
	if !slices.Contains(d.TZs, sc.TZ) {
		d.TZs = append([]string{sc.TZ}, d.TZs...)
	}
	l := now.In(sc.Loc())
	d.Tomorrow08 = time.Date(l.Year(), l.Month(), l.Day()+1, 8, 0, 0, 0, sc.Loc())
	if _, ok := p.T["done_"+msg]; ok {
		d.Msg = msg
	}
	p.Data = d
	s.render(w, status, "settings.html", p)
}

// handleSettingsSave changes the schedule (administrators).
func (s *server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	old, _ := s.schedule()
	atoi := func(k string) int {
		n, err := strconv.Atoi(r.PostFormValue(k))
		if err != nil {
			return -1
		}
		return n
	}
	sc := watch.Schedule{EveryHours: atoi("every"), Minute: atoi("minute"), Daily: r.PostFormValue("summary") == "1",
		DailyHour: atoi("summary_hour"), TZ: r.PostFormValue("tz"), MuteUntil: old.MuteUntil}
	if sc.Validate() != nil || (!slices.Contains(tzChoices, sc.TZ) && sc.TZ != old.TZ) {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, "", "e_schedule")
		return
	}
	now := s.now()
	switch r.PostFormValue("mute") {
	case "keep":
	case "none":
		sc.MuteUntil = time.Time{}
	case "2h":
		sc.MuteUntil = now.Add(2 * time.Hour).UTC()
	case "tomorrow":
		l := now.In(sc.Loc())
		sc.MuteUntil = time.Date(l.Year(), l.Month(), l.Day()+1, 8, 0, 0, 0, sc.Loc()).UTC()
	default:
		s.renderSettings(w, r, http.StatusUnprocessableEntity, "", "e_schedule")
		return
	}
	if sc.MuteUntil.Sub(now) > watch.MaxMute {
		sc.MuteUntil = now.Add(watch.MaxMute).UTC()
	}
	if err := s.sched.SaveSchedule(sc, s.user(r).Name, sc.Describe("summary"), now.UTC()); err != nil {
		s.fail(w, r, "schedule save", err)
		return
	}
	http.Redirect(w, r, "/settings?done=saved", http.StatusSeeOther)
}

// handleSettingsRun queues a check now (editors). One manual check at a time.
func (s *server) handleSettingsRun(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	err := s.sched.Enqueue("check", jobs.ManualKey("check"), s.user(r).Name, now, now)
	switch {
	case errors.Is(err, store.ErrQueued):
		http.Redirect(w, r, "/settings?done=already", http.StatusSeeOther)
	case err != nil:
		s.fail(w, r, "queue", err)
	default:
		http.Redirect(w, r, "/settings?done=queued", http.StatusSeeOther)
	}
}
