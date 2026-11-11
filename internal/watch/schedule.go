package watch

import (
	"fmt"
	"slices"
	"time"
)

// Schedule is when the worker checks and sends the daily summary. It lives in the
// database and is changed on the panel; nothing about it is in cron.
type Schedule struct {
	EveryHours  int       `json:"every_hours"`  // 1, 3, 6, 12 or 24
	Minute      int       `json:"minute"`       // 0-59, the minute of the hour the checks start
	Summary     bool      `json:"summary"`      // send the daily summary
	SummaryHour int       `json:"summary_hour"` // 0-23, local time
	TZ          string    `json:"tz"`           // where the hours above are counted
	MuteUntil   time.Time `json:"mute_until,omitzero"`
}

// EveryChoices are the frequencies offered: below an hour finds nothing more (the sources
// change slowly) and costs ~37 NVD requests a run.
var EveryChoices = []int{1, 3, 6, 12, 24}

// MaxMute: a muted run still advances the window, and the next one looks back two days,
// so held alerts are only certain to go out if the mute ends well inside that.
const MaxMute = 36 * time.Hour

// DefaultSchedule is what the cron of 0.6 did: every 6 hours at minute 17, summary at
// 10:00 in the [daily_summary] time zone.
func DefaultSchedule(cfg *Config) Schedule {
	tz := "UTC"
	if cfg != nil && cfg.DailySummary["timezone"] != "" {
		tz = cfg.DailySummary["timezone"]
	}
	return Schedule{EveryHours: 6, Minute: 17, Summary: true, SummaryHour: 10, TZ: tz}
}

// Validate checks every field.
func (s Schedule) Validate() error {
	switch {
	case !slices.Contains(EveryChoices, s.EveryHours):
		return fmt.Errorf("every_hours must be one of %v", EveryChoices)
	case s.Minute < 0 || s.Minute > 59:
		return fmt.Errorf("minute must be 0-59")
	case s.SummaryHour < 0 || s.SummaryHour > 23:
		return fmt.Errorf("summary_hour must be 0-23")
	}
	if _, err := time.LoadLocation(s.TZ); err != nil || s.TZ == "" {
		return fmt.Errorf("unknown time zone %q", s.TZ)
	}
	return nil
}

// Loc is the schedule's time zone (UTC if it is not valid).
func (s Schedule) Loc() *time.Location {
	if l, err := time.LoadLocation(s.TZ); err == nil && s.TZ != "" {
		return l
	}
	return time.UTC
}

// slotsAround lists the check times of the day before, the day of and the day after t.
func (s Schedule) slotsAround(t time.Time) []time.Time {
	loc := s.Loc()
	l := t.In(loc)
	var out []time.Time
	for d := -1; d <= 1; d++ {
		day := time.Date(l.Year(), l.Month(), l.Day()+d, 0, 0, 0, 0, loc)
		for h := 0; h < 24; h += s.EveryHours {
			out = append(out, time.Date(day.Year(), day.Month(), day.Day(), h, s.Minute, 0, 0, loc))
		}
	}
	return out
}

// LastSlot is the latest check time at or before now.
func (s Schedule) LastSlot(now time.Time) time.Time {
	var last time.Time
	for _, t := range s.slotsAround(now) {
		if !t.After(now) {
			last = t
		}
	}
	return last
}

// NextSlots are the next n check times after now.
func (s Schedule) NextSlots(now time.Time, n int) []time.Time {
	var out []time.Time
	for t := now; len(out) < n; t = t.Add(24 * time.Hour) {
		for _, x := range s.slotsAround(t) {
			if x.After(now) && (len(out) == 0 || x.After(out[len(out)-1])) && len(out) < n {
				out = append(out, x)
			}
		}
	}
	return out
}

// SummaryAt is today's summary time (local day of now).
func (s Schedule) SummaryAt(now time.Time) time.Time {
	l := now.In(s.Loc())
	return time.Date(l.Year(), l.Month(), l.Day(), s.SummaryHour, 0, 0, 0, s.Loc())
}

// Muted says whether alerts are held at now.
func (s Schedule) Muted(now time.Time) bool { return now.Before(s.MuteUntil) }

// Describe is the schedule in one line, for the change log.
func (s Schedule) Describe() string {
	sum := "no summary"
	if s.Summary {
		sum = fmt.Sprintf("summary %02d:00", s.SummaryHour)
	}
	mute := ""
	if !s.MuteUntil.IsZero() {
		mute = " · alerts held until " + s.MuteUntil.In(s.Loc()).Format("2006-01-02 15:04")
	}
	return fmt.Sprintf("every %d h at minute %02d · %s · %s%s", s.EveryHours, s.Minute, sum, s.TZ, mute)
}

// Due is what the worker should queue at now.
type Due struct {
	CheckSlot   time.Time // zero = no check due
	SummaryDate string    // "" = no summary due; else the local date it is sent on
}

// WhatIsDue decides what to queue. lastCheck is the last run (by cron or worker), so a slot
// already covered is not run again; firstStart means no summary was ever queued, and then
// a summary hour already passed today is skipped (cron may have sent it).
func (s Schedule) WhatIsDue(now, lastCheck time.Time, firstStart bool) Due {
	var d Due
	if slot := s.LastSlot(now); !slot.IsZero() && lastCheck.Before(slot) {
		d.CheckSlot = slot
	}
	if s.Summary {
		at := s.SummaryAt(now)
		if !now.Before(at) && !(firstStart && now.Sub(at) > 10*time.Minute) {
			d.SummaryDate = at.Format("2006-01-02")
		}
	}
	return d
}
