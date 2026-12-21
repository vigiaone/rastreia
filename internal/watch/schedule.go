package watch

import "gitlab.gutocarvalho.net/open/base/goweb/jobs"

// Schedule is when the worker checks and sends the daily summary (goweb/jobs: the periodic
// job is "check", the daily one "summary"). It lives in the database and is changed on the
// panel; nothing about it is in cron.
type Schedule = jobs.Schedule

// EveryChoices are the frequencies offered: below an hour finds nothing more (the sources
// change slowly) and costs ~37 NVD requests a run.
var EveryChoices = jobs.EveryChoices

// MaxMute: a muted run still advances the window, and the next one looks back two days,
// so held alerts are only certain to go out if the mute ends well inside that.
const MaxMute = jobs.MaxMute

// DefaultSchedule is what the cron of 0.6 did: every 6 hours at minute 17, summary at
// 10:00 in the [daily_summary] time zone.
func DefaultSchedule(cfg *Config) Schedule {
	tz := "UTC"
	if cfg != nil && cfg.DailySummary["timezone"] != "" {
		tz = cfg.DailySummary["timezone"]
	}
	return Schedule{EveryHours: 6, Minute: 17, Daily: true, DailyHour: 10, TZ: tz}
}
