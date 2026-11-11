package watch

import (
	"testing"
	"time"
)

func TestScheduleSlots(t *testing.T) {
	sc := Schedule{EveryHours: 6, Minute: 17, Summary: true, SummaryHour: 10, TZ: "America/Campo_Grande"}
	loc := sc.Loc()
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) }
	cases := []struct {
		now, last time.Time
	}{
		{at(11, 6, 17), at(11, 6, 17)},
		{at(11, 6, 16), at(11, 0, 17)},
		{at(11, 0, 5), at(10, 18, 17)}, // before the first slot of the day: yesterday's last
		{at(11, 23, 59), at(11, 18, 17)},
	}
	for _, c := range cases {
		if got := sc.LastSlot(c.now); !got.Equal(c.last) {
			t.Errorf("LastSlot(%v) = %v, want %v", c.now, got, c.last)
		}
	}
	next := sc.NextSlots(at(11, 19, 0), 3)
	if len(next) != 3 || !next[0].Equal(at(12, 0, 17)) || !next[2].Equal(at(12, 12, 17)) {
		t.Fatalf("NextSlots: %v", next)
	}
	day := Schedule{EveryHours: 24, Minute: 0, TZ: "UTC"}
	if got := day.LastSlot(time.Date(2026, 11, 11, 13, 0, 0, 0, time.UTC)); !got.Equal(time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("24 h: %v", got)
	}
}

func TestWhatIsDue(t *testing.T) {
	sc := Schedule{EveryHours: 6, Minute: 17, Summary: true, SummaryHour: 10, TZ: "America/Campo_Grande"}
	loc := sc.Loc()
	at := func(h, m int) time.Time { return time.Date(2026, 11, 11, h, m, 0, 0, loc) }
	// a slot not yet covered is due
	if d := sc.WhatIsDue(at(6, 20), at(0, 18), false); !d.CheckSlot.Equal(at(6, 17)) {
		t.Fatalf("due: %+v", d)
	}
	// cutover: the old cron already ran after the slot -> nothing to do
	if d := sc.WhatIsDue(at(6, 20), at(6, 18), false); !d.CheckSlot.IsZero() {
		t.Fatalf("covered slot queued again: %+v", d)
	}
	// summary: due after its hour; on the worker's first start far past it, skipped
	if d := sc.WhatIsDue(at(10, 2), at(6, 18), false); d.SummaryDate != "2026-11-11" {
		t.Fatalf("summary: %+v", d)
	}
	if d := sc.WhatIsDue(at(14, 0), at(12, 18), true); d.SummaryDate != "" {
		t.Fatalf("first start after the summary hour must not resend it: %+v", d)
	}
	if d := sc.WhatIsDue(at(9, 59), at(6, 18), false); d.SummaryDate != "" {
		t.Fatalf("summary before its hour: %+v", d)
	}
	off := sc
	off.Summary = false
	if d := off.WhatIsDue(at(10, 2), at(6, 18), false); d.SummaryDate != "" {
		t.Fatal("summary off")
	}
}

func TestScheduleValidate(t *testing.T) {
	ok := DefaultSchedule(&Config{DailySummary: map[string]string{"timezone": "America/Campo_Grande"}})
	if err := ok.Validate(); err != nil || ok.EveryHours != 6 || ok.Minute != 17 || ok.SummaryHour != 10 || ok.TZ != "America/Campo_Grande" {
		t.Fatalf("%+v %v", ok, err)
	}
	for _, bad := range []Schedule{
		{EveryHours: 2, TZ: "UTC"}, {EveryHours: 6, Minute: 60, TZ: "UTC"}, {EveryHours: 6, SummaryHour: 24, TZ: "UTC"}, {EveryHours: 6, TZ: "Mars/Base"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
