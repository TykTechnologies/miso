package policy

import (
	"testing"
	"time"
)

func workWeek() Preferences {
	return Preferences{
		IdleTimeout:         "1h",
		WorkingHours:        &Window{Timezone: "Europe/London", Days: []string{"mon", "fri"}, Start: "09:00", End: "18:00", IdleTimeout: "2h"},
		OutsideWorkingHours: &Outside{IdleTimeout: "20m"},
	}
}

func TestEffective(t *testing.T) {
	p, l := workWeek(), Defaults()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	check := func(when, source string, seconds int) {
		t.Helper()
		at, err := time.Parse(time.RFC3339, when)
		if err != nil {
			t.Fatal(err)
		}
		e := l.Resolve(p, at)
		if idle, grace := e.Seconds(); idle != seconds || grace != 300 || e.Source != source || e.Limits != l {
			t.Fatalf("%s: got %+v; want %s %d", when, e, source, seconds)
		}
	}

	const monday = "2026-03-30T08:00:00Z" // 09:00 BST
	check("2026-03-27T08:59:59Z", "outside_working_hours", 1200)
	check("2026-03-27T09:00:00Z", "working_hours", 7200)
	check(monday, "working_hours", 7200)
	check("2026-03-30T16:59:59Z", "working_hours", 7200)
	check("2026-03-30T17:00:00Z", "outside_working_hours", 1200)
	check("2026-03-31T12:00:00Z", "outside_working_hours", 1200)

	// Existing values outside a changed policy clamp. Do not accept new violations.
	l.MinIdleTimeout, l.MaxIdleTimeout = "25m", "1h"
	if l.Check(p) == nil {
		t.Fatal("accepted limits violations")
	}
	check(monday, "global_max", 3600)
	check("2026-03-31T12:00:00Z", "global_min", 1500)
	p.OutsideWorkingHours = nil
	if l.Check(p) == nil {
		t.Fatal("accepted excessive working-hours timeout")
	}
	check("2026-03-31T12:00:00Z", "personal", 3600)
	p.IdleTimeout = ""
	check("2026-03-31T12:00:00Z", "global", 1800)
	p = Preferences{}
	if err := l.Check(p); err != nil {
		t.Fatal(err)
	}
	check(monday, "global", 1800)

	w := workWeek().WorkingHours
	p.WorkingHours = w
	l = Defaults()
	w.Days = []string{"sat"}
	w.Start, w.End = "23:00", "01:30"
	check("2026-10-24T21:59:59Z", "global", 1800)
	check("2026-10-24T22:00:00Z", "working_hours", 7200)
	check("2026-10-25T00:15:00Z", "working_hours", 7200) // 01:15 BST
	check("2026-10-25T00:30:00Z", "global", 1800)
	check("2026-10-25T01:15:00Z", "working_hours", 7200) // 01:15 GMT
	check("2026-10-25T01:30:00Z", "global", 1800)
	check("2026-10-25T23:00:00Z", "global", 1800)
	check("2026-03-29T00:59:59Z", "working_hours", 7200)
	check("2026-03-29T01:00:00Z", "global", 1800)

	// Should a previously valid zone disappear, defer sleep conservatively.
	w.Timezone = "Europe/Removed"
	check(monday, "global_max", 14400)
}

func TestRejectInvalidPreferences(t *testing.T) {
	for name, edit := range map[string]func(*Preferences){
		"idle":        func(p *Preferences) { p.IdleTimeout = "899s" },
		"duration":    func(p *Preferences) { p.IdleTimeout = "1000.5s" },
		"negative":    func(p *Preferences) { p.IdleTimeout = "-2h" },
		"missing":     func(p *Preferences) { p.WorkingHours.IdleTimeout = "" },
		"outside":     func(p *Preferences) { p.OutsideWorkingHours.IdleTimeout = "4h1s" },
		"no schedule": func(p *Preferences) { p.WorkingHours = nil },
		"no days":     func(p *Preferences) { p.WorkingHours.Days = nil },
		"duplicate":   func(p *Preferences) { p.WorkingHours.Days = []string{"sun", "sun"} },
		"bad day":     func(p *Preferences) { p.WorkingHours.Days = []string{"mo"} },
		"zero-length": func(p *Preferences) { p.WorkingHours.End = p.WorkingHours.Start },
		"short":       func(p *Preferences) { p.WorkingHours.Start = "9:00" },
		"bad clock":   func(p *Preferences) { p.WorkingHours.End = "24:00" },
	} {
		p := workWeek()
		edit(&p)
		if p.Validate() == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, zone := range []string{"", "Local", "localtime", "America/Unknown", "../UTC", "/etc/localtime", "Etc/../UTC", "Asia//Tokyo"} {
		p := workWeek()
		p.WorkingHours.Timezone = zone
		if p.Validate() == nil {
			t.Errorf("accepted zone %q", zone)
		}
	}
}

func TestLimits(t *testing.T) {
	l := Limits{"15m", "4h", "1800s", "1m", "1s"}
	p := workWeek()
	p.WorkingHours.Timezone = "UTC"
	p.IdleTimeout, p.WorkingHours.IdleTimeout = "15m", "4h"
	if err := l.Check(p); err != nil {
		t.Fatal(err)
	}
	if _, grace := l.Resolve(p, time.Time{}).Seconds(); grace != 60 {
		t.Fatal(grace)
	}
	for _, bad := range []Limits{
		{}, {"14m", "4h", "30m", "5m", "4h"}, {"15m", "4h1s", "30m", "5m", "4h"},
		{"1h", "4h", "30m", "5m", "4h"}, {"15m", "1h", "2h", "5m", "4h"},
		{"15m", "4h", "30m", "59s", "4h"}, {"15m", "4h", "30m", "3601s", "4h"},
		{"15m", "4h", "30m", "5m", "0s"}, {"15m", "4h", "30m", "5m", "4h1s"},
	} {
		if bad.Validate() == nil || bad.Check(Preferences{}) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
