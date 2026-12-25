// Package policy resolves per-developer idle timers under operator limits.
// It does not grant a wake, a hold, or permission to ignore active work.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	_ "time/tzdata" // Also work on images without a system zoneinfo database.
)

type Preferences struct {
	IdleTimeout         string   `json:"idle_timeout,omitempty" yaml:"idle_timeout,omitempty"`
	WorkingHours        *Window  `json:"working_hours,omitempty" yaml:"working_hours,omitempty"`
	OutsideWorkingHours *Outside `json:"outside_working_hours,omitempty" yaml:"outside_working_hours,omitempty"`
}

type Window struct {
	Timezone    string   `json:"timezone" yaml:"timezone"`
	Days        []string `json:"days" yaml:"days"`
	Start       string   `json:"start" yaml:"start"`
	End         string   `json:"end" yaml:"end"`
	IdleTimeout string   `json:"idle_timeout" yaml:"idle_timeout"`
}

type Outside struct {
	IdleTimeout string `json:"idle_timeout" yaml:"idle_timeout"`
}

type Limits struct {
	MinIdleTimeout     string `json:"min_idle_timeout" yaml:"min_idle_timeout"`
	MaxIdleTimeout     string `json:"max_idle_timeout" yaml:"max_idle_timeout"`
	DefaultIdleTimeout string `json:"default_idle_timeout" yaml:"default_idle_timeout"`
	GracePeriod        string `json:"grace_period" yaml:"grace_period"`
	MaxHoldDuration    string `json:"max_hold_duration" yaml:"max_hold_duration"`
}

type Effective struct {
	IdleTimeout string `json:"idle_timeout" yaml:"idle_timeout"`
	GracePeriod string `json:"grace_period" yaml:"grace_period"`
	Source      string `json:"source" yaml:"source"`
	Limits      Limits `json:"limits" yaml:"limits"`
}

func Defaults() Limits {
	return Limits{MinIdleTimeout: "15m", MaxIdleTimeout: "4h", DefaultIdleTimeout: "30m", GracePeriod: "5m", MaxHoldDuration: "4h"}
}

// Zero is invalid for all timers. Keep subsecond durations off the guest wire.
func seconds(value string) int {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 || d > 4*time.Hour || d%time.Second != 0 {
		return 0
	}
	return int(d / time.Second)
}

func (e Effective) Seconds() (idle, grace int) {
	return seconds(e.IdleTimeout), seconds(e.GracePeriod)
}

func (l Limits) Validate() error {
	lo, hi, def := seconds(l.MinIdleTimeout), seconds(l.MaxIdleTimeout), seconds(l.DefaultIdleTimeout)
	if lo < 900 || hi > 14400 || lo > def || def > hi {
		return errors.New("require 15m <= min_idle_timeout <= default_idle_timeout <= max_idle_timeout <= 4h in whole seconds")
	}
	if grace := seconds(l.GracePeriod); grace < 60 || grace > 3600 {
		return errors.New("grace_period must be 1m to 1h in whole seconds")
	}
	if hold := seconds(l.MaxHoldDuration); hold < 1 || hold > 14400 {
		return errors.New("max_hold_duration must be 1s to 4h in whole seconds")
	}
	return nil
}

var (
	days  = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
	clock = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	zone  = regexp.MustCompile(`^(UTC|[A-Z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)+)$`)
)

func (w Window) location() (*time.Location, error) {
	if len(w.Timezone) <= 64 && zone.MatchString(w.Timezone) {
		if loc, err := time.LoadLocation(w.Timezone); err == nil {
			return loc, nil
		}
	}
	return nil, errors.New("working_hours.timezone must be UTC or an IANA timezone like Europe/London")
}

// Validate checks the absolute bounds locally. Check applies tighter corporate limits.
func (p Preferences) Validate() error { return Defaults().Check(p) }

func (l Limits) Check(p Preferences) error {
	if err := l.Validate(); err != nil {
		return err
	}
	checkIdle := func(name, value string) error {
		if s := seconds(value); s < seconds(l.MinIdleTimeout) || s > seconds(l.MaxIdleTimeout) {
			return fmt.Errorf("%sidle_timeout must be %s to %s in whole seconds", name, l.MinIdleTimeout, l.MaxIdleTimeout)
		}
		return nil
	}
	if p.IdleTimeout != "" {
		if err := checkIdle("", p.IdleTimeout); err != nil {
			return err
		}
	}
	if out := p.OutsideWorkingHours; out != nil {
		if p.WorkingHours == nil {
			return errors.New("outside_working_hours requires working_hours")
		}
		if err := checkIdle("outside_working_hours.", out.IdleTimeout); err != nil {
			return err
		}
	}
	w := p.WorkingHours
	if w == nil {
		return nil
	}
	if _, err := w.location(); err != nil {
		return err
	}
	if !clock.MatchString(w.Start) || !clock.MatchString(w.End) || w.Start == w.End {
		return errors.New("working_hours requires distinct start and end times in 24-hour HH:MM format")
	}
	if len(w.Days) == 0 {
		return errors.New("working_hours.days requires at least one day")
	}
	for i, d := range w.Days {
		if !slices.Contains(days, d) || slices.Contains(w.Days[:i], d) {
			return errors.New("working_hours.days must contain unique day names from mon to sun")
		}
	}
	return checkIdle("working_hours.", w.IdleTimeout)
}

// Compare the actual local wall clock, so a repeated DST hour matches twice
// and a skipped hour never matches. Overnight windows belong to the start day.
func (w Window) contains(local time.Time) bool {
	day, t := local.Weekday(), local.Format("15:04")
	if w.Start < w.End {
		return t >= w.Start && t < w.End && slices.Contains(w.Days, days[day])
	}
	return t >= w.Start && slices.Contains(w.Days, days[day]) ||
		t < w.End && slices.Contains(w.Days, days[(day+6)%7])
}

// Resolve assumes valid limits and previously validated preferences. Reapply
// today's bounds to stored choices, including when the developer is offline.
func (l Limits) Resolve(p Preferences, now time.Time) Effective {
	e := Effective{IdleTimeout: l.DefaultIdleTimeout, GracePeriod: l.GracePeriod, Source: "global", Limits: l}
	if p.IdleTimeout != "" {
		e.IdleTimeout, e.Source = p.IdleTimeout, "personal"
	}
	if w := p.WorkingHours; w != nil {
		loc, err := w.location()
		switch {
		case err != nil:
			e.IdleTimeout, e.Source = l.MaxIdleTimeout, "global_max"
		case w.contains(now.In(loc)):
			e.IdleTimeout, e.Source = w.IdleTimeout, "working_hours"
		case p.OutsideWorkingHours != nil:
			e.IdleTimeout, e.Source = p.OutsideWorkingHours.IdleTimeout, "outside_working_hours"
		}
	}
	switch idle := seconds(e.IdleTimeout); {
	case idle < seconds(l.MinIdleTimeout):
		e.IdleTimeout, e.Source = l.MinIdleTimeout, "global_min"
	case idle > seconds(l.MaxIdleTimeout):
		e.IdleTimeout, e.Source = l.MaxIdleTimeout, "global_max"
	}
	return e
}
