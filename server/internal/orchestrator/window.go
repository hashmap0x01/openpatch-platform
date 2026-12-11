// Package orchestrator contains the pure decision logic for staged patch
// rollouts: maintenance windows, rollout state transitions and failure-budget
// checks. It has no database or network dependency so it can be unit tested
// without a live control plane.
package orchestrator

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Field is one parsed cron field: the set of values it allows.
type Field struct {
	values map[int]bool
	any    bool
}

func (f Field) matches(value int) bool {
	return f.any || f.values[value]
}

// Schedule is a standard five-field cron expression evaluated in UTC.
type Schedule struct {
	Minute, Hour, DayOfMonth, Month, DayOfWeek Field
}

var monthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

var dayNames = map[string]int{
	"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

// ParseSchedule accepts `*`, `*/step`, single values, ranges and
// comma-separated lists. Day names (mon-fri) and month names (jan) are
// accepted for readability.
func ParseSchedule(spec string) (Schedule, error) {
	fields := strings.Fields(strings.TrimSpace(spec))
	if len(fields) != 5 {
		return Schedule{}, fmt.Errorf("cron needs 5 fields, got %d: %q", len(fields), spec)
	}
	minute, err := parseField(fields[0], 0, 59, nil)
	if err != nil {
		return Schedule{}, fmt.Errorf("minute: %w", err)
	}
	hour, err := parseField(fields[1], 0, 23, nil)
	if err != nil {
		return Schedule{}, fmt.Errorf("hour: %w", err)
	}
	dom, err := parseField(fields[2], 1, 31, nil)
	if err != nil {
		return Schedule{}, fmt.Errorf("day of month: %w", err)
	}
	month, err := parseField(fields[3], 1, 12, monthNames)
	if err != nil {
		return Schedule{}, fmt.Errorf("month: %w", err)
	}
	dow, err := parseField(fields[4], 0, 7, dayNames)
	if err != nil {
		return Schedule{}, fmt.Errorf("day of week: %w", err)
	}
	// Cron treats both Sunday 0 and Sunday 7 as the same day.
	if dow.values[7] {
		dow.values[0] = true
		delete(dow.values, 7)
	}
	return Schedule{Minute: minute, Hour: hour, DayOfMonth: dom, Month: month, DayOfWeek: dow}, nil
}

func parseField(raw string, min, max int, names map[string]int) (Field, error) {
	out := Field{values: map[int]bool{}}
	if raw == "*" {
		out.any = true
		for value := min; value <= max; value++ {
			out.values[value] = true
		}
		return out, nil
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			return Field{}, fmt.Errorf("empty list item")
		}
		step := 1
		if base, rest, found := strings.Cut(part, "/"); found {
			parsed, err := strconv.Atoi(rest)
			if err != nil || parsed < 1 {
				return Field{}, fmt.Errorf("bad step %q", part)
			}
			step = parsed
			part = base
		}
		start, end := 0, 0
		switch {
		case part == "*":
			start, end = min, max
		case strings.Contains(part, "-"):
			left, right, _ := strings.Cut(part, "-")
			var err error
			start, err = parseInt(left, names)
			if err != nil {
				return Field{}, err
			}
			end, err = parseInt(right, names)
			if err != nil {
				return Field{}, err
			}
		default:
			value, err := parseInt(part, names)
			if err != nil {
				return Field{}, err
			}
			start, end = value, value
		}
		if start < min || end > max || start > end {
			return Field{}, fmt.Errorf("%q outside %d-%d", part, min, max)
		}
		for value := start; value <= end; value += step {
			out.values[value] = true
		}
	}
	if len(out.values) == 0 {
		return Field{}, fmt.Errorf("no values in %q", raw)
	}
	return out, nil
}

func parseInt(raw string, names map[string]int) (int, error) {
	raw = strings.TrimSpace(raw)
	if names != nil {
		if value, ok := names[raw]; ok {
			return value, nil
		}
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", raw)
	}
	return value, nil
}

// Matches reports whether the schedule fires at the given minute. The time's
// location is significant: 15:00 means 15:00 in that location, not UTC.
// Cron's day-of-month/day-of-week rule applies: when both are restricted,
// either one matching is enough.
func (s Schedule) Matches(at time.Time) bool {
	if !s.Minute.matches(at.Minute()) || !s.Hour.matches(at.Hour()) || !s.Month.matches(int(at.Month())) {
		return false
	}
	dom := s.DayOfMonth.matches(at.Day())
	dow := s.DayOfWeek.matches(int(at.Weekday()))
	domRestricted := !s.DayOfMonth.any
	dowRestricted := !s.DayOfWeek.any
	switch {
	case domRestricted && dowRestricted:
		return dom || dow
	case domRestricted:
		return dom
	case dowRestricted:
		return dow
	default:
		return true
	}
}

// WindowDuration is how long a maintenance window stays open after its cron
// expression fires. The SPEC stores only the opening expression, so the
// orchestrator assumes the common two-hour administrative window.
const WindowDuration = 2 * time.Hour

// IsOpen reports whether the cron expression fires in at's minute.
func IsOpen(spec string, at time.Time) bool {
	schedule, err := ParseSchedule(spec)
	if err != nil {
		return false
	}
	return schedule.Matches(at)
}

// InWindow reports whether at falls inside a maintenance window: a scheduled
// opening at or before at, no more than WindowDuration ago.
func InWindow(spec string, at time.Time) bool {
	schedule, err := ParseSchedule(spec)
	if err != nil {
		return false
	}
	// The zone of `at` is the zone the cron fields are read in. Callers that
	// want UTC pass a UTC time; a ring's timezone passes a time in that zone.
	at = at.Truncate(time.Minute)
	for back := time.Duration(0); back <= WindowDuration; back += time.Minute {
		if schedule.Matches(at.Add(-back)) {
			return true
		}
	}
	return false
}

// NextOpening returns the first minute strictly after `from` that the schedule
// matches. It searches one year ahead and reports false when the expression
// never fires in that period.
func NextOpening(spec string, from time.Time) (time.Time, bool) {
	schedule, err := ParseSchedule(spec)
	if err != nil {
		return time.Time{}, false
	}
	cursor := from.Truncate(time.Minute).Add(time.Minute)
	limit := cursor.AddDate(1, 0, 0)
	for cursor.Before(limit) {
		if schedule.Matches(cursor) {
			return cursor, true
		}
		cursor = cursor.Add(time.Minute)
	}
	return time.Time{}, false
}

// Gate is the answer to "may this node dispatch install tasks right now?".
type Gate struct {
	Allowed      bool
	WithinWindow bool
	NextOpening  time.Time
	Reason       string
}

// EvaluatePush combines rollout state and maintenance window into one gate.
// A closed window does not reject an operator push: the tasks are queued for
// the next opening. A paused, completed or rolled-back ring rejects dispatch
// until it is resumed.
func EvaluatePush(state, cron string, now time.Time) Gate {
	return EvaluatePushIn(state, cron, now, time.UTC)
}

// EvaluatePushIn is EvaluatePush for a ring with its own timezone. The cron
// expression is read on the wall clock of loc, which is what the operator sees
// in the edit dialog. A nil location means UTC.
func EvaluatePushIn(state, cron string, now time.Time, loc *time.Location) Gate {
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	switch state {
	case "paused":
		return Gate{Reason: "ring rollout is paused"}
	case "rolled_back":
		return Gate{Reason: "ring was rolled back; resume the rollout first"}
	}
	// A complete ring is idle, not locked. Pushing a new approved patch starts
	// a new rollout; startRingRollout moves the state back to in_progress.
	if strings.TrimSpace(cron) == "" {
		return Gate{Allowed: true, WithinWindow: true}
	}
	if InWindow(cron, now) {
		return Gate{Allowed: true, WithinWindow: true}
	}
	next, ok := NextOpening(cron, now)
	if !ok {
		return Gate{Allowed: true, WithinWindow: true}
	}
	return Gate{Allowed: true, WithinWindow: false, NextOpening: next,
		Reason: "outside the maintenance window; queued for " + next.Format(time.RFC3339)}
}

// ResolveLocation turns the stored ring timezone into a location and the IANA
// name the dashboard should display. An empty value or "local" means the
// server's own zone, which keeps existing rings behaviour-compatible.
func ResolveLocation(name string) (*time.Location, string) {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, "local") {
		loc := time.Local
		if loc == nil {
			return time.UTC, "UTC"
		}
		return loc, loc.String()
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC, "UTC"
	}
	return loc, name
}

// Transition applies a rollout action to a state. It returns the next state
// and whether the action is valid for the current state.
func Transition(state, action string) (string, bool) {
	switch action {
	case "start", "resume", "retry":
		switch state {
		case "scheduled", "paused", "rolled_back", "complete":
			return "in_progress", true
		case "in_progress":
			return "in_progress", true
		}
	case "pause":
		switch state {
		case "scheduled", "in_progress":
			return "paused", true
		case "paused":
			return "paused", true
		}
	case "rollback":
		if state != "rolled_back" {
			return "rolled_back", true
		}
		return state, true
	case "complete":
		if state == "in_progress" {
			return "complete", true
		}
	}
	return state, false
}

// ShouldPause reports whether a failure rate has exceeded a ring's budget.
// A minimum sample of five tasks prevents one early failure from stopping a
// large rollout.
func ShouldPause(thresholdPercent float64, failures, total int) bool {
	if total < 5 || failures <= 0 || thresholdPercent <= 0 {
		return false
	}
	rate := float64(failures) * 100.0 / float64(total)
	return rate > thresholdPercent
}
