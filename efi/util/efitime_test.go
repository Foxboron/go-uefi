package util

import (
	"testing"
	"time"
)

// EFI_VARIABLE_AUTHENTICATION_2 timestamps are compared by firmware as raw
// fields and TimeZone is left at 0, so NewEFITime must return UTC regardless
// of the timezone the process runs in.
func TestNewEFITimeIsUTC(t *testing.T) {
	for _, offset := range []int{5*3600 + 1800, -8 * 3600} {
		loc := time.FixedZone("test", offset)
		t.Run(time.Now().In(loc).Format("-07:00"), func(t *testing.T) {
			saved := time.Local
			time.Local = loc
			defer func() { time.Local = saved }()

			before := time.Now().UTC().Truncate(time.Second)
			e := NewEFITime()
			after := time.Now().UTC()

			got := time.Date(int(e.Year), time.Month(e.Month), int(e.Day), int(e.Hour), int(e.Minute), int(e.Second), 0, time.UTC)
			if got.Before(before) || got.After(after) {
				t.Fatalf("NewEFITime() = %s, want a UTC time between %s and %s", got.Format(time.DateTime), before.Format(time.DateTime), after.Format(time.DateTime))
			}
			if e.TimeZone != 0 {
				t.Fatalf("TimeZone = %d, want 0", e.TimeZone)
			}
		})
	}
}
