// Package hold works out when something that is deleted after a period may be deleted: never earlier than a fixed time after the
// date was first shown in the status, so that a setting changed to a shorter period (or switched on over old objects) never acts at once.
package hold

import "time"

// MinHold is how long after its first showing a date must wait.
const MinHold = 24 * time.Hour

// Due returns the date and the time it was first shown. calculated is the date the period gives; prevDue and prevShown are what the status
// holds (nil when nothing is shown yet). The date is the later of calculated and shown+minHold. A date that comes out EARLIER than the one
// shown (a shorter setting) is shown again from now: the wait starts over. changed says whether either value differs from the status.
func Due(calculated time.Time, prevDue, prevShown *time.Time, minHold time.Duration, now time.Time) (due, shown time.Time, changed bool) {
	if minHold < 0 {
		minHold = 0
	}
	later := func(shown time.Time) time.Time {
		if floor := shown.Add(minHold); calculated.Before(floor) {
			return floor
		}
		return calculated
	}
	shown = now
	if prevDue != nil && prevShown != nil {
		shown = *prevShown
	}
	due = later(shown)
	if prevDue != nil && due.Before(*prevDue) {
		shown = now
		due = later(shown)
	}
	changed = prevDue == nil || prevShown == nil || !prevDue.Equal(due) || !prevShown.Equal(shown)
	return due, shown, changed
}
