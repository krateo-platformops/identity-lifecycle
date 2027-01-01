package people

import (
	"net/http"
	"testing"
)

func TestAccessEndsWithin(t *testing.T) {
	for _, within := range []int{4500, 0} {
		a := newApp(t)
		a.s.Settings.AccessEndsWithin = within
		for _, path := range []string{"", "/j1"} {
			status, body := a.call("ada", http.MethodGet, path, "")
			got, has := body["accessEndsWithinSeconds"]
			switch {
			case status != 200:
				t.Fatal(status, body)
			case within == 0 && has:
				t.Error("a time that nobody knows is told", path, got)
			case within != 0 && got != float64(within):
				t.Error(path, body)
			}
		}
	}
}

func TestSecondsAboveZero(t *testing.T) {
	for v, want := range map[string]int{"": 0, "1": 1, "4500": 4500} {
		if got, err := secondsAboveZero(v); err != nil || got != want {
			t.Error(v, got, err)
		}
	}
	for _, v := range []string{"0", "-1", "1.5", "12s", "x", " 1"} {
		if got, err := secondsAboveZero(v); err == nil {
			t.Error(v, got)
		}
	}
}
