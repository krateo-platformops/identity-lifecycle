package groups

import (
	"net/http"
	"testing"
)

func disabledRig(t *testing.T, on bool) (*rig, *Group, Person) {
	t.Helper()
	r := newRig(t)
	r.svc.Settings.RefuseDisabled = on
	g := r.prov.add("/projects")
	p := r.prov.person("erin")
	p.Disabled = true
	r.prov.people[p.ID] = p
	return r, g, p
}

func TestADisabledPersonIsNotAdded(t *testing.T) {
	r, g, p := disabledRig(t, true)
	m := refused(t, r.change(http.MethodPost, "/"+g.ID+"/people", `{"username":"erin"}`), http.StatusConflict, CodePersonDisabled)
	const sentence = "erin is disabled, so they cannot be added to a group"
	if c := causesOf(m); len(c) != 1 || c[0]["reason"] != "PersonDisabled" || c[0]["field"] != "username" || c[0]["message"] != sentence ||
		m["message"] != CodePersonDisabled+": "+sentence {
		t.Fatalf("message %v, causes %v", m["message"], c)
	}
	if r.prov.members[g.ID][p.ID] {
		t.Fatal("the disabled person was added")
	}
	if len(r.rec.entries) != 1 {
		t.Fatalf("%v", r.rec.entries)
	}
	if e := r.rec.entries[0]; e.Phase != PhaseRefused || e.Code != CodePersonDisabled || e.Reason != "" || e.Person != "erin" || e.PersonID != p.ID {
		t.Fatalf("%+v", e)
	}
}

func TestADisabledPersonIsShownAndCanBeTakenOut(t *testing.T) {
	r, g, p := disabledRig(t, true)
	r.prov.join(g, p)
	m := body(t, r.get("/"+g.ID+"/people"))
	items := m["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["disabled"] != true {
		t.Fatalf("%v", m)
	}
	if w := r.change(http.MethodDelete, "/"+g.ID+"/people/"+p.ID, ""); w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if r.prov.members[g.ID][p.ID] {
		t.Fatal("the disabled person was not taken out")
	}
}

func TestDisabledPeopleAreAsBeforeWithTheSettingOff(t *testing.T) {
	r, g, p := disabledRig(t, false)
	if w := r.change(http.MethodPost, "/"+g.ID+"/people", `{"username":"erin"}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !r.prov.members[g.ID][p.ID] {
		t.Fatal("not added")
	}
	m := body(t, r.get("/"+g.ID+"/people"))
	if _, has := m["items"].([]any)[0].(map[string]any)["disabled"]; has {
		t.Fatalf("%v", m)
	}
}
