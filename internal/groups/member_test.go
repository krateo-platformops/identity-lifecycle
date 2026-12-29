package groups

import (
	"net/http"
	"testing"
)

func TestAddingAMemberChangesAndRecordsNothing(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	p := r.prov.person("erin")
	r.prov.join(g, p)
	r.prov.fail = map[string]error{"AddPerson": ErrUnavailable} // nothing may be written
	for name, in := range map[string]string{"without personId": `{"username":"erin"}`, "with personId": `{"username":"erin","personId":"` + p.ID + `"}`} {
		w := r.change(http.MethodPost, "/"+g.ID+"/people", in)
		if m := body(t, w); w.Code != http.StatusOK || m["alreadyMember"] != true || m["id"] != p.ID {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(r.rec.entries) != 0 {
		t.Fatalf("recorded: %+v", r.rec.entries)
	}
}

func TestAddPersonWithThePersonID(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	p := r.prov.person("erin")
	refused(t, r.change(http.MethodPost, "/"+g.ID+"/people", `{"username":"erin","personId":"another"}`), http.StatusConflict, CodePersonChanged)
	if r.prov.members[g.ID][p.ID] {
		t.Fatal("added although the account is another one")
	}
	w := r.change(http.MethodPost, "/"+g.ID+"/people", `{"username":"erin","personId":"`+p.ID+`"}`)
	if m := body(t, w); w.Code != http.StatusOK || m["alreadyMember"] != nil || !r.prov.members[g.ID][p.ID] {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
