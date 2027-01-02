package groups

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hooked calls before for a method of the provider or the recorder, outside their locks.
type hookedProvider struct {
	*fakeProvider
	before func(method string)
}

func (h hookedProvider) AddPerson(ctx context.Context, g, p string) error {
	h.before("AddPerson")
	return h.fakeProvider.AddPerson(ctx, g, p)
}

func (h hookedProvider) DeleteGroup(ctx context.Context, g string) error {
	h.before("DeleteGroup")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return h.fakeProvider.DeleteGroup(ctx, g)
}

func (h hookedProvider) Group(ctx context.Context, g string) (Group, error) {
	h.before("Group")
	if ctx.Err() != nil {
		return Group{}, ctx.Err()
	}
	return h.fakeProvider.Group(ctx, g)
}

type hookedRecorder struct {
	*fakeRecorder
	before func(action string)
}

func (h hookedRecorder) RecordIntents(ctx context.Context, es []Entry) error {
	err := h.fakeRecorder.RecordIntents(ctx, es)
	h.before(es[0].Action)
	return err
}

// hook runs f once, right after the intents of the action, or right before the method at the provider.
func (r *rig) hook(point string, f func()) {
	done := false
	once := func(p string) {
		if p == point && !done {
			done = true
			f()
		}
	}
	r.svc.Provider = hookedProvider{r.prov, once}
	r.svc.Recorder = hookedRecorder{r.rec, once}
}

// send makes a change with a token made before, so that it can run next to the test.
func (r *rig) send(ctx context.Context, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/identity/v1/groups"+path, strings.NewReader(body)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", testOrigin)
	w := httptest.NewRecorder()
	r.svc.Handler().ServeHTTP(w, req)
	return w
}

// meanwhile starts a change and returns once it waits for its turn, or is over.
func (r *rig) meanwhile(token, method, path, body string) <-chan *httptest.ResponseRecorder {
	out := make(chan *httptest.ResponseRecorder, 1)
	over := make(chan struct{})
	go func() {
		out <- r.send(context.Background(), token, method, path, body)
		close(over)
	}()
	select {
	case <-r.ord.waiting:
	case <-over:
	case <-time.After(10 * time.Second):
		r.t.Error("the other change neither waits nor ends")
	}
	return out
}

// Adding a person and deleting the group for the number of people seen, at once: whoever is second finds what the first
// left. At every point between the reads of the first and its change.
func TestAddAndDeleteRunOneAfterTheOther(t *testing.T) {
	for _, c := range []struct {
		point     string
		add, del  int
		delIsLast bool
	}{
		{ActionDelete, 404, 204, false},
		{"DeleteGroup", 404, 204, false},
		{ActionJoin, 200, 409, true},
		{"AddPerson", 200, 409, true},
	} {
		t.Run(c.point, func(t *testing.T) {
			r := newRig(t)
			g := r.prov.add("/projects")
			r.prov.join(g, r.prov.person("ann"))
			bob := r.prov.person("bob")
			token := r.exchange()
			add := func() (string, string, string) { return "POST", "/" + g.ID + "/people", `{"username":"bob"}` }
			del := func() (string, string, string) { return "DELETE", "/" + g.ID + "?people=1", "" }
			first, second := del, add
			if c.delIsLast {
				first, second = add, del
			}
			var other <-chan *httptest.ResponseRecorder
			r.hook(c.point, func() {
				m, p, b := second()
				other = r.meanwhile(token, m, p, b)
			})
			m, p, b := first()
			a, d := r.send(context.Background(), token, m, p, b), <-other
			if !c.delIsLast {
				a, d = d, a
			}
			if a.Code != c.add || d.Code != c.del {
				t.Fatalf("add %d %s, delete %d %s", a.Code, a.Body, d.Code, d.Body)
			}
			_, there := r.prov.groups[g.ID]
			if there != c.delIsLast || r.prov.members[g.ID][bob.ID] != c.delIsLast {
				t.Fatalf("group there %v, people %v", there, r.prov.members[g.ID])
			}
			if d.Code == 409 && !strings.Contains(d.Body.String(), CodePeopleChanged) {
				t.Fatalf("%s", d.Body)
			}
			if !r.ord.allBack() {
				t.Fatal("a turn was not given back")
			}
		})
	}
}

// Every change of a group takes one turn, by the group's id; one inside another the parent's. Reads, and a new group at the
// top, take none; neither does what is refused before the group is read.
func TestTurnsAreTakenByID(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	p := r.prov.person("ann")
	for _, c := range []struct {
		method, path, body string
		status             int
		want               []string
	}{
		{"GET", "", "", 200, nil},
		{"GET", "/" + g.ID, "", 200, nil},
		{"GET", "/" + g.ID + "/people", "", 200, nil},
		{"POST", "", `{"name":"top"}`, 201, nil},
		{"POST", "", `{"name":"Bad","parentId":"` + g.ID + `"}`, 422, nil},
		{"PATCH", "/" + g.ID, `{}`, 400, nil},
		{"DELETE", "/" + g.ID, "", 400, nil},
		{"DELETE", "/a.b?people=0", "", 404, nil},
		{"PATCH", "/" + g.ID, `{"description":"x"}`, 200, []string{g.ID}},
		{"POST", "/" + g.ID + "/people", `{"username":"ann"}`, 200, []string{g.ID}},
		{"POST", "/" + g.ID + "/people", `{"username":"ann"}`, 200, []string{g.ID}}, // in it already
		{"POST", "/" + g.ID + "/people", `{"username":"nobody"}`, 404, []string{g.ID}},
		{"DELETE", "/" + g.ID + "/people/" + p.ID, "", 204, []string{g.ID}},
		{"POST", "", `{"name":"in","parentId":"` + g.ID + `"}`, 201, []string{g.ID}},
		{"DELETE", "/" + g.ID + "?people=0", "", 409, []string{g.ID}}, // in use
	} {
		r.ord.asked, r.ord.given = nil, 0
		var w resp
		if c.method == "GET" {
			w = r.get(c.path)
		} else {
			w = r.change(c.method, c.path, c.body)
		}
		if w.Code != c.status || !reflect.DeepEqual(r.ord.asked, c.want) || !r.ord.allBack() {
			t.Errorf("%s %s %s: %d %s, turns %v, all given back %v", c.method, c.path, c.body, w.Code, w.Body, r.ord.asked, r.ord.allBack())
		}
	}
}

func TestTurnIsGivenBackAfterAPanic(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.hook("DeleteGroup", func() { panic("x") })
	func() {
		defer func() { _ = recover() }()
		r.change("DELETE", "/"+g.ID+"?people=0", "")
	}()
	if len(r.ord.asked) != 1 || !r.ord.allBack() {
		t.Fatal("the turn was not given back")
	}
}

// No turn: 503 with Retry-After, and nothing was read, recorded or changed.
func TestNoTurnChangesNothing(t *testing.T) {
	for name, set := range map[string]func(*rig){
		"taken":    func(r *rig) { r.ord.err = errTaken },
		"no order": func(r *rig) { r.svc.Order = nil },
	} {
		r := newRig(t)
		g := r.prov.add("/projects")
		set(r)
		w := r.change("DELETE", "/"+g.ID+"?people=0", "")
		refused(t, w, 503, CodeUnavailable)
		if w.Header().Get("Retry-After") != "5" || len(r.prov.calls) != 0 || len(r.rec.entries) != 0 {
			t.Errorf("%s: Retry-After %q, calls %v, records %v", name, w.Header().Get("Retry-After"), r.prov.calls, r.rec.phases())
		}
	}
}

// Somebody who was put into the group past this service, after its people were read: the deletion is refused and the
// records that were written before it get their result.
func TestPeopleAreReadAgainBeforeTheDeletion(t *testing.T) {
	setup := func(t *testing.T, meanwhile func(*rig, *Group)) (*rig, *Group, resp) {
		r := newRig(t)
		g := r.prov.add("/projects")
		r.prov.join(g, r.prov.person("ann"))
		r.hook(ActionDelete, func() {
			r.prov.mu.Lock()
			defer r.prov.mu.Unlock()
			meanwhile(r, g)
		})
		return r, g, r.change("DELETE", "/"+g.ID+"?people=5", "")
	}
	closed := func(t *testing.T, r *rig) {
		t.Helper()
		if got := r.rec.phases(); !reflect.DeepEqual(got, []string{PhaseAllowed, PhaseAllowed, PhaseDone}) {
			t.Fatalf("records %v", got)
		}
		in, out := r.rec.entries[0], r.rec.entries[2]
		if out.Action != ActionDelete || out.Success || out.Unknown || out.RequestID != in.RequestID || out.MemberCount == nil || *out.MemberCount != 1 {
			t.Fatalf("the result %+v", out)
		}
	}
	t.Run("somebody new", func(t *testing.T) {
		r, g, w := setup(t, func(r *rig, g *Group) { r.prov.join(g, r.prov.person("bob")) })
		refused(t, w, 409, CodePeopleChanged)
		if !strings.Contains(w.Body.String(), `"message":"2"`) || r.prov.groups[g.ID] == nil || r.prov.calls["DeleteGroup"] != 0 {
			t.Fatalf("%s, deletions %d", w.Body, r.prov.calls["DeleteGroup"])
		}
		closed(t, r)
	})
	t.Run("one for another", func(t *testing.T) {
		r, _, w := setup(t, func(r *rig, g *Group) {
			r.prov.members[g.ID] = nil
			r.prov.join(g, r.prov.person("bob"))
		})
		refused(t, w, 409, CodePeopleChanged)
		closed(t, r)
	})
	t.Run("somebody left", func(t *testing.T) {
		_, _, w := setup(t, func(r *rig, g *Group) { r.prov.members[g.ID] = nil })
		if w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("not readable", func(t *testing.T) {
		r, g, w := setup(t, func(r *rig, _ *Group) { r.prov.fail["People"] = ErrUnavailable })
		refused(t, w, 503, CodeUnavailable)
		if r.prov.groups[g.ID] == nil {
			t.Fatal("deleted")
		}
		closed(t, r)
	})
	t.Run("gone", func(t *testing.T) {
		_, _, w := setup(t, func(r *rig, g *Group) {
			delete(r.prov.groups, g.ID)
			r.prov.fail["People"] = ErrNotFound
		})
		if w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

// A browser that goes away during the reads gives the turn back; during the change it does not cut it off.
func TestBrowserGoesAway(t *testing.T) {
	for point, deleted := range map[string]bool{"Group": false, "DeleteGroup": true} {
		r := newRig(t)
		g := r.prov.add("/projects")
		ctx, leave := context.WithCancel(context.Background())
		r.hook(point, leave)
		r.send(ctx, r.exchange(), "DELETE", "/"+g.ID+"?people=0", "")
		if _, there := r.prov.groups[g.ID]; there == deleted || !r.ord.allBack() {
			t.Errorf("%s: group there %v, turn given back %v", point, there, r.ord.allBack())
		}
	}
	// while it waits
	r := newRig(t)
	g := r.prov.add("/projects")
	_, done, _ := r.ord.Take(context.Background(), g.ID)
	ctx, leave := context.WithCancel(context.Background())
	go func() { <-r.ord.waiting; leave() }()
	if w := r.send(ctx, r.exchange(), "DELETE", "/"+g.ID+"?people=0", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("%d", w.Code)
	}
	done()
}

// A turn that is lost ends the change: before it is made nothing is sent, and the records get their result; while it is
// being made the call is ended.
func TestLostTurn(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.hook(ActionDelete, func() { r.ord.lose() })
	w := r.change("DELETE", "/"+g.ID+"?people=0", "")
	refused(t, w, 503, CodeUnavailable)
	if w.Header().Get("Retry-After") != "5" || r.prov.calls["DeleteGroup"] != 0 || !reflect.DeepEqual(r.rec.phases(), []string{PhaseAllowed, PhaseDone}) {
		t.Fatalf("deletions %d, records %v", r.prov.calls["DeleteGroup"], r.rec.phases())
	}
	if !strings.Contains(w.Body.String(), "lost its turn") {
		t.Fatalf("the change was begun: %s", w.Body)
	}

	r = newRig(t)
	g = r.prov.add("/projects")
	r.hook("DeleteGroup", func() { r.ord.lose() })
	refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
	if r.prov.groups[g.ID] == nil {
		t.Fatal("the call went on without the turn")
	}

	r = newRig(t)
	g = r.prov.add("/projects")
	r.hook("Group", func() { r.ord.lose(); time.Sleep(50 * time.Millisecond) })
	refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
	if len(r.rec.entries) != 0 {
		t.Fatalf("records %v", r.rec.phases())
	}
}

// What a stop allows covers the longest change, and a waiting change outlasts the Lease of a copy that died.
func TestTimesFit(t *testing.T) {
	if sum := turnWait + readTimeout + intentsWait + execTimeout + renewDeadline; changeTimeout <= sum || drainTimeout < changeTimeout {
		t.Errorf("a change may take %s, its answer is waited for %s, a stop allows %s", sum, changeTimeout, drainTimeout)
	}
	b, err := os.ReadFile("../../helm/identity-lifecycle/templates/groups.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ +terminationGracePeriodSeconds: (\d+)$`).FindAllStringSubmatch(string(b), -1)
	if len(m) != 1 {
		t.Fatalf("terminationGracePeriodSeconds is in the chart %d times", len(m))
	}
	grace, _ := strconv.Atoi(m[0][1])
	if stop := drainTimeout + auditShutdownTimeout; stop >= time.Duration(grace)*time.Second {
		t.Errorf("a stop may take %s, the chart gives the pod %d s", stop, grace)
	}
	if turnWait < leaseDuration+2*retryPeriod+retryPeriod/2 {
		t.Errorf("a change waits %s, a Lease lasts %s", turnWait, leaseDuration)
	}
	if leaseDuration <= 2*renewDeadline+retryPeriod {
		t.Errorf("a holder may go on for %s, a Lease lasts %s", 2*renewDeadline+retryPeriod, leaseDuration)
	}
}

// The answer to a change that takes longer than the server's limit for an answer arrives; a read keeps that limit.
func TestAnswerOfALongChangeArrives(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	const limit = 200 * time.Millisecond
	// Set before the server starts: its requests run next to the test.
	r.svc.Provider = hookedProvider{r.prov, func(method string) {
		if method == "Group" || method == "DeleteGroup" {
			time.Sleep(4 * limit)
		}
	}}
	srv := httptest.NewUnstartedServer(r.svc.Handler())
	srv.Config.WriteTimeout = limit
	srv.Start()
	defer srv.Close()
	send := func(method, path, token string) (*http.Response, error) {
		req, err := http.NewRequest(method, srv.URL+"/identity/v1/groups"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", testOrigin)
		req.Close = true // a connection of its own: nothing is sent a second time
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return resp, err
	}
	if resp, err := send("GET", "/"+g.ID, r.session()); err == nil {
		t.Errorf("control: a read beyond the limit was answered: %d", resp.StatusCode)
	}
	resp, err := send("DELETE", "/"+g.ID+"?people=0", r.exchange())
	if err != nil {
		_, missing := r.prov.Group(context.Background(), g.ID)
		t.Fatalf("the change was made (%v) and its answer did not arrive: %v", missing == ErrNotFound, err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("%d", resp.StatusCode)
	}
}

var errTest = errors.New("test")
