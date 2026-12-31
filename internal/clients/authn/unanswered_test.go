package authn

import (
	"context"
	"net"
	"testing"
)

func TestUnanswered(t *testing.T) {
	for name, c := range map[string]struct {
		e    Error
		want bool
	}{
		"not reached":       {Error{Class: ClassUnavailable, Cause: "Transport"}, true},
		"500":               {Error{Class: ClassUnavailable, Status: 500}, true},
		"503":               {Error{Class: ClassUnavailable, Status: 503}, true},
		"429":               {Error{Class: ClassUnavailable, Status: 429}, true},
		"401":               {Error{Class: ClassMisconfigured, Status: 401}, true},
		"403":               {Error{Class: ClassMisconfigured, Status: 403}, true},
		"no token":          {Error{Class: ClassMisconfigured, Cause: "NoToken"}, true},
		"not its CA":        {Error{Class: ClassMisconfigured, Cause: "CertificateUntrusted"}, true},
		"404":               {Error{Class: ClassUnavailable, Status: 404}, false},
		"unreadable 200":    {Error{Class: ClassUnavailable, Status: 200, Cause: "UnreadableAnswer"}, false},
		"400":               {Error{Class: ClassRejected, Status: 400}, false},
		"nothing was asked": {Error{Class: ClassRejected, Cause: "IncompleteIdentity"}, false},
	} {
		if got := c.e.Unanswered(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestReach(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := New(Config{URL: "http://" + l.Addr().String()})
	if err := c.Reach(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	e, ok := AsError(c.Reach(context.Background()))
	if !ok || e.Cause != "Transport" || !e.Unanswered() {
		t.Fatal(e)
	}
}
