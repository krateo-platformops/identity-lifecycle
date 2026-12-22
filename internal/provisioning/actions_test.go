package provisioning

import (
	"strings"
	"testing"
)

func TestMailActions(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want string
		err  string
	}{
		{"default", nil, "VERIFY_EMAIL,UPDATE_PASSWORD", ""},
		{"with the code app", []string{"VERIFY_EMAIL", "UPDATE_PASSWORD", "CONFIGURE_TOTP"}, "VERIFY_EMAIL,UPDATE_PASSWORD,CONFIGURE_TOTP", ""},
		{"password and app only", []string{"UPDATE_PASSWORD", "CONFIGURE_TOTP"}, "UPDATE_PASSWORD,CONFIGURE_TOTP", ""},
		{"without a password", []string{"VERIFY_EMAIL", "CONFIGURE_TOTP"}, "", "UPDATE_PASSWORD"},
		{"outside the closed list", []string{"UPDATE_PASSWORD", "TERMS_AND_CONDITIONS"}, "", "not an action"},
		{"twice", []string{"UPDATE_PASSWORD", "UPDATE_PASSWORD"}, "", "twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MailActions(tc.in)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("want an error with %q, got %v", tc.err, err)
				}
				return
			}
			if err != nil || strings.Join(got, ",") != tc.want {
				t.Fatalf("got %v %v", got, err)
			}
		})
	}
}

func TestSplitActions(t *testing.T) {
	if got := strings.Join(SplitActions(" VERIFY_EMAIL, ,UPDATE_PASSWORD,"), "|"); got != "VERIFY_EMAIL|UPDATE_PASSWORD" {
		t.Fatal(got)
	}
	if len(SplitActions("")) != 0 {
		t.Fatal("empty is the default")
	}
}
