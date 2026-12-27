package accessrequest

import (
	"context"
	"path/filepath"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
)

// An unreadable client secret file: Ready names the file.
func TestConnectNamesTheUnreadableSecretFileOnReady(t *testing.T) {
	file := filepath.Join(t.TempDir(), "missing")
	h := newHarness(t, nil, nil, func(o *option.AccessRequestOptions) { o.KeycloakSecretFile = file })
	cr := &accessrequestv1alpha1.AccessRequest{}
	_, err := h.c.Connect(context.Background(), cr)
	want := "the identity provider client secret file " + file + " is unreadable or empty"
	if got := cr.GetCondition(commonv1.TypeReady).Message; err == nil || got != want {
		t.Fatalf("err %v, Ready %q", err, got)
	}
}
