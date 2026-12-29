package cabundle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
)

// A missing bundle and a file without a certificate carry the file's name for the controller's own condition, not in the error text.
func TestABundleThatCannotBeUsedNamesItsFileForTheCondition(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(t.TempDir(), "missing.pem"), empty} {
		_, err := New(file, false).Current()
		msg, ok := actionable.Message(err)
		if !errors.Is(err, ErrBundle) || !ok || !strings.Contains(msg, file) || strings.Contains(err.Error(), file) {
			t.Fatalf("%s: err %v, message %q", file, err, msg)
		}
	}
}
