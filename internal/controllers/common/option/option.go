package option

import (
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/controller"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// ControllerOptions extends the provider-runtime controller options with
// the per-reconcile timeout.
type ControllerOptions struct {
	controller.Options

	// Timeout for each reconcile.
	Timeout time.Duration
}

// SetupOptions are passed to every controller Setup function.
type SetupOptions struct {
	Controller ControllerOptions

	// Audit is the canonical OTLP AuditEvent emitter (D19a system of
	// record). It is nil when OTEL_ENABLED is unset; a nil *audit.Emitter is
	// a safe no-op, so controllers may hold it unconditionally.
	Audit *audit.Emitter

	// Excluded counts the writes the AUDIT-7 predicate keeps out of the
	// trail (krateo-platformops/installer#413). A nil counter counts nothing.
	Excluded *auditing.Excluded
}
