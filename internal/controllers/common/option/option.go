package option

import (
	"time"

	"github.com/krateoplatformops/provider-runtime/pkg/controller"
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
}
