// Package finalizer holds the finalizer option every controller of this chart gives provider-runtime's reconciler.
package finalizer

import (
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Option makes the reconciler keep the runtime's earlier finalizer name: a new object gets only that name, an object that carries
// either name (or both) counts as having the finalizer, nothing is swapped, and a deletion removes both. A release that does not know
// the newer name can then still delete every object, so the way back to it stays open. It is dropped in the release that no longer
// has to be able to go back.
func Option(c client.Client) reconciler.ReconcilerOption { return reconciler.WithFinalizer(New(c)) }

// New is the finalizer the option installs.
func New(c client.Client) resource.Finalizer {
	return resource.NewMultiNameAPIFinalizer(c, reconciler.FinalizerName, reconciler.QualifiedFinalizerName)
}
