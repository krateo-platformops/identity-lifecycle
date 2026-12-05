package agentclientrequest

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"crypto/sha256"
	"encoding/hex"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// A Filer reads the realm's events every interval and files, for every
// never-touched anonymous registration, one AgentClientRequest and the
// KeycloakClientEnablement CR that mirrors the client. It is the only creator
// of either, and it creates them only for clientIds the realm's events list
// under the cleanup's predicate (see idp.Snapshot).
type Filer struct {
	kube       client.Client
	opts       option.AgentClientRequestOptions
	state      *realmState
	wake       wake
	log        logging.Logger
	kicks      <-chan struct{}
	newGateway func() (idp.SnapshotGateway, error)
}

// NeedLeaderElection: one filer at a time.
func (f *Filer) NeedLeaderElection() bool { return true }

// Start runs until ctx ends.
func (f *Filer) Start(ctx context.Context) error {
	t := time.NewTicker(f.opts.Interval)
	defer t.Stop()
	for {
		if err := f.Once(ctx); err != nil {
			f.log.Info("Cannot read the realm's registrations; the last answer stands", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-f.kicks:
			// An approval is waiting for the realm's confirmation: read again soon,
			// but never faster than every kickEvery.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(kickEvery):
			}
		}
	}
}

// kickEvery bounds how often a waiting approval makes the realm be read.
const kickEvery = 10 * time.Second

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// RequestName is the request's (and its KOG CR's) name: from the clientId, so
// filing is idempotent per client. A clientId that is not a DNS label (Keycloak
// generates UUIDs) is hashed.
func RequestName(clientID string) string {
	if n := "acr-" + clientID; len(n) <= 63 && dnsLabel.MatchString(n) {
		return n
	}
	h := sha256.Sum256([]byte(clientID))
	return "acr-" + hex.EncodeToString(h[:])[:32]
}

// Once reads the realm and files what is missing.
func (f *Filer) Once(ctx context.Context) error {
	gw, err := f.newGateway()
	if err != nil {
		return err
	}
	snap, err := gw.Snapshot(ctx)
	if err != nil {
		return err
	}
	f.state.set(snap)

	for _, reg := range snap.Untouched {
		if err := f.file(ctx, reg); err != nil {
			f.log.Info("Cannot file the request", "clientId", reg.ClientID, "error", err.Error())
		}
	}
	// Wake the reconciler for every request: the snapshot is what moves
	// ClientGone and the cleanup candidates.
	var all v1alpha1.AgentClientRequestList
	if err := f.kube.List(ctx, &all, client.InNamespace(f.opts.Namespace)); err != nil {
		return fmt.Errorf("cannot list requests: %w", err)
	}
	for i := range all.Items {
		f.wake.send(&all.Items[i])
	}
	return nil
}

// file makes the request and its CR exist for one registration.
func (f *Filer) file(ctx context.Context, reg idp.Registration) error {
	name := RequestName(reg.ClientID)
	req := &v1alpha1.AgentClientRequest{}
	err := f.kube.Get(ctx, client.ObjectKey{Namespace: f.opts.Namespace, Name: name}, req)
	switch {
	case kerrors.IsNotFound(err):
		req = &v1alpha1.AgentClientRequest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: f.opts.Namespace,
				Labels: map[string]string{v1alpha1.LabelClientID: labelValue(reg.ClientID)}},
			Spec: v1alpha1.AgentClientRequestSpec{
				ClientID: reg.ClientID, RegisteredAt: metav1.NewTime(reg.RegisteredAt.Truncate(time.Second)),
				Decision: v1alpha1.DecisionPending,
			},
		}
		if err := f.kube.Create(ctx, req); err != nil && !kerrors.IsAlreadyExists(err) {
			return fmt.Errorf("create request: %w", err)
		} else if err != nil {
			return f.kube.Get(ctx, client.ObjectKeyFromObject(req), req)
		}
		f.log.Info("AgentClientRequest filed", "name", name, "clientId", reg.ClientID)
	case err != nil:
		return err
	case req.Spec.ClientID != reg.ClientID:
		return fmt.Errorf("request %s is for client %s, not %s", name, req.Spec.ClientID, reg.ClientID)
	}
	if !req.DeletionTimestamp.IsZero() {
		return nil
	}

	kog := newKOG()
	err = f.kube.Get(ctx, client.ObjectKeyFromObject(req), kog)
	if kerrors.IsNotFound(err) {
		if err := f.kube.Create(ctx, buildKOG(req, &f.opts)); err != nil && !kerrors.IsAlreadyExists(err) {
			return fmt.Errorf("create KeycloakClientEnablement: %w", err)
		}
		f.log.Info("KeycloakClientEnablement created (enabled false)", "name", name, "clientId", reg.ClientID)
		return nil
	}
	return err
}

// labelValue: a clientId as a label value, or "" when it is not one.
func labelValue(s string) string {
	if len(s) <= 63 && regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`).MatchString(s) {
		return s
	}
	return ""
}
