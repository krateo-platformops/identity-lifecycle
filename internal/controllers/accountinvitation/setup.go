package accountinvitation

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/plumbing/env"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// EnvPrefix is the prefix of the controller's settings (the chart maps
// values.accountInvitation onto them). Everything else it needs is the access requests'.
const EnvPrefix = "IDENTITY_LIFECYCLE_AI_"

const controllerName = "accountinvitation.identity.krateo.io"

// withdrawRetryBase is the first wait after a withdrawal that failed; it doubles.
const withdrawRetryBase = 5 * time.Second

var groupPath = regexp.MustCompile(`^(/[^/]+)+$`)

// OptionsFromEnv reads the controller's settings; nil when it is off (the default).
func OptionsFromEnv(ar *option.AccessRequestOptions) (*option.AccountInvitationOptions, error) {
	if !env.Bool(EnvPrefix+"ENABLED", false) {
		return nil, nil
	}
	if ar == nil {
		return nil, fmt.Errorf("%sENABLED needs the AccessRequest controller's settings (its namespace, its Keycloak client, authn)", EnvPrefix)
	}
	o := &option.AccountInvitationOptions{}
	for key, list := range map[string]*[]string{"ALLOWED_GROUPS": &o.AllowedGroups, "PROTECTED_GROUPS": &o.ProtectedGroups} {
		raw := env.String(EnvPrefix+key, "")
		if raw == "" {
			// Not read as "none": without the protected groups an invitation could hand
			// out an administrator's rights.
			return nil, fmt.Errorf("%s%s is required: a JSON list", EnvPrefix, key)
		}
		if err := json.Unmarshal([]byte(raw), list); err != nil {
			return nil, fmt.Errorf("%s%s is not a JSON list of strings", EnvPrefix, key)
		}
	}
	for _, g := range o.AllowedGroups {
		if !groupPath.MatchString(g) {
			return nil, fmt.Errorf("%sALLOWED_GROUPS: %q is not a group's full path (/parent/child)", EnvPrefix, g)
		}
	}
	const key = EnvPrefix + "RETENTION_AFTER"
	if v := strings.TrimSpace(env.String(key, "")); v != "" {
		// Parsed strictly: a typo is not "off".
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s %q is not a duration (for example 2160h)", key, v)
		case d < MinRetention:
			return nil, fmt.Errorf("%s must be at least %s: an invitation is not deleted sooner than a day after its date is shown", key, MinRetention)
		case d < ar.EmailLifespan:
			return nil, fmt.Errorf("%s (%s) must not be shorter than the mailed link is valid (accessRequest.email.lifespan, %s)", key, d, ar.EmailLifespan)
		}
		o.RetentionAfter = d
	}
	return o, nil
}

// CacheByObject restricts the manager's cache of AccountInvitations to their namespace.
func CacheByObject(namespace string) map[client.Object]cache.ByObject {
	return map[client.Object]cache.ByObject{&v1alpha1.AccountInvitation{}: {Namespaces: map[string]cache.Config{namespace: {}}}}
}

// Setup adds the controller. It does nothing when it is not configured.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	if o.AccountInvitation == nil {
		return nil
	}
	ar := o.AccessRequest
	if ar == nil {
		return fmt.Errorf("the AccountInvitation controller needs the AccessRequest controller's settings")
	}
	log := o.Controller.Logger.WithValues("controller", controllerName)
	events, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), controllerName, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}
	names := authn.New(authn.Config{URL: ar.Authn.URL, TokenFile: ar.Authn.TokenFile, CAFile: ar.Authn.CAFile, UsernameReserve: ar.Authn.UsernameReserve})
	settings := settingsOf(ar, o.AccountInvitation, o.Controller.PollInterval)

	// The reconciler keeps nothing between two passes, so each gets its own, with the
	// client secret as the mounted file holds it now.
	build := func() (*Reconciler, error) {
		raw, err := os.ReadFile(ar.KeycloakSecretFile)
		secret := strings.TrimSpace(string(raw))
		if err != nil || secret == "" {
			return nil, fmt.Errorf("the identity provider client secret file %s is unreadable or empty", ar.KeycloakSecretFile)
		}
		kc := idp.NewKeycloak(idp.KeycloakOpts{BaseURL: ar.KeycloakBaseURL, Realm: ar.KeycloakRealm, ClientID: ar.KeycloakClient,
			ClientSecret: secret, Insecure: ar.KeycloakInsecure})
		steps := &provisioning.Steps{Gateway: kc, Address: ar.KeycloakBaseURL, Realm: ar.KeycloakRealm, Names: names, Reservations: names,
			Kube: mgr.GetClient(), Reader: mgr.GetAPIReader(), Audit: o.Audit, Excluded: o.Excluded}
		return NewReconciler(steps, kc, kc, kc, settings, log, plumbingevent.NewAPIRecorder(events)), nil
	}
	reconcileOne := reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		if o.Controller.Timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, o.Controller.Timeout)
			defer cancel()
		}
		r, err := build()
		if err != nil {
			return reconcile.Result{}, err
		}
		return r.Reconcile(ctx, req)
	})

	ret, err := newRetention(settings.Retention, ar.Namespace, build, auditing.AckedSink{Em: o.Audit, Acks: o.AuditAcks, Flush: o.AuditFlush},
		o.MeterProvider, log.WithValues("part", "retention"), nil)
	if err != nil {
		return err
	}
	if ret != nil {
		log.Info("Retention of invitations is ON: an invitation is deleted, permanently, after its period, once the record of it is confirmed in the audit trail",
			"after", settings.Retention.String())
		if o.AuditAcks == nil {
			log.Info("Retention is on but the audit plane is off (OTEL_ENABLED is unset): no record can be confirmed, so NOTHING WILL BE DELETED")
		}
		if err := mgr.Add(ret); err != nil {
			return err
		}
	}

	opts := o.Controller.ForControllerRuntime()
	return ctrl.NewControllerManagedBy(mgr).
		Named(controllerName).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: opts.MaxConcurrentReconciles,
			RateLimiter:             workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](withdrawRetryBase, DefaultBackoffMax),
		}).
		For(&v1alpha1.AccountInvitation{}, builder.WithPredicates(invitationEvents)).
		Watches(&groupmembershipv1alpha1.GroupMembership{}, handler.EnqueueRequestsFromMapFunc(invitationOf(ar.Namespace)),
			builder.WithPredicates(membershipReported)).
		Complete(reconcileOne)
}

// settingsOf are the reconciler's settings: the invitations' own two lists, and the access
// requests' for everything else.
func settingsOf(ar *option.AccessRequestOptions, ai *option.AccountInvitationOptions, poll time.Duration) Settings {
	return Settings{
		Rules:         GroupRules{Allowed: ai.AllowedGroups, Protected: ai.ProtectedGroups},
		RefusedNames:  ar.RefusedNames,
		Realm:         ar.KeycloakRealm,
		Issuer:        ar.KeycloakIssuer,
		NamesReserved: ar.Authn.UsernameReserve,
		Mail: idp.ActionsEmail{
			// The checked list of the access requests: one setting per installation.
			Actions:     append([]string(nil), ar.EmailActions...),
			Lifespan:    ar.EmailLifespan,
			ClientID:    ar.EmailClientID,
			RedirectURI: ar.EmailRedirectURI,
		},
		PollInterval: poll,
		Retention:    ai.RetentionAfter,
	}
}

// invitationEvents: a new object, a resend and a deletion wake the controller; its own
// status writes do not. The time of the next look is a RequeueAfter, and stored.
var invitationEvents = predicate.Or[client.Object](predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{})

// invitationOf maps a GroupMembership to the invitation it was created for.
func invitationOf(namespace string) handler.MapFunc {
	return func(_ context.Context, obj client.Object) []reconcile.Request {
		name := obj.GetAnnotations()[AnnotationInvitation]
		if name == "" || obj.GetNamespace() != namespace {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}}
	}
}

// membershipReported lets through only what an invitation reads: the phase and the
// member flag.
var membershipReported = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return true }, // a withdrawal waits for it
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*groupmembershipv1alpha1.GroupMembership)
		n, ok2 := e.ObjectNew.(*groupmembershipv1alpha1.GroupMembership)
		return ok1 && ok2 && (o.Status.Phase != n.Status.Phase || !equality.Semantic.DeepEqual(o.Status.Member, n.Status.Member))
	},
}
