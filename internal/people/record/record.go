// Package record reads and writes the UserLifecycle objects behind the people service and says what state a person is in
// from them. The controller does the work; this package only asks for it and reads how far it is.
package record

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/usernames"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// The annotations that say who asked last. Informative only: the audit trail is the record.
const (
	RequestedByAnnotation = "identity.krateo.io/requested-by"
	RequestedAtAnnotation = "identity.krateo.io/requested-at"
)

var (
	// ErrChanged: the object is not the one the person looked at (or one appeared, or went).
	ErrChanged = errors.New("record: the record changed")
	// ErrSeveral: the name of a new object is taken by a record of another username.
	ErrSeveral = errors.New("record: more than one record for this person")
)

// writeTries is how often SetState reads again after a conflict.
const writeTries = 5

// A Record is one UserLifecycle, as far as the service uses it.
type Record struct {
	Name, UID, ResourceVersion, Username, State string
	Generation                                  int64
	// HasProvider: the object names an identity provider. Without it the account would stay open; the service never adds one.
	HasProvider bool
	// Elsewhere: the provider it names has another address or realm than the service's: it belongs to another directory,
	// where the same username is somebody else.
	Elsewhere bool
	// NoAccount: the identity provider had no account of this username when the controller looked first. The record is
	// about nobody: an account that has the name now is not the one it was made for, and the controller leaves it alone.
	NoAccount bool
	// Deleting: the object has a deletionTimestamp. It still says what was asked for, and it is not changed any more.
	Deleting    bool
	DeletedAt   time.Time
	Status      userlifecyclev1alpha1.UserLifecycleStatus
	RequestedBy string
	RequestedAt time.Time
	// ChangedAt: when spec.state was last written, by anybody; zero when the object does not say (its managedFields were
	// cleared, or it was restored from a copy without them). The annotation is never used in its place.
	ChangedAt time.Time
}

// A Store reads and writes records. Reads are not cached: a count made after a write sees it.
type Store interface {
	List(ctx context.Context) ([]Record, error)
	Create(ctx context.Context, username, requestedBy string) (Record, error)
	SetState(ctx context.Context, r Record, state, requestedBy string) (Record, error)
}

// Kube is the Store on the cluster.
type Kube struct {
	// Client must read from the API server, not from a cache.
	Client client.Client
	// IdentityProvider and IdentityResources go into every object the service creates; no request can carry them.
	IdentityProvider  *userlifecyclev1alpha1.IdentityProviderHook
	IdentityResources []userlifecyclev1alpha1.IdentityResourceRef
	Now               func() time.Time
}

func (k Kube) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// elsewhere: another address or realm than ours. A trailing slash is not a difference; anything else is.
func (k Kube) elsewhere(p *userlifecyclev1alpha1.IdentityProviderHook) bool {
	if p == nil {
		return false
	}
	ours := k.IdentityProvider
	return ours == nil || strings.TrimRight(p.BaseURL, "/") != strings.TrimRight(ours.BaseURL, "/") || p.Realm != ours.Realm
}

func (k Kube) fromObject(o *userlifecyclev1alpha1.UserLifecycle) Record {
	at, _ := time.Parse(time.RFC3339, o.Annotations[RequestedAtAnnotation])
	changed := stateWrittenAt(o)
	// The provider of this service knows its accounts, so what the conditions say holds.
	none, _ := o.ConditionsSayNoAccount()
	var deleted time.Time
	if o.DeletionTimestamp != nil {
		deleted = o.DeletionTimestamp.Time
	}
	return Record{
		DeletedAt: deleted,
		ChangedAt: changed,
		Name:      o.Name, UID: string(o.UID), ResourceVersion: o.ResourceVersion, Generation: o.Generation,
		Username: o.Spec.Username, State: o.Spec.State, HasProvider: o.Spec.IdentityProvider != nil,
		Elsewhere: k.elsewhere(o.Spec.IdentityProvider), NoAccount: none || o.NotedNoAccount(), Deleting: o.DeletionTimestamp != nil,
		Status: *o.Status.DeepCopy(), RequestedBy: o.Annotations[RequestedByAnnotation], RequestedAt: at,
	}
}

// stateWrittenAt is the time the API server noted for whoever last wrote spec.state. The annotation cannot say it: a
// write that did not go through the service leaves an older one behind. The time moves with any later change of a field by
// the same writer, so it is never earlier than the change of the state.
func stateWrittenAt(o *userlifecyclev1alpha1.UserLifecycle) time.Time {
	var at time.Time
	for _, m := range o.ManagedFields {
		if m.Subresource != "" || m.Time == nil || m.FieldsV1 == nil {
			continue
		}
		var fields struct {
			Spec map[string]json.RawMessage `json:"f:spec"`
		}
		if json.Unmarshal(m.FieldsV1.GetRawBytes(), &fields) != nil {
			continue
		}
		if _, ok := fields.Spec["f:state"]; ok && m.Time.After(at) {
			at = m.Time.Time
		}
	}
	return at
}

// List implements Store. Objects that are being deleted are in it, marked.
func (k Kube) List(ctx context.Context) ([]Record, error) {
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := k.Client.List(ctx, list); err != nil {
		return nil, fmt.Errorf("list the records: %w", err)
	}
	if list.Continue != "" {
		return nil, errors.New("list the records: the answer is not complete")
	}
	out := make([]Record, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, k.fromObject(&list.Items[i]))
	}
	return out, nil
}

// Name is the name of the object the service creates for a username. Two usernames with one platform form keep two names.
func Name(username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(username)))
	return usernames.Bounded(usernames.Normalize(username), 50) + "-" + hex.EncodeToString(sum[:])[:8]
}

// Why the record of a person cannot be changed here. The words are codes of the page: they are a contract.
const (
	RefusalSeveralObjects     = "several_objects"
	RefusalRecordElsewhere    = "record_elsewhere"
	RefusalRecordOtherAccount = "record_other_account"
	RefusalRecordNoAccount    = "record_without_account"
	RefusalChangedMeanwhile   = "changed_meanwhile"
)

// A Match is what the records say about one person.
type Match struct {
	// Records are all that name the person in any way, but for those in Held. A Deactivated one among them keeps the person
	// from being counted.
	Records []Record
	// Held are the records of other accounts, proven by their ids, for which the controller confirmed this username as the
	// platform's name. They say nothing of this person's access, so neither Refusal nor Own nor StateOf looks at them. But
	// who has that name is somebody else: a Deactivated one keeps the person from being counted too.
	Held []Record
	// Refusal: why none of them may be changed. Empty with no record at all, and with one that is the person's own.
	Refusal string
}

// Own is the record that may be changed: the only one that names the person, by its spec.username, for this account and
// this directory.
func (m Match) Own() (Record, bool) {
	if m.Refusal != "" || len(m.Records) != 1 {
		return Record{}, false
	}
	return m.Records[0], true
}

// aboutAnother: the record noted an account of this directory, and it is not this one.
func (r Record) aboutAnother(accountID string) bool {
	return accountID != "" && r.Status.AccountID != "" && r.Status.AccountID != accountID && r.HasProvider && !r.Elsewhere
}

// Of finds the records that name a person: by spec.username (without regard to case), by a platform name the controller
// confirmed for the record, or by the account the record noted. accountID is "" when no account was read.
//
// Only the first can make a record the person's own. A platform name may be another account's username: a record that has
// only that, and is provably about another account, is in Held. Without that proof it is a conflict, and so is a record
// that has the account under another spec.username, which acts on that other name: never a record to change.
func Of(all []Record, username, accountID string) Match {
	var m Match
	byName := false
	for _, r := range all {
		named := strings.EqualFold(r.Username, username)
		confirmed := r.Status.PlatformUsernamesDeterminedAt != nil && slices.Contains(r.Status.PlatformUsernames, username)
		noted := accountID != "" && r.Status.AccountID == accountID
		switch {
		case confirmed && !named && r.aboutAnother(accountID):
			m.Held = append(m.Held, r)
		case named || confirmed || noted:
			m.Records = append(m.Records, r)
			byName = named
		}
	}
	switch {
	case len(m.Records) == 0:
	case len(m.Records) > 1 || !byName:
		m.Refusal = RefusalSeveralObjects
	case m.Records[0].Elsewhere:
		m.Refusal = RefusalRecordElsewhere
	case accountID != "" && m.Records[0].Status.AccountID != "" && m.Records[0].Status.AccountID != accountID:
		// The account was deleted and made again under the same name.
		m.Refusal = RefusalRecordOtherAccount
	case accountID != "" && m.Records[0].NoAccount:
		// There was no account when the record was made, and there is one now. Also while the record is being removed: nothing
		// of this account is ending.
		m.Refusal = RefusalRecordNoAccount
	case m.Records[0].Deleting:
		m.Refusal = RefusalChangedMeanwhile
	}
	return m
}

// Create implements Store: a new object, asking for the end of the person's access.
func (k Kube) Create(ctx context.Context, username, requestedBy string) (Record, error) {
	o := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: Name(username), Annotations: k.annotations(requestedBy)},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username: username, State: userlifecyclev1alpha1.StateDeactivated,
			IdentityProvider:  k.IdentityProvider.DeepCopy(),
			IdentityResources: slices.Clone(k.IdentityResources),
		},
	}
	err := k.Client.Create(ctx, o)
	if err == nil {
		return k.fromObject(o), nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return Record{}, fmt.Errorf("create the record: %w", err)
	}
	there := &userlifecyclev1alpha1.UserLifecycle{}
	if err := k.Client.Get(ctx, types.NamespacedName{Name: o.Name}, there); err != nil {
		return Record{}, fmt.Errorf("read the record that has the name: %w", err)
	}
	if !strings.EqualFold(there.Spec.Username, username) {
		return Record{}, ErrSeveral
	}
	return Record{}, ErrChanged
}

func (k Kube) annotations(by string) map[string]string {
	return map[string]string{RequestedByAnnotation: by, RequestedAtAnnotation: k.now().UTC().Format(time.RFC3339)}
}

// SetState implements Store. The write carries the resourceVersion just read; the controller writes the status all the
// time, so a conflict is read again and repeated for as long as it is the same object with the same spec.
func (k Kube) SetState(ctx context.Context, r Record, state, requestedBy string) (Record, error) {
	if r.Deleting || r.Elsewhere {
		return Record{}, ErrChanged
	}
	version := r.ResourceVersion
	for range writeTries {
		body, err := json.Marshal(map[string]any{
			"metadata": map[string]any{"resourceVersion": version, "annotations": k.annotations(requestedBy)},
			"spec":     map[string]any{"state": state},
		})
		if err != nil {
			return Record{}, err
		}
		o := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: r.Name}}
		err = k.Client.Patch(ctx, o, client.RawPatch(types.MergePatchType, body))
		switch {
		case err == nil:
			return k.fromObject(o), nil
		case apierrors.IsNotFound(err):
			return Record{}, ErrChanged
		case !apierrors.IsConflict(err):
			return Record{}, fmt.Errorf("write the record: %w", err)
		}
		fresh := &userlifecyclev1alpha1.UserLifecycle{}
		if err := k.Client.Get(ctx, types.NamespacedName{Name: r.Name}, fresh); err != nil {
			if apierrors.IsNotFound(err) {
				return Record{}, ErrChanged
			}
			return Record{}, fmt.Errorf("read the record again: %w", err)
		}
		if string(fresh.UID) != r.UID || fresh.Generation != r.Generation || fresh.DeletionTimestamp != nil {
			return Record{}, ErrChanged
		}
		version = fresh.ResourceVersion
	}
	return Record{}, errors.New("write the record: it changed several times in a row")
}
