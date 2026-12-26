package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The removals a CRMSubscriber applies once the person has unsubscribed.
const (
	CRMSubscriberRemovalArchive = "archive"
	CRMSubscriberRemovalErase   = "erase"
)

// The results of a CRMSubscriber's watching (status.result).
const (
	// CRMSubscriberArchived and CRMSubscriberErased: the person unsubscribed and the contact was removed as spec.removal says.
	CRMSubscriberArchived = "archived"
	CRMSubscriberErased   = "erased"
	// CRMSubscriberGone: the contact is not there any more (or it is archived and the removal is an archive): nothing to remove.
	CRMSubscriberGone = "gone"
	// CRMSubscriberAdopted: the contact became more than ours (an approved request, a lifecycle stage beyond lead, a deal): the
	// watching ended for good and nothing was removed.
	CRMSubscriberAdopted = "adopted"
	// CRMSubscriberRecreated: the contact was erased and made again by the request's clean-up (the person stays a subscriber with only a
	// name and the address); this object, which watched the erased contact, ends and a new one watches the new contact (or none, when
	// the new contact is somebody else's).
	CRMSubscriberRecreated = "recreated"
)

// The values of status.recreate.phase of a CRMSubscriber: the same as status.crm.recreatePhase of the request that runs the sequence.
// While it is set and the object has no result, the watcher leaves the contact alone (it neither looks nor removes).

// A CRMSubscriberSpec names a contact the CRM keeps for the newsletter after a request was refused: only its id and what to do with it
// once its owner has unsubscribed. No name and no address are kept here: the address is read from the CRM by the id at each look.
type CRMSubscriberSpec struct {
	// Provider: the CRM provider that holds the contact (for example hubspot).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	Provider string `json:"provider"`

	// ContactID: the provider's id of the contact.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	ContactID string `json:"contactId"`

	// Removal: what is done to the contact once the person has unsubscribed: archive (the CRM's recycle bin) or erase (permanent).
	// +kubebuilder:validation:Enum=archive;erase
	Removal string `json:"removal"`

	// KeptAt: when the request's clean-up kept the contact for the newsletter.
	KeptAt metav1.Time `json:"keptAt"`

	// Consent: the proof of the newsletter tick that made the person a subscriber (version, fingerprint, text and time), copied unchanged
	// from the request's consent record. No name and no address. Optional: an object made before this field existed has none.
	// +optional
	Consent *ConsentRecord `json:"consent,omitempty"`
}

// A CRMSubscriberStatus is the progress of the watching.
type CRMSubscriberStatus struct {
	// LastLookAt: when the contact was last read.
	// +optional
	LastLookAt *metav1.Time `json:"lastLookAt,omitempty"`

	// NextLookAt: when it is read next.
	// +optional
	NextLookAt *metav1.Time `json:"nextLookAt,omitempty"`

	// Failures: looks in a row that gave no clear answer or failed.
	// +optional
	Failures int32 `json:"failures,omitempty"`

	// UnclearSince: when the first of the looks in a row without a clear answer was made. Nothing is ever removed on an unclear answer.
	// +optional
	UnclearSince *metav1.Time `json:"unclearSince,omitempty"`

	// RequestID: the id the audit records of the removal share; set before the removal is announced.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	RequestID string `json:"requestId,omitempty"`

	// IntentAt: when the audit record that announces the removal was accepted.
	// +optional
	IntentAt *metav1.Time `json:"intentAt,omitempty"`

	// Result: how the watching ended; the object is deleted once its record is accepted by the audit sink.
	// +kubebuilder:validation:Enum=archived;erased;gone;adopted;recreated
	// +optional
	Result string `json:"result,omitempty"`

	// DoneAt: when the result was reached.
	// +optional
	DoneAt *metav1.Time `json:"doneAt,omitempty"`

	// Recreate: set while the clean-up of a request erases this contact and makes it again. The watcher leaves the contact alone while
	// it is set and the object has no result.
	// +optional
	Recreate *CRMSubscriberRecreate `json:"recreate,omitempty"`
}

// A CRMSubscriberRecreate is the part of the erase-and-make-again sequence this object has to know.
type CRMSubscriberRecreate struct {
	// Phase: Intended (the claim is made, nothing erased yet), Erased, Created, Subscribed or Taken: the request's own phase. Empty on the
	// object of the new contact, which has no sequence of its own (it only records Marketing).
	// +kubebuilder:validation:Enum=Intended;Erased;Created;Subscribed;Taken
	// +optional
	Phase string `json:"phase,omitempty"`

	// At: when the phase was reached.
	// +optional
	At *metav1.Time `json:"at,omitempty"`

	// FormSentAt: when the form that makes the contact again was about to be sent, stored before it is sent. A contact that exists at
	// the address and was created at or after it is ours (the answer was lost); any other is somebody else's.
	// +optional
	FormSentAt *metav1.Time `json:"formSentAt,omitempty"`

	// Marketing: whether HubSpot counts the new contact as a marketing contact ("true", "false" or "unknown"). Set on the object of the
	// new contact.
	// +kubebuilder:validation:Enum="true";"false";unknown
	// +optional
	Marketing string `json:"marketing,omitempty"`

	// AlertedAt: when the last warning about this sequence was given (at most one an hour).
	// +optional
	AlertedAt *metav1.Time `json:"alertedAt,omitempty"`
}

// +kubebuilder:object:root=true

// A CRMSubscriber is a contact that the CRM keeps for the newsletter after a request was refused, because the person ticked it. The
// controller reads the contact by its id once a day, and removes it as spec.removal says once the person has unsubscribed. Never on an
// unclear answer, and never a contact that became more than ours. The object holds no name and no address.
// +kubebuilder:printcolumn:name="PROVIDER",type="string",JSONPath=".spec.provider"
// +kubebuilder:printcolumn:name="REMOVAL",type="string",JSONPath=".spec.removal"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.recreate.phase"
// +kubebuilder:printcolumn:name="NEXT LOOK",type="date",JSONPath=".status.nextLookAt"
// +kubebuilder:printcolumn:name="FAILURES",type="integer",JSONPath=".status.failures"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type CRMSubscriber struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   CRMSubscriberSpec   `json:"spec"`
	Status CRMSubscriberStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// CRMSubscriberList contains a list of CRMSubscriber.
type CRMSubscriberList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CRMSubscriber `json:"items"`
}
