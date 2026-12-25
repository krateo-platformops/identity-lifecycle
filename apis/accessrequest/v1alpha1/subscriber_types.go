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
)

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
	// +kubebuilder:validation:Enum=archived;erased;gone;adopted
	// +optional
	Result string `json:"result,omitempty"`

	// DoneAt: when the result was reached.
	// +optional
	DoneAt *metav1.Time `json:"doneAt,omitempty"`
}

// +kubebuilder:object:root=true

// A CRMSubscriber is a contact that the CRM keeps for the newsletter after a request was refused, because the person ticked it. The
// controller reads the contact by its id once a day, and removes it as spec.removal says once the person has unsubscribed. Never on an
// unclear answer, and never a contact that became more than ours. The object holds no name and no address.
// +kubebuilder:printcolumn:name="PROVIDER",type="string",JSONPath=".spec.provider"
// +kubebuilder:printcolumn:name="REMOVAL",type="string",JSONPath=".spec.removal"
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
