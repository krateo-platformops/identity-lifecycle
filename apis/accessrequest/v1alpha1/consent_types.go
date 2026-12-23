package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// The kinds of the first tick (accessRequest.consent.processing.kind).
const (
	// ConsentKindNotice: the person confirmed having read a privacy notice.
	ConsentKindNotice = "notice"
	// ConsentKindConsent: the person gave a consent.
	ConsentKindConsent = "consent"
)

// A ConsentRecord is the proof of one tick: which text the requester was
// shown and confirmed, and when the service accepted the form. It is written by the intake
// (never taken from the form), copied unchanged from the submission into the
// request, and cannot be changed afterwards.
type ConsentRecord struct {
	// Kind is what the tick meant, so that it is clear later: "notice" (the
	// person confirmed having read a notice) or "consent". The intake always
	// writes it on the processing record, which is refused without it (a
	// missing kind is never read as one of the two); the newsletter tick is
	// always a consent and carries none.
	// +optional
	// +kubebuilder:validation:Enum=notice;consent
	Kind string `json:"kind,omitempty"`

	// Version is the id of the text the requester was shown: the version's
	// name and the text's language, "<name>/<language>" (for example
	// "2026-12/it"). The texts live in accessRequest.consent of the chart's
	// values; old versions are kept there, never edited.
	// +kubebuilder:validation:MaxLength=96
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`
	Version string `json:"version"`

	// SHA256 is the lowercase hex SHA-256 of that text's UTF-8 bytes, taken
	// when the form was accepted. A text edited later no longer hashes to it.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	SHA256 string `json:"sha256"`

	// NoticeURL is the address of the privacy notice that goes with the text,
	// as the catalog has it for that version; written by the intake, never
	// taken from the form, only on the processing record and only when the
	// text has one. A changed address is a new version, like a changed text:
	// the record proves the address, not what was published there.
	// +optional
	// +kubebuilder:validation:MaxLength=2048
	NoticeURL string `json:"noticeUrl,omitempty"`

	// At is when the intake accepted the form.
	At metav1.Time `json:"at"`
}

// A Consent holds the records of the ticks the requester made. It is
// absent on a request filed before consent versions were turned on (then
// the booleans consentProcessing and consentNewsletter are the only record).
type Consent struct {
	// Processing is the first tick: the text shown and confirmed before the
	// request is processed (its kind says whether that is a notice read or a
	// consent).
	// +kubebuilder:validation:XValidation:rule="has(self.kind)",message="consent.processing.kind is required: it says whether the tick was a notice read or a consent"
	Processing ConsentRecord `json:"processing"`

	// Newsletter is the consent to marketing communications; present exactly
	// when consentNewsletter is true.
	// +optional
	Newsletter *ConsentRecord `json:"newsletter,omitempty"`
}
