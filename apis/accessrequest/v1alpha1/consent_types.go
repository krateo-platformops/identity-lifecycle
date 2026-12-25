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
// request, and cannot be changed afterwards. The newsletter tick is exactly this.
type ConsentRecord struct {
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

	// Text is the text itself, as it was shown, kept with its fingerprint so
	// that the proof can be read and checked on its own. Written by the intake
	// from the catalog (never taken from the form), copied unchanged into the
	// request, and the SHA-256 above is the hash of exactly these bytes.
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	Text string `json:"text,omitempty"`

	// At is when the intake accepted the form.
	At metav1.Time `json:"at"`
}

// A ProcessingRecord is the record of the first tick: a ConsentRecord, and what the tick meant
// and the privacy notice that went with the text.
type ProcessingRecord struct {
	ConsentRecord `json:",inline"`

	// Kind is what the tick meant, so that it is clear later: "notice" (the
	// person confirmed having read a notice) or "consent". The intake always
	// writes it.
	// +kubebuilder:validation:Enum=notice;consent
	Kind string `json:"kind"`

	// NoticeURL is the address of the privacy notice that goes with the text,
	// as the catalog has it for that version; written by the intake, never
	// taken from the form, and only when the text has one. A changed address
	// is a new version, like a changed text: the record proves the address,
	// not what was published there.
	// +optional
	// +kubebuilder:validation:MaxLength=2048
	NoticeURL string `json:"noticeUrl,omitempty"`
}

// A Consent holds the records of the ticks the requester made. It is
// absent on a request filed before consent versions were turned on (then
// the booleans consentProcessing and consentNewsletter are the only record).
type Consent struct {
	// Processing is the first tick: the text shown and confirmed before the
	// request is processed (its kind says whether that is a notice read or a
	// consent).
	Processing ProcessingRecord `json:"processing"`

	// Newsletter is the consent to marketing communications; present exactly
	// when consentNewsletter is true.
	// +optional
	Newsletter *ConsentRecord `json:"newsletter,omitempty"`
}
