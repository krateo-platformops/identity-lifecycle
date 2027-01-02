{{/*
Expand the name of the chart.
*/}}
{{- define "identity-lifecycle.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "identity-lifecycle.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "identity-lifecycle.selectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Service account name
*/}}
{{- define "identity-lifecycle.serviceAccountName" -}}
{{- default "identity-lifecycle-controller" .Values.serviceAccount.name }}
{{- end }}

{{/*
A list or map as YAML on one line (JSON is YAML), whole and unchanged or not at all: a text that the YAML parser would lose or change
stops the render, naming its key. Takes a dict: key (the path in the values) and value.
*/}}
{{- define "identity-lifecycle.yaml" -}}
{{- $json := dict "value" .value | toJson -}}
{{- if ne $json ($json | fromYaml | toJson) -}}
{{- fail (printf "%s cannot be written as YAML: check its text for control characters" .key) -}}
{{- end -}}
{{- toJson .value -}}
{{- end }}

{{/* A text inside a single-quoted CEL string literal, with the escapes that CEL shares with JSON. */}}
{{- define "identity-lifecycle.celText" -}}
{{- toJson . | trimPrefix "\"" | trimSuffix "\"" | replace "'" "\\'" -}}
{{- end }}

{{/*
The AccessRequest controller's settings (IDENTITY_LIFECYCLE_AR_*), from .Values.accessRequest.
Required values fail the render when the controller is enabled without them.
*/}}
{{/*
TLS for internal connections: the ConfigMap that holds the CA for every call to Keycloak ("" = none), and the refusals that go with it.
The messages name the key, never a value the installer typed.
*/}}
{{- define "identity-lifecycle.keycloakCA" -}}
{{- (((.Values.identityProvider).caBundle).configMap) | default "" -}}
{{- end }}

{{- define "identity-lifecycle.keycloakCACheck" -}}
{{- if include "identity-lifecycle.keycloakCA" . }}
{{- if and .Values.accessRequest.enabled (not (hasPrefix "https://" (.Values.accessRequest.keycloak.url | default ""))) }}
{{- fail "identityProvider.caBundle is set but accessRequest.keycloak.url does not start with https://: a CA bundle only applies to an HTTPS address" }}
{{- end }}
{{- if and .Values.accessRequest.enabled .Values.accessRequest.keycloak.insecure }}
{{- fail "identityProvider.caBundle is set together with accessRequest.keycloak.insecure: the verification is either skipped or done against the bundle, not both" }}
{{- end }}
{{- if and .Values.groups.enabled (not (hasPrefix "https://" (.Values.groups.keycloak.url | default ""))) }}
{{- fail "identityProvider.caBundle is set but groups.keycloak.url does not start with https://: a CA bundle only applies to an HTTPS address" }}
{{- end }}
{{- if and (.Values.people).enabled (not (hasPrefix "https://" (.Values.people.keycloak.url | default ""))) }}
{{- fail "identityProvider.caBundle is set but people.keycloak.url does not start with https://: a CA bundle only applies to an HTTPS address" }}
{{- end }}
{{- end }}
{{- end }}

{{/* The lists of refused names, for the controller and the intake; nothing while both are empty. */}}
{{- define "identity-lifecycle.usernamesEnv" -}}
{{- with (.Values.usernames).refusedPrefixes }}
- name: IDENTITY_LIFECYCLE_USERNAMES_REFUSED_PREFIXES
  value: {{ join "," . | quote }}
{{- end }}
{{- with (.Values.usernames).refusedParts }}
- name: IDENTITY_LIFECYCLE_USERNAMES_REFUSED_PARTS
  value: {{ join "," . | quote }}
{{- end }}
{{- end }}

{{- define "identity-lifecycle.accessRequestEnv" -}}
- name: IDENTITY_LIFECYCLE_AR_ENABLED
  value: "true"
- name: IDENTITY_LIFECYCLE_AR_NAMESPACE
  value: {{ .namespace | quote }}

- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_URL
  value: {{ required "accessRequest.keycloak.url is required" .keycloak.url | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_REALM
  value: {{ required "accessRequest.keycloak.realm is required" .keycloak.realm | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_ISSUER
  value: {{ required "accessRequest.keycloak.issuer is required (the realm issuer exactly as in its ID tokens: the discovery document's issuer)" .keycloak.issuer | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_CLIENT_ID
  value: {{ required "accessRequest.keycloak.clientId is required" .keycloak.clientId | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_SECRET_FILE
  value: /var/run/secrets/access-request/keycloak/client-secret
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_INSECURE
  value: {{ .keycloak.insecure | quote }}
- name: IDENTITY_LIFECYCLE_AR_GROUP
  value: {{ .group | quote }}
- name: IDENTITY_LIFECYCLE_AR_EMAIL_LIFESPAN
  value: {{ .email.lifespan | quote }}
- name: IDENTITY_LIFECYCLE_AR_EMAIL_CLIENT_ID
  value: {{ .email.clientId | quote }}
- name: IDENTITY_LIFECYCLE_AR_EMAIL_REDIRECT_URI
  value: {{ .email.redirectUri | quote }}
- name: IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS
  value: {{ join "," (.email.actions | default (list "VERIFY_EMAIL" "UPDATE_PASSWORD")) | quote }}
{{- if and (.authn.caBundle).configMap (not (hasPrefix "https://" (.authn.url | default ""))) }}
{{- fail "accessRequest.authn.caBundle is set but accessRequest.authn.url does not start with https://: a CA bundle only applies to authn's HTTPS internal listener" }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_AUTHN_URL
  value: {{ required "accessRequest.authn.url is required" .authn.url | quote }}
- name: IDENTITY_LIFECYCLE_AR_AUTHN_TOKEN_FILE
  value: /var/run/secrets/access-request/authn/token
{{- with .authn.caBundle }}{{- if .configMap }}
- name: IDENTITY_LIFECYCLE_AR_AUTHN_CA_FILE
  value: /etc/identity-lifecycle/authn-ca/ca.crt
{{- end }}{{- end }}
{{- if (.authn.usernameReserve).enabled }}
- name: IDENTITY_LIFECYCLE_AR_AUTHN_USERNAME_RESERVE
  value: "true"
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_LINK_BASE_URL
  value: {{ required "accessRequest.confirmation.linkBaseUrl is required (the requester's confirmation page, https://...)" .confirmation.linkBaseUrl | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_TTL
  value: {{ .confirmation.ttl | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_MAX_NAME_CHECKS
  value: {{ .confirmation.maxNameChecks | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_MAX_FINAL_SUBMITS
  value: {{ .confirmation.maxFinalSubmits | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_RESULT_TTL
  value: {{ .confirmation.resultTtl | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_MAX_RESENDS
  value: {{ .confirmation.maxResends | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_RESEND_ENABLED
  value: {{ .intake.resendEnabled | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFIRM_RESEND_INTERVAL
  value: {{ .confirmation.resendInterval | quote }}
- name: IDENTITY_LIFECYCLE_AR_REPEAT_NOTICE_ENABLED
  value: {{ .repeatNotice.enabled | quote }}
{{- if .repeatNotice.signInUrl }}
{{- if not (regexMatch "^https://[^/ #]+[^ #]*$" .repeatNotice.signInUrl) }}
{{- fail "accessRequest.repeatNotice.signInUrl must be an absolute https URL" }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_REPEAT_NOTICE_SIGN_IN_URL
  value: {{ .repeatNotice.signInUrl | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_REPEAT_NOTICE_WINDOW
  value: {{ .repeatNotice.window | quote }}
{{- if (.retention).afterDecision }}
- name: IDENTITY_LIFECYCLE_AR_RETENTION_AFTER_DECISION
  value: {{ .retention.afterDecision | quote }}
{{- end }}
{{- if (.retention).undecidedAfter }}
- name: IDENTITY_LIFECYCLE_AR_RETENTION_UNDECIDED_AFTER
  value: {{ .retention.undecidedAfter | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_CONFLICT_RETRY_BASE
  value: {{ .conflictRetry.backoffBase | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFLICT_RETRY_MAX
  value: {{ .conflictRetry.backoffMax | quote }}
- name: IDENTITY_LIFECYCLE_AR_CONFLICT_RETRY_ATTEMPTS
  value: {{ .conflictRetry.maxAttempts | quote }}
{{- /* The mail sender is provider-neutral: no host, token endpoint or scope has a default, each is required where the mode uses it. */ -}}
{{- $smtpModes := list "xoauth2" "basic" "plain" }}
{{- $tok := .smtp.token | default dict }}
{{- if not (has .smtp.mode $smtpModes) }}{{ fail "accessRequest.smtp.mode must be one of: xoauth2, basic, plain" }}{{- end }}
{{- if and (eq .smtp.mode "plain") (eq (.smtp.tls | default "starttls") "implicit") }}
{{- fail "accessRequest.smtp.tls is implicit but accessRequest.smtp.mode is plain, which has no TLS: the mail would go out in clear. Use mode xoauth2 or basic, or leave tls at its default" }}
{{- end }}
{{- if and (.smtp.caBundle).configMap (eq .smtp.mode "plain") }}
{{- fail "accessRequest.smtp.caBundle is set but accessRequest.smtp.mode is plain, which has no TLS: a CA bundle only applies to xoauth2 and basic" }}
{{- end }}
{{- if and (eq .smtp.mode "xoauth2") .smtp.tenantId (not $tok.url) }}
{{- fail "accessRequest.smtp.tenantId is no longer used: the OAuth2 token endpoint and scope are set explicitly, whatever the provider. Set accessRequest.smtp.token.url and accessRequest.smtp.token.scope. For the values tenantId gave: token.url: https://login.microsoftonline.com/<tenantId>/oauth2/v2.0/token (with the tenant id in place of <tenantId>) and token.scope: https://outlook.office365.com/.default (then clear tenantId)" }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_MODE
  value: {{ .smtp.mode | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_HOST
  value: {{ required "accessRequest.smtp.host is required: the SMTP server (no default, whatever the provider)" .smtp.host | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_PORT
  value: {{ .smtp.port | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_MAILBOX
  value: {{ required "accessRequest.smtp.mailbox is required" .smtp.mailbox | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_FROM_NAME
  value: {{ .smtp.fromName | quote }}
{{- if ne .smtp.mode "plain" }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_TLS
  value: {{ .smtp.tls | default "starttls" | quote }}
{{- if .smtp.username }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_USERNAME
  value: {{ .smtp.username | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_SECRET_FILE
  value: /var/run/secrets/access-request/smtp/secret
{{- with .smtp.caBundle }}{{- if .configMap }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_CA_FILE
  value: /etc/identity-lifecycle/smtp-ca/ca.crt
{{- end }}{{- end }}
{{- end }}
{{- if eq .smtp.mode "xoauth2" }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_CLIENT_ID
  value: {{ required "accessRequest.smtp.clientId is required with xoauth2" .smtp.clientId | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_TOKEN_URL
  value: {{ required "accessRequest.smtp.token.url is required with xoauth2: the OAuth2 client-credentials token endpoint of your provider (https://...)" $tok.url | quote }}
- name: IDENTITY_LIFECYCLE_AR_SMTP_TOKEN_SCOPE
  value: {{ required "accessRequest.smtp.token.scope is required with xoauth2: the OAuth2 scope your provider grants SMTP sending under" $tok.scope | quote }}
{{- end }}
{{- with .priorTrial }}{{- if .enabled }}
- name: IDENTITY_LIFECYCLE_AR_PRIOR_TRIAL_ENABLED
  value: "true"
- name: IDENTITY_LIFECYCLE_AR_PRIOR_TRIAL_NAMESPACE
  value: {{ required "accessRequest.priorTrial.namespace is required" .namespace | quote }}
- name: IDENTITY_LIFECYCLE_AR_PRIOR_TRIAL_LEDGER
  value: {{ required "accessRequest.priorTrial.ledgerName is required" .ledgerName | quote }}
- name: IDENTITY_LIFECYCLE_AR_PRIOR_TRIAL_PLANS
  value: {{ required "accessRequest.priorTrial.plansName is required" .plansName | quote }}
{{- end }}{{- end }}
{{- if (.consent).enabled }}
- name: IDENTITY_LIFECYCLE_AR_CONSENT_FILE
  value: /etc/identity-lifecycle/consent/catalog.json
{{- end }}
{{- if (.crm).enabled }}
- name: IDENTITY_LIFECYCLE_AR_CRM_ENABLED
  value: "true"
- name: IDENTITY_LIFECYCLE_AR_CRM_PROVIDER
  value: {{ required "accessRequest.crm.provider is required when accessRequest.crm.enabled (one of: hubspot)" .crm.provider | quote }}
{{- if (.crm.subscribers).lookEvery }}
- name: IDENTITY_LIFECYCLE_AR_CRM_SUBSCRIBERS_LOOK_EVERY
  value: {{ .crm.subscribers.lookEvery | quote }}
{{- end }}
{{- if eq .crm.provider "hubspot" }}
{{- $h := .crm.hubspot }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_PORTAL_ID
  value: {{ required "accessRequest.crm.hubspot.portalId is required" $h.portalId | quote }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORM_GUID
  value: {{ required "accessRequest.crm.hubspot.formGuid is required" $h.formGuid | quote }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORMS_URL
  value: {{ required "accessRequest.crm.hubspot.formsUrl is required: the Forms API host of the HubSpot account's data region (https://...)" $h.formsUrl | quote }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_API_URL
  value: {{ $h.apiUrl | quote }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_PROCESSING_CONSENT_TEXT
{{- if (.consent).enabled }}
  value: {{ $h.processingConsentText | quote }}
{{- else }}
  value: {{ required "accessRequest.crm.hubspot.processingConsentText is required" $h.processingConsentText | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID
  value: {{ $h.newsletterSubscriptionTypeId | quote }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_NEWSLETTER_CONSENT_TEXT
  value: {{ $h.newsletterConsentText | quote }}
{{- if $h.newsletterConsentVersionProperty }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_NEWSLETTER_CONSENT_VERSION_PROPERTY
  value: {{ $h.newsletterConsentVersionProperty | quote }}
{{- end }}
{{- if $h.formUsernameProperty }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_FORM_USERNAME_PROPERTY
  value: {{ $h.formUsernameProperty | quote }}
{{- end }}
{{- $removal := default dict $h.contactRemoval }}
{{- if ne (default "archive" $removal.afterRejection) "archive" }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_REJECTION
  value: {{ $removal.afterRejection | quote }}
{{- end }}
{{- if ne (default "archive" $removal.afterApproval) "archive" }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_APPROVAL
  value: {{ $removal.afterApproval | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_TOKEN_FILE
  value: /var/run/secrets/access-request/crm-hubspot/token
{{- end }}
{{- end }}
{{- end }}

{{/*
Groups service selector labels: a name of their own, so no other Deployment's selector
(name + instance) matches a groups pod.
*/}}
{{- define "identity-lifecycle.groupsSelectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}-groups
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Identity provider events reader selector labels: a name of their own, so no other Deployment's selector
(name + instance) matches a reader pod.
*/}}
{{- define "identity-lifecycle.eventsSelectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}-events
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Intake selector labels: a name of their own, so the controller Deployment's selector
(name + instance) never matches an intake pod.
*/}}
{{- define "identity-lifecycle.intakeSelectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}-intake
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
The AccessRequest controller's mounted credentials and its authn token (volumeMounts, volumes):
the kubelet reads the Secrets, the controller reads files. Called with .Values.accessRequest.
*/}}
{{- define "identity-lifecycle.accessRequestMounts" -}}
- name: ar-keycloak
  mountPath: /var/run/secrets/access-request/keycloak
  readOnly: true
- name: ar-authn
  mountPath: /var/run/secrets/access-request/authn
  readOnly: true
{{- with .authn.caBundle }}{{- if .configMap }}
# A directory mount, never subPath: the kubelet updates a mounted ConfigMap in place only without
# subPath, and the controller re-reads the file to follow a CA rotation.
- name: ar-authn-ca
  mountPath: /etc/identity-lifecycle/authn-ca
  readOnly: true
{{- end }}{{- end }}
{{- if ne .smtp.mode "plain" }}
- name: ar-smtp
  mountPath: /var/run/secrets/access-request/smtp
  readOnly: true
{{- with .smtp.caBundle }}{{- if .configMap }}
# A directory mount, never subPath, as authn's: the controller re-reads the file on every send, so a rotated bundle is followed.
- name: ar-smtp-ca
  mountPath: /etc/identity-lifecycle/smtp-ca
  readOnly: true
{{- end }}{{- end }}
{{- end }}
{{- if and (.crm).enabled (eq (.crm).provider "hubspot") }}
- name: ar-crm-hubspot
  mountPath: /var/run/secrets/access-request/crm-hubspot
  readOnly: true
{{- end }}
{{- end }}

{{/*
"true" when the controller asks the authn of people.authn whose a username is: with the people service on, and the access
requests off. With them on it asks theirs, and people.yaml stops the render unless both name the same one.
*/}}
{{- define "identity-lifecycle.controllerAsksPeopleAuthn" -}}
{{- if and (.Values.people | default dict).enabled (not (.Values.accessRequest | default dict).enabled) }}true{{ end -}}
{{- end }}

{{/*
Stops the render when the block or the retirement of usernames (userLifecycle.platformUsername) lacks what it needs, and names the key.
*/}}
{{- define "identity-lifecycle.platformUsernameChecks" -}}
{{- $ul := .Values.userLifecycle | default dict -}}
{{- $pu := $ul.platformUsername | default dict -}}
{{- if and $pu.retire (not $pu.block) }}
{{- fail "userLifecycle.platformUsername.retire needs userLifecycle.platformUsername.block: only a username that is blocked is retired" }}
{{- end }}
{{- if $pu.block }}
{{- if not (or (.Values.accessRequest | default dict).enabled (.Values.people | default dict).enabled) }}
{{- fail "userLifecycle.platformUsername.block needs an authn to call: accessRequest.enabled with accessRequest.authn, or people.enabled with people.authn" }}
{{- end }}
{{- if $pu.retire }}
{{- $deletion := $ul.accountDeletion | default dict }}
{{- if not (or $deletion.afterAccessEnded $deletion.afterRequested) }}
{{- fail "userLifecycle.platformUsername.retire needs userLifecycle.accountDeletion.afterAccessEnded or .afterRequested: a username is retired only after the account was deleted" }}
{{- end }}
{{- if not $ul.membershipOwnerLabel }}
{{- fail "userLifecycle.platformUsername.retire needs userLifecycle.membershipOwnerLabel: a GroupMembership with that label is taken away by what it belongs to, and waited for" }}
{{- end }}
{{- if not $pu.namespaceAccountAnnotation }}
{{- fail "userLifecycle.platformUsername.retire needs userLifecycle.platformUsername.namespaceAccountAnnotation: a namespace that still carries the account's id is waited for" }}
{{- end }}
{{- end }}
{{- $fields := list "sessionEnd" "usernameLookup" }}
{{- if $pu.retire }}{{ $fields = append $fields "usernameRetire" }}{{ end }}
{{- $crd := lookup "apiextensions.k8s.io/v1" "CustomResourceDefinition" "" "serviceaccounts.serviceaccount.authn.krateo.io" }}
{{- if $crd }}
{{- range $field := $fields }}
{{- $served := false }}
{{- range ($crd.spec).versions }}
{{- if and .served (dig "schema" "openAPIV3Schema" "properties" "spec" "properties" $field "" .) }}{{ $served = true }}{{ end }}
{{- end }}
{{- if not $served }}
{{- fail (printf "userLifecycle.platformUsername: authn's ServiceAccount mapping CRD serves no version with spec.%s: install the authn-crds release that serves it, or the call is refused (403)" $field) }}
{{- end }}
{{- end }}
{{- else if not $pu.crdVerified }}
{{- fail (printf "userLifecycle.platformUsername: cannot verify authn's ServiceAccount mapping CRD serves %s (no cluster to look it up in). For an offline render (helm template, CI) set userLifecycle.platformUsername.crdVerified=true" (join ", " $fields)) }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The calls of userLifecycle.platformUsername in the controller's mapping at authn; nothing while it is off.
*/}}
{{- define "identity-lifecycle.platformUsernameRights" -}}
{{- $pu := (.Values.userLifecycle | default dict).platformUsername | default dict -}}
{{- if $pu.block }}
  usernameLookup:
    allowed: true
  sessionEnd:
    allowed: true
{{- if $pu.retire }}
  usernameRetire:
    allowed: true
{{- end }}
{{- end }}
{{- end }}

{{- define "identity-lifecycle.accessRequestVolumes" -}}
- name: ar-keycloak
  secret:
    secretName: {{ required "accessRequest.keycloak.clientSecretRef.name is required" .keycloak.clientSecretRef.name | quote }}
    items:
      - key: {{ required "accessRequest.keycloak.clientSecretRef.key is required" .keycloak.clientSecretRef.key | quote }}
        path: client-secret
# authn's username check: a short-lived token for audience authn, rotated by the kubelet.
- name: ar-authn
  projected:
    sources:
      - serviceAccountToken:
          audience: authn
          expirationSeconds: 600
          path: token
{{- with .authn.caBundle }}{{- if .configMap }}
# The CA that signs authn's internal certificate (a trust-manager Bundle's ConfigMap): public data.
- name: ar-authn-ca
  configMap:
    name: {{ .configMap | quote }}
    items:
      - key: {{ required "accessRequest.authn.caBundle.key is required with caBundle.configMap" .key | quote }}
        path: ca.crt
{{- end }}{{- end }}
{{- if ne .smtp.mode "plain" }}
{{- with .smtp.caBundle }}{{- if .configMap }}
# The private CA that signs the SMTP server's (and the token endpoint's) certificate: public data.
- name: ar-smtp-ca
  configMap:
    name: {{ .configMap | quote }}
    items:
      - key: {{ required "accessRequest.smtp.caBundle.key is required with caBundle.configMap" .key | quote }}
        path: ca.crt
{{- end }}{{- end }}
- name: ar-smtp
  secret:
    secretName: {{ required "accessRequest.smtp.secretRef.name is required with xoauth2 or basic (the client secret or the SMTP password)" .smtp.secretRef.name | quote }}
    items:
      - key: {{ required "accessRequest.smtp.secretRef.key is required with xoauth2 or basic (the client secret or the SMTP password)" .smtp.secretRef.key | quote }}
        path: secret
{{- end }}
{{- if and (.crm).enabled (eq (.crm).provider "hubspot") }}
# Optional: a missing token is a CRM failure (CRMSynced=False), never a pod that cannot
# start. The CRM never blocks a request.
- name: ar-crm-hubspot
  secret:
    optional: true
    secretName: {{ required "accessRequest.crm.hubspot.tokenSecretRef.name is required" .crm.hubspot.tokenSecretRef.name | quote }}
    items:
      - key: {{ required "accessRequest.crm.hubspot.tokenSecretRef.key is required" .crm.hubspot.tokenSecretRef.key | quote }}
        path: token
{{- end }}
{{- end }}

{{/*
accessRequest.group is the group's full path in the realm. It is checked here, not in values.schema.json,
because a schema pattern cannot say why a value is refused, and a bare name is what releases up to 0.12.0
defaulted to ("tenants") and stored in existing installs. The test is the one the schema used to make:
^(/[^/]+)+$ (anything else is refused, the empty string too). Renders nothing.
*/}}
{{- define "identity-lifecycle.checkAccessRequestGroup" -}}
{{- $g := toString ((.Values.accessRequest | default dict).group | default "") -}}
{{- if not (regexMatch "^(/[^/]+)+$" $g) -}}
{{- fail (printf "accessRequest.group must be the group's full path in the realm (for example /tenants or /parent/child). A bare name (here %q) is no longer accepted: releases up to 0.12.0 defaulted to the bare name \"tenants\" and stored it in existing installs. Before upgrading, set accessRequest.group to that group's full path (for the old default, usually /tenants: check the group's path in the realm)." $g) -}}
{{- end -}}
{{- end -}}

{{/*
Consent versions (accessRequest.consent): "true" when they are on, else nothing. Access requests
off means nothing is rendered either way.
*/}}
{{- define "identity-lifecycle.consentActive" -}}
{{- if and .Values.accessRequest.enabled (.Values.accessRequest.consent).enabled -}}true{{- end -}}
{{- end -}}

{{/*
The consent catalog as the intake and the controller read it (JSON), after the checks the
render makes: the current version is listed, names and languages are unique, a pin matches its
text, a processing text's noticeUrl is a clean https address, every offered version has a text in defaultLanguage, and a newsletter version is offered
only when something receives it. The Go side repeats the checks at start.
*/}}
{{- define "identity-lifecycle.consentCatalog" -}}
{{- $ar := .Values.accessRequest -}}
{{- $c := $ar.consent -}}
{{- $dl := $c.defaultLanguage -}}
{{- if not (has $c.processing.kind (list "notice" "consent")) -}}
{{- fail "accessRequest.consent.processing.kind is required with accessRequest.consent.enabled: \"notice\" (the person confirms having read the text) or \"consent\" (the person gives a consent). It decides what the first tick means and is stored with every record" -}}
{{- end -}}
{{- range $purpose := list "processing" "newsletter" -}}
{{- $p := index $c $purpose -}}
{{- $names := dict -}}
{{- range $v := $p.versions -}}
{{- if hasKey $names $v.name -}}
{{- fail (printf "accessRequest.consent.%s: version %q is listed twice" $purpose $v.name) -}}
{{- end -}}
{{- $_ := set $names $v.name (dict) -}}
{{- $langs := dict -}}
{{- range $t := $v.texts -}}
{{- if hasKey $langs $t.language -}}
{{- fail (printf "accessRequest.consent.%s: version %q has two texts in %q" $purpose $v.name $t.language) -}}
{{- end -}}
{{- $_ := set $langs $t.language true -}}
{{- if regexMatch "^\\s|\\s$" $t.text -}}
{{- fail (printf "accessRequest.consent.%s: the text %s/%s begins or ends with white space. In a YAML block use |- (no line break at the end); | adds one" $purpose $v.name $t.language) -}}
{{- end -}}
{{- if $t.noticeUrl -}}
{{- if ne $purpose "processing" -}}
{{- fail (printf "accessRequest.consent.%s: the text %s/%s has a noticeUrl, which is only for the processing texts" $purpose $v.name $t.language) -}}
{{- end -}}
{{- if or (gt (len $t.noticeUrl) 2048) (not (regexMatch "^https://[^/?#@\\\\:\\s\\p{Z}\\p{C}][^/?#@\\\\\\s\\p{Z}\\p{C}]*([/?#][^\\s\\p{Z}\\p{C}]*)?$" $t.noticeUrl)) -}}
{{- fail (printf "accessRequest.consent.%s: the noticeUrl of the text %s/%s must be an absolute https address (at most 2048 characters) with a host, without a user name or password and without white space or control characters" $purpose $v.name $t.language) -}}
{{- end -}}
{{- end -}}
{{- if and $t.sha256 (ne (sha256sum $t.text) $t.sha256) -}}
{{- fail (printf "accessRequest.consent.%s: the text %s/%s no longer hashes to its sha256 pin (%s): an offered text is never edited, add a new version" $purpose $v.name $t.language (sha256sum $t.text)) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $names $v.name $langs -}}
{{- end -}}
{{- if and (eq $purpose "processing") (not $p.current) -}}
{{- fail "accessRequest.consent.processing.current is required with accessRequest.consent.enabled: the version of the processing text offered now" -}}
{{- end -}}
{{- if $p.current -}}
{{- if not (hasKey $names $p.current) -}}
{{- fail (printf "accessRequest.consent.%s.current %q is not in accessRequest.consent.%s.versions" $purpose $p.current $purpose) -}}
{{- end -}}
{{- if not (hasKey (get $names $p.current) $dl) -}}
{{- fail (printf "accessRequest.consent.%s: the offered version %q has no text in accessRequest.consent.defaultLanguage (%s)" $purpose $p.current $dl) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $c.newsletter.current -}}
{{- $h := ($ar.crm).hubspot | default dict -}}
{{- if not (and ($ar.crm).enabled (eq (($ar.crm).provider | default "") "hubspot") $h.newsletterSubscriptionTypeId) -}}
{{- fail "accessRequest.consent.newsletter.current is set, but nothing receives a newsletter consent: it needs accessRequest.crm.enabled with a provider that takes one (hubspot with newsletterSubscriptionTypeId). Leave newsletter.current empty to not offer it" -}}
{{- end -}}
{{- end -}}
{{- $json := dict "defaultLanguage" $dl "processing" $c.processing "newsletter" $c.newsletter | toJson -}}
{{- /* One ConfigMap holds the catalog and a ConfigMap may not exceed 1 MiB (1048576 bytes) with its metadata: refuse a catalog that is near it, here and not at the API server. */ -}}
{{- if gt (len $json) 1000000 -}}
{{- fail (printf "accessRequest.consent: the catalog is %d bytes as rendered, over the 1000000 bytes that one ConfigMap can hold (the limit is 1 MiB with its metadata). Shorten or remove versions that no request needs to be checked against: a request keeps the text it was shown in its own record" (len $json)) -}}
{{- end -}}
{{- $json -}}
{{- end -}}

{{/*
The settings that end a Deactivated person's access (IDENTITY_LIFECYCLE_UL_*), from .Values.userLifecycle. Nothing is rendered for a
setting that is at its default: the controller treats an unset variable as off, and the Deployment stays as it was.
*/}}
{{- define "identity-lifecycle.userLifecycleEnv" -}}
{{- $ul := .Values.userLifecycle | default dict -}}
{{- $mark := $ul.accessMark | default dict -}}
{{- if $mark.enabled }}
{{- if not $mark.namespaceSelector }}
{{- fail "userLifecycle.accessMark.namespaceSelector is required with userLifecycle.accessMark.enabled: it says which namespaces belong to people" }}
{{- end }}
{{- if not $mark.ownerAnnotation }}
{{- fail "userLifecycle.accessMark.ownerAnnotation is required with userLifecycle.accessMark.enabled: its value is the platform username of the namespace's owner" }}
{{- end }}
{{- if not ($ul.admissionPolicy | default dict).enabled }}
{{- fail "userLifecycle.accessMark.enabled requires userLifecycle.admissionPolicy.enabled: the controller may patch namespaces only under the policy that limits it to the mark label and the trigger annotation" }}
{{- end }}
{{- if hasKey $mark.namespaceSelector $mark.label }}
{{- fail "userLifecycle.accessMark.label is in userLifecycle.accessMark.namespaceSelector: the mark would take a namespace out of the people's namespaces" }}
{{- end }}
{{- if eq $mark.ownerAnnotation $mark.triggerAnnotation }}
{{- fail "userLifecycle.accessMark.ownerAnnotation and userLifecycle.accessMark.triggerAnnotation are the same annotation" }}
{{- end }}
{{- $pairs := list }}
{{- /* The controller reads the pairs as key=value,key=value: a label key and a label value never hold a comma or an equals sign. */}}
{{- range $k, $v := $mark.namespaceSelector }}
{{- if or (not (regexMatch "^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$" $k)) (and (contains "/" $k) (gt (len (dir $k)) 253)) }}
{{- fail (printf "userLifecycle.accessMark.namespaceSelector: %q is not a label key (a name of at most 63 characters, with an optional DNS prefix and a slash before it)" $k) }}
{{- end }}
{{- if not (regexMatch "^([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?$" (toString $v)) }}
{{- fail (printf "userLifecycle.accessMark.namespaceSelector: the value of %q is not a label value (at most 63 letters, digits, '-', '_' and '.', with a letter or a digit at both ends)" $k) }}
{{- end }}
{{- $pairs = append $pairs (printf "%s=%s" $k $v) }}
{{- end }}
- name: IDENTITY_LIFECYCLE_UL_ACCESS_MARK
  value: "true"
- name: IDENTITY_LIFECYCLE_UL_NAMESPACE_SELECTOR
  value: {{ join "," $pairs | quote }}
- name: IDENTITY_LIFECYCLE_UL_POLICY_NAME
  value: {{ printf "%s-access-mark" (include "identity-lifecycle.name" .) | quote }}
- name: IDENTITY_LIFECYCLE_UL_OWNER_ANNOTATION
  value: {{ $mark.ownerAnnotation | quote }}
- name: IDENTITY_LIFECYCLE_UL_MARK_LABEL
  value: {{ $mark.label | quote }}
- name: IDENTITY_LIFECYCLE_UL_MARK_VALUE
  value: {{ $mark.value | quote }}
- name: IDENTITY_LIFECYCLE_UL_TRIGGER_ANNOTATION
  value: {{ $mark.triggerAnnotation | quote }}
{{- end }}
{{- $pg := $ul.providerGroups | default dict }}
{{- if $pg.enabled }}
{{- if not .Values.groupMemberships.enabled }}
{{- fail "userLifecycle.providerGroups.enabled requires groupMemberships.enabled: a membership that an object still declares is left, and the controller has to read those objects" }}
{{- end }}
- name: IDENTITY_LIFECYCLE_UL_PROVIDER_GROUPS
  value: "true"
- name: IDENTITY_LIFECYCLE_UL_PROVIDER_GROUPS_KOG_GROUP
  value: {{ .Values.groupMemberships.kog.group | quote }}
- name: IDENTITY_LIFECYCLE_UL_PROVIDER_GROUPS_KOG_KIND
  value: {{ .Values.groupMemberships.kog.kind | quote }}
{{- if $pg.keep }}
- name: IDENTITY_LIFECYCLE_UL_PROVIDER_GROUPS_KEEP
  value: {{ toJson $pg.keep | quote }}
{{- end }}
{{- end }}
{{- /* How long the noted groups are kept: it also holds with the step off, for what was noted while it was on. */}}
{{- $kept := $pg.removedKept | default "720h" }}
{{- if lt (int (include "identity-lifecycle.durationSeconds" $kept)) 3600 }}
{{- fail "userLifecycle.providerGroups.removedKept is less than 1h" }}
{{- end }}
{{- if or $pg.enabled (ne $kept "720h") }}
- name: IDENTITY_LIFECYCLE_UL_PROVIDER_GROUPS_REMOVED_KEPT
  value: {{ $kept | quote }}
{{- end }}
{{- if and $ul.search (ne $ul.search "labelled") }}
- name: IDENTITY_LIFECYCLE_UL_SEARCH
  value: {{ $ul.search | quote }}
{{- end }}
{{- if and $ul.sharedBindings (ne $ul.sharedBindings "delete") }}
- name: IDENTITY_LIFECYCLE_UL_SHARED_BINDINGS
  value: {{ $ul.sharedBindings | quote }}
{{- end }}
{{- if and $ul.accountMadeAgain (ne $ul.accountMadeAgain "report") }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_MADE_AGAIN
  value: {{ $ul.accountMadeAgain | quote }}
{{- end }}
{{- if and (hasKey $ul "sessionEndMarginSeconds") (ne (int $ul.sessionEndMarginSeconds) 900) }}
- name: IDENTITY_LIFECYCLE_UL_SESSION_END_MARGIN_SECONDS
  value: {{ int $ul.sessionEndMarginSeconds | quote }}
{{- end }}
{{- if gt (int $ul.sessionLifetimeSeconds) 0 }}
- name: IDENTITY_LIFECYCLE_UL_SESSION_LIFETIME_SECONDS
  value: {{ int $ul.sessionLifetimeSeconds | quote }}
{{- end }}
{{- $del := $ul.accountDeletion | default dict }}
{{- if or $del.afterAccessEnded $del.afterRequested }}
{{- $period := printf "userLifecycle.accountDeletion.%s" (ternary "afterAccessEnded" "afterRequested" (not (empty $del.afterAccessEnded))) }}
{{- if not $mark.enabled }}
{{- fail (printf "%s needs userLifecycle.accessMark.enabled: the policies that make bindings must leave a marked namespace alone before an account is deleted" $period) }}
{{- end }}
{{- if ne $ul.search "everywhere" }}
{{- fail (printf "%s needs userLifecycle.search: everywhere: an account is not deleted while bindings may be left that were not looked for" $period) }}
{{- end }}
{{- if not (gt (int $ul.sessionLifetimeSeconds) 0) }}
{{- fail (printf "%s needs userLifecycle.sessionLifetimeSeconds above zero: the end of access must be a time" $period) }}
{{- end }}
{{- range $key := list "afterAccessEnded" "afterRequested" }}
{{- with index $del $key }}
{{- if lt (int (include "identity-lifecycle.durationSeconds" .)) 86400 }}
{{- fail (printf "userLifecycle.accountDeletion.%s is less than 24h: an account is not deleted sooner than a day after access ended or the deletion was asked for" $key) }}
{{- end }}
{{- end }}
{{- end }}
{{- $dec := $del.declaredUsers | default dict }}
{{- if or (not $dec.apiVersion) (not $dec.resource) }}
{{- fail "userLifecycle.accountDeletion.declaredUsers.apiVersion and .resource are required with afterAccessEnded and afterRequested: the objects that would make the account again are looked for" }}
{{- end }}
{{- $on := false }}
{{- $ep := false }}
{{- range .Values.extraEnv }}
{{- if and (eq .name "OTEL_ENABLED") (eq (toString .value) "true") }}{{ $on = true }}{{ end }}
{{- if has .name (list "OTEL_EXPORTER_OTLP_ENDPOINT" "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") }}{{ $ep = true }}{{ end }}
{{- end }}
{{- if not (and $on $ep) }}
{{- fail (printf "%s is set but the audit plane is off: an account is deleted only once the record that says so is confirmed in the audit trail, so it needs extraEnv OTEL_ENABLED=\"true\" and OTEL_EXPORTER_OTLP_ENDPOINT (or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT)" $period) }}
{{- end }}
{{- with $del.afterAccessEnded }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_DELETION_AFTER_ACCESS_ENDED
  value: {{ . | quote }}
{{- end }}
{{- with $del.afterRequested }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_DELETION_AFTER_REQUESTED
  value: {{ . | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_UL_DECLARED_USERS_API_VERSION
  value: {{ $dec.apiVersion | quote }}
- name: IDENTITY_LIFECYCLE_UL_DECLARED_USERS_RESOURCE
  value: {{ $dec.resource | quote }}
{{- end }}
{{- with $ul.membershipOwnerLabel }}
- name: IDENTITY_LIFECYCLE_UL_MEMBERSHIP_OWNER_LABEL
  value: {{ . | quote }}
{{- end }}
{{- include "identity-lifecycle.platformUsernameChecks" . }}
{{- $pu := $ul.platformUsername | default dict }}
{{- if $pu.block }}
- name: IDENTITY_LIFECYCLE_UL_USERNAME_BLOCK
  value: "true"
{{- end }}
{{- if $pu.retire }}
- name: IDENTITY_LIFECYCLE_UL_USERNAME_RETIRE
  value: "true"
- name: IDENTITY_LIFECYCLE_UL_NAMESPACE_ACCOUNT_ANNOTATION
  value: {{ $pu.namespaceAccountAnnotation | quote }}
{{- if (($ul.accountDeletion | default dict).requestPolicy | default dict).enabled }}
- name: IDENTITY_LIFECYCLE_UL_USERNAME_RETIRE_NAMED
  value: "true"
{{- end }}
{{- end }}
{{- if include "identity-lifecycle.accountList" . }}
{{- $al := $ul.accountList }}
{{- range $key, $v := dict "region" $al.region "bucket" $al.bucket "credentials.secretName" ($al.credentials | default dict).secretName }}
{{- if not $v }}
{{- fail (printf "userLifecycle.accountList.%s is required with userLifecycle.accountList.endpoint" $key) }}
{{- end }}
{{- end }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_ENDPOINT
  value: {{ $al.endpoint | quote }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_REGION
  value: {{ $al.region | quote }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_BUCKET
  value: {{ $al.bucket | quote }}
{{- with $al.prefix }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_PREFIX
  value: {{ . | quote }}
{{- end }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_PATH_STYLE
  value: {{ $al.pathStyle | quote }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_ACCESS_KEY_ID_FILE
  value: /etc/identity-lifecycle/account-list/access-key-id
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_SECRET_ACCESS_KEY_FILE
  value: /etc/identity-lifecycle/account-list/secret-access-key
{{- if ($al.caBundle | default dict).configMap }}
- name: IDENTITY_LIFECYCLE_UL_ACCOUNT_LIST_CA_FILE
  value: /etc/identity-lifecycle/account-list-ca/ca.crt
{{- end }}
{{- end }}
{{- end }}

{{/* "true" while a list of blocked and deleted accounts is kept in object storage (userLifecycle.accountList), else empty. */}}
{{- define "identity-lifecycle.accountList" -}}
{{- if ((.Values.userLifecycle | default dict).accountList | default dict).endpoint }}true{{ end -}}
{{- end }}

{{/*
A Go duration (h, m, s only) in whole seconds; 0 when it is not one of those.
*/}}
{{- define "identity-lifecycle.durationSeconds" -}}
{{- $t := 0 }}
{{- range $m := regexFindAll "[0-9]+(h|m|s)" . -1 }}
{{- $n := int (regexFind "[0-9]+" $m) }}
{{- if hasSuffix "h" $m }}{{ $t = add $t (mul $n 3600) }}{{ else if hasSuffix "m" $m }}{{ $t = add $t (mul $n 60) }}{{ else }}{{ $t = add $t $n }}{{ end }}
{{- end }}
{{- $t }}
{{- end }}

{{/* People service selector labels: a name of their own, so no other Deployment's selector matches its pod. */}}
{{- define "identity-lifecycle.peopleSelectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}-people
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* The controller's own settings, as the people service tells them beforehand: the shortest time between a request for a deletion and the
     deletion, in seconds ("" when there is none), and whether the platform username is retired afterwards. The ONE place for each. */}}
{{- define "identity-lifecycle.deletionDelaySeconds" -}}
{{- with ((.Values.userLifecycle | default dict).accountDeletion | default dict).afterRequested }}{{ include "identity-lifecycle.durationSeconds" . }}{{ end -}}
{{- end }}
{{- define "identity-lifecycle.retiresUsernames" -}}
{{- if ((.Values.userLifecycle | default dict).platformUsername | default dict).retire }}true{{ end -}}
{{- end }}

{{/*
The period after which AccountInvitations are deleted (accountInvitation.retention.after), as the controller's environment; empty while it is off.
*/}}
{{- define "identity-lifecycle.invitationRetentionEnv" -}}
{{- with (.Values.accountInvitation.retention | default dict).after }}
{{- $seconds := int (include "identity-lifecycle.durationSeconds" .) }}
{{- $lifespan := $.Values.accessRequest.email.lifespan }}
{{- if lt $seconds 86400 }}
{{- fail "accountInvitation.retention.after is less than 24h: an invitation is not deleted sooner than a day after its date is shown" }}
{{- end }}
{{- if and (not (contains "." $lifespan)) (lt $seconds (int (include "identity-lifecycle.durationSeconds" $lifespan))) }}
{{- fail (printf "accountInvitation.retention.after (%s) is shorter than the mailed link is valid (accessRequest.email.lifespan, %s): an invitation is not deleted while the person can still accept it" . $lifespan) }}
{{- end }}
{{- $on := false }}
{{- $ep := false }}
{{- range $.Values.extraEnv }}
{{- if and (eq .name "OTEL_ENABLED") (eq (toString .value) "true") }}{{ $on = true }}{{ end }}
{{- if has .name (list "OTEL_EXPORTER_OTLP_ENDPOINT" "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") }}{{ $ep = true }}{{ end }}
{{- end }}
{{- if not (and $on $ep) }}
{{- fail "accountInvitation.retention is set but the audit plane is off: an invitation is deleted only once the record that says so is confirmed in the audit trail, so it needs extraEnv OTEL_ENABLED=\"true\" and OTEL_EXPORTER_OTLP_ENDPOINT (or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT)" }}
{{- end }}
- name: IDENTITY_LIFECYCLE_AI_RETENTION_AFTER
  value: {{ . | quote }}
{{- end }}
{{- end }}
