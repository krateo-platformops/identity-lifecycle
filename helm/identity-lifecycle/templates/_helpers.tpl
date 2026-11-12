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
The AccessRequest controller's settings (IDENTITY_LIFECYCLE_AR_*), from .Values.accessRequest.
Required values fail the render when the controller is enabled without them.
*/}}
{{- define "identity-lifecycle.accessRequestEnv" -}}
- name: IDENTITY_LIFECYCLE_AR_ENABLED
  value: "true"
- name: IDENTITY_LIFECYCLE_AR_NAMESPACE
  value: {{ .namespace | quote }}

- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_URL
  value: {{ required "accessRequest.keycloak.url is required" .keycloak.url | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_REALM
  value: {{ required "accessRequest.keycloak.realm is required" .keycloak.realm | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_CLIENT_ID
  value: {{ required "accessRequest.keycloak.clientId is required" .keycloak.clientId | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_SECRET_NAMESPACE
  value: {{ .keycloak.clientSecretRef.namespace | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_SECRET_NAME
  value: {{ required "accessRequest.keycloak.clientSecretRef.name is required" .keycloak.clientSecretRef.name | quote }}
- name: IDENTITY_LIFECYCLE_AR_KEYCLOAK_SECRET_KEY
  value: {{ required "accessRequest.keycloak.clientSecretRef.key is required" .keycloak.clientSecretRef.key | quote }}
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
- name: IDENTITY_LIFECYCLE_AR_CLIENTCONFIG_NAMESPACE
  value: {{ .clientConfigNamespace | quote }}
- name: IDENTITY_LIFECYCLE_AR_OIDC_ISSUER
  value: {{ .oidcIssuer | quote }}
{{- if .hubspot.enabled }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_ENABLED
  value: "true"
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_PORTAL_ID
  value: {{ required "accessRequest.hubspot.portalId is required" .hubspot.portalId | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_FORM_GUID
  value: {{ required "accessRequest.hubspot.formGuid is required" .hubspot.formGuid | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_FORMS_URL
  value: {{ .hubspot.formsUrl | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_API_URL
  value: {{ .hubspot.apiUrl | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_PROCESSING_CONSENT_TEXT
  value: {{ required "accessRequest.hubspot.processingConsentText is required" .hubspot.processingConsentText | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID
  value: {{ .hubspot.newsletterSubscriptionTypeId | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_NEWSLETTER_CONSENT_TEXT
  value: {{ .hubspot.newsletterConsentText | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_PAGE_URI
  value: {{ .hubspot.pageUri | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_PAGE_NAME
  value: {{ .hubspot.pageName | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_TOKEN_SECRET_NAMESPACE
  value: {{ .hubspot.tokenSecretRef.namespace | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_TOKEN_SECRET_NAME
  value: {{ .hubspot.tokenSecretRef.name | quote }}
- name: IDENTITY_LIFECYCLE_AR_HUBSPOT_TOKEN_SECRET_KEY
  value: {{ .hubspot.tokenSecretRef.key | quote }}
{{- end }}
{{- end }}

{{/*
Intake selector labels: a name of their own, so the controller Deployment's selector
(name + instance) never matches an intake pod.
*/}}
{{- define "identity-lifecycle.intakeSelectorLabels" -}}
app.kubernetes.io/name: {{ include "identity-lifecycle.name" . }}-intake
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
