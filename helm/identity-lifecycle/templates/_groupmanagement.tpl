{{- /*
The admission policies of group management are written in CEL. Both read the same lists from groupManagement, so the
mutation that stamps a person and the validation that checks the stamp cannot drift.
*/ -}}

{{- /* The groupManagement values, nil-safe: a release upgraded with --reuse-values from before the key existed has none. */ -}}
{{- define "identity-lifecycle.gm" -}}
{{- toYaml (default dict .Values.groupManagement) -}}
{{- end -}}

{{- /* The CEL expression that is true for a TRUSTED writer: the policies do not apply to it, and it is never stamped.
Always trusted: this controller's ServiceAccount, kube-system's garbage collector and namespace controller by exact name.
Then groupManagement.trustedWriters: ServiceAccounts by namespace and name prefix (both required: the schema refuses an
empty part), exact users, exact groups. */ -}}
{{- define "identity-lifecycle.gmTrusted" -}}
{{- $gm := include "identity-lifecycle.gm" . | fromYaml -}}
{{- $tw := default dict $gm.trustedWriters -}}
{{- $exact := list (printf "system:serviceaccount:%s:%s" .Release.Namespace (include "identity-lifecycle.serviceAccountName" .)) "system:serviceaccount:kube-system:generic-garbage-collector" "system:serviceaccount:kube-system:namespace-controller" -}}
{{- $prefixes := list -}}
{{- range (default list $tw.serviceAccounts) -}}
{{- $prefixes = append $prefixes (printf "system:serviceaccount:%s:%s" .namespace .namePrefix) -}}
{{- end -}}
(request.userInfo.username in {{ toJson (concat $exact (default list $tw.users)) }} ||
 {{ toJson $prefixes }}.exists(p, request.userInfo.username.startsWith(p)) ||
 (has(request.userInfo.groups) && request.userInfo.groups.exists(g, g in {{ toJson (default list $tw.groups) }})))
{{- end -}}

{{- /* CEL: does the path in expression `g` match an entry of the class list `l`? Standard CEL only (no string extension).
self: the group itself is listed (exact, or a direct child of "/parent/*"). anc: the group or any group above it is
listed, the set a person ends up in with includeParents. Input: dict list, g, mode. */ -}}
{{- define "identity-lifecycle.gmClass" -}}
{{- $exact := list -}}
{{- $prefix := list -}}
{{- $direct := list -}}
{{- range .list -}}
{{- if hasSuffix "/*" . -}}
{{- $parent := trimSuffix "/*" . -}}
{{- $prefix = append $prefix (printf "%s/" $parent) -}}
{{- $direct = append $direct (printf "^%s/[^/]+$" (regexQuoteMeta $parent)) -}}
{{- else -}}
{{- $exact = append $exact . -}}
{{- end -}}
{{- end -}}
{{- if eq .mode "self" -}}
(({{ .g }}) in {{ toJson $exact }} || {{ toJson $direct }}.exists(r, ({{ .g }}).matches(r)))
{{- else -}}
({{ toJson $exact }}.exists(e, ({{ .g }}) == e || ({{ .g }}).startsWith(e + '/')) || {{ toJson $prefix }}.exists(p, ({{ .g }}).startsWith(p)))
{{- end -}}
{{- end -}}
