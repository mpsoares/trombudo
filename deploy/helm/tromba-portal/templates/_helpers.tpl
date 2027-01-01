{{- define "tromba.labels" -}}
app.kubernetes.io/part-of: tromba-portal
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Settings that would undo the isolation of a company must not come in through extraEnv. */}}
{{- define "tromba.checkValues" -}}
{{- if and (not .Values.postgresql.enabled) (not .Values.database.host) }}
{{- fail "database.host is required, or set postgresql.enabled for a demo database in the cluster" }}
{{- end }}
{{- if and .Values.postgresql.enabled .Values.database.host }}
{{- fail "set either database.host or postgresql.enabled, not both" }}
{{- end }}
{{- if and .Values.email.host (not .Values.email.from) }}
{{- fail "email.from is required together with email.host" }}
{{- end }}
{{- range $name, $_ := .Values.extraEnv }}
  {{- if regexMatch "(?i)^(policy__|aspnetcore_|dotnet_environment|auth_|auth__|connectionstrings__|database__|pgpassword|portal__|email__|cors__|dataprotection__|reports__storagedirectory|otel_resource_attributes)" $name }}
{{- fail (printf "extraEnv.%s is set by the chart and cannot be changed" $name) }}
{{- end }}
{{- end }}
{{- end }}
