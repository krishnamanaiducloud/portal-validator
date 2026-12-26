{{/* Helm release names can start with a digit. Service names must start with a letter. */}}
{{- define "portal-validator.fullname" -}}
{{- if regexMatch "^[0-9]" .Release.Name }}pv-{{ end }}{{ .Release.Name }}
{{- end }}

{{- define "portal-validator.selectorLabels" -}}
app.kubernetes.io/name: portal-validator
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}

{{- define "portal-validator.labels" -}}
{{ include "portal-validator.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
app.kubernetes.io/version: {{ .Values.image.tag | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end }}

{{- define "portal-validator.bundleName" -}}
{{- if .Values.trust.injectOpenShiftBundle -}}
{{- printf "%s-ca" (include "portal-validator.fullname" .) -}}
{{- else -}}
{{- .Values.trust.managedConfigMap -}}
{{- end -}}
{{- end }}
