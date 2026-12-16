{{- define "sentra.name" -}}
{{- printf "%s-sentra" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "sentra.selector" -}}
app.kubernetes.io/name: sentra
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
{{- define "sentra.labels" -}}
{{ include "sentra.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
