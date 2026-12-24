{{- define "frigate-clip.name" -}}
frigate-clip
{{- end -}}

{{- define "frigate-clip.selectorLabels" -}}
app.kubernetes.io/name: {{ include "frigate-clip.name" . }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "frigate-clip.labels" -}}
{{ include "frigate-clip.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "frigate-clip.image" -}}
{{- $repo := .Values.image.repository -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end -}}

{{- define "frigate-clip.configChecksum" -}}
{{- include (print .Template.BasePath "/configmap.yaml") . | sha256sum -}}
{{- end -}}

{{- define "frigate-clip.tomlFloat" -}}
{{- $s := printf "%v" (float64 .) -}}
{{- if not (contains "." $s) -}}
{{- if contains "e" $s -}}
{{- $s = replace "e" ".0e" $s -}}
{{- else -}}
{{- $s = printf "%s.0" $s -}}
{{- end -}}
{{- end -}}
{{- $s -}}
{{- end -}}

{{- define "frigate-clip.validate" -}}
{{- if ne (int .Values.replicaCount) 1 -}}
{{- fail "replicaCount must be 1: frigate-clip uses Recreate with hostNetwork and a ReadWriteOnce state volume" -}}
{{- end -}}
{{- if and .Values.config.frigate.enabled .Values.config.server.hsv3 -}}
{{- fail "config.server.hsv3=true is not supported with config.frigate.enabled=true" -}}
{{- end -}}
{{- if and (not .Values.config.frigate.enabled) (eq (len .Values.config.cameras) 0) -}}
{{- fail "config.frigate.enabled=false requires at least one manual camera in config.cameras" -}}
{{- end -}}
{{- $hwaccel := .Values.config.server.hwaccel -}}
{{- if and .Values.vaapi.enabled (ne $hwaccel "vaapi") -}}
{{- fail "vaapi.enabled=true requires config.server.hwaccel=vaapi" -}}
{{- end -}}
{{- if and (eq $hwaccel "vaapi") (not .Values.vaapi.enabled) -}}
{{- fail "config.server.hwaccel=vaapi requires vaapi.enabled=true" -}}
{{- end -}}
{{- if .Values.vaapi.enabled -}}
{{- $gid := .Values.vaapi.renderGid -}}
{{- if or (kindIs "invalid" $gid) (lt (int $gid) 1) -}}
{{- fail "vaapi.enabled=true requires a positive integer vaapi.renderGid" -}}
{{- end -}}
{{- end -}}
{{- $base := int .Values.config.server.basePort -}}
{{- $health := int .Values.config.server.healthPort -}}
{{- $seen := dict -}}
{{- range $i := until (int .Values.ports.hapSlots) -}}
{{- $p := int (add $base $i) -}}
{{- if gt $p 65535 -}}
{{- fail (printf "ports.hapSlots overflows 65535: basePort %d + slot %d = %d" $base $i $p) -}}
{{- end -}}
{{- if eq $p $health -}}
{{- fail (printf "config.server.healthPort %d collides with generated HAP port" $health) -}}
{{- end -}}
{{- if hasKey $seen (toString $p) -}}
{{- fail (printf "duplicate generated port %d" $p) -}}
{{- end -}}
{{- $_ := set $seen (toString $p) true -}}
{{- end -}}
{{- range $i := until (int .Values.ports.legacySlots) -}}
{{- $p := int (add (add $base 100) $i) -}}
{{- if gt $p 65535 -}}
{{- fail (printf "ports.legacySlots overflows 65535: basePort %d + 100 + slot %d = %d" $base $i $p) -}}
{{- end -}}
{{- if eq $p $health -}}
{{- fail (printf "config.server.healthPort %d collides with generated legacy port" $health) -}}
{{- end -}}
{{- if hasKey $seen (toString $p) -}}
{{- fail (printf "duplicate generated port %d" $p) -}}
{{- end -}}
{{- $_ := set $seen (toString $p) true -}}
{{- end -}}
{{- end -}}
