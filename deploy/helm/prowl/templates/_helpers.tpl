{{- define "prowl.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "prowl.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" -}}
{{- else if contains (include "prowl.name" .) .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "prowl.name" .) | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Selector labels: (list . "component") */}}
{{- define "prowl.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ include "prowl.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "prowl.labels" -}}
{{- $root := index . 0 -}}
{{ include "prowl.selector" . }}
app.kubernetes.io/managed-by: {{ $root.Release.Service }}
app.kubernetes.io/version: {{ $root.Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" $root.Chart.Name $root.Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Image reference: (list . "imagesKey") */}}
{{- define "prowl.image" -}}
{{- $root := index . 0 -}}
{{- $img := index $root.Values.images (index . 1) -}}
{{- $repo := $img.repository -}}
{{- if $root.Values.imageRegistry -}}
{{- $repo = printf "%s/%s" (trimSuffix "/" $root.Values.imageRegistry) $repo -}}
{{- end -}}
{{- if hasPrefix "sha256:" (toString $img.tag) -}}
{{- printf "%s@%s" $repo $img.tag -}}
{{- else -}}
{{- printf "%s:%s" $repo (toString $img.tag) -}}
{{- end -}}
{{- end -}}

{{- define "prowl.secretName" -}}
{{- default (printf "%s-secrets" (include "prowl.fullname" .)) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "prowl.sandboxNamespace" -}}
{{- default .Release.Namespace .Values.sandbox.namespace -}}
{{- end -}}

{{- define "prowl.sandboxOwner" -}}
{{- default (printf "%s.%s" .Release.Namespace .Release.Name) .Values.sandbox.owner | trunc 63 | trimSuffix "-" | trimSuffix "." -}}
{{- end -}}

{{- define "prowl.kubeSandbox" -}}
{{- if eq .Values.sandbox.backend "kubernetes" -}}true{{- end -}}
{{- end -}}

{{/* Postgres / Redis service hosts */}}
{{- define "prowl.postgresHost" -}}{{ include "prowl.fullname" . }}-postgres{{- end -}}
{{- define "prowl.redisHost" -}}{{ include "prowl.fullname" . }}-redis{{- end -}}

{{/* Env shared by the backend and workers: DB/Redis URLs and the secrets. */}}
{{- define "prowl.platformEnv" -}}
{{- $secret := include "prowl.secretName" . -}}
- name: SECRET_KEY
  valueFrom: {secretKeyRef: {name: {{ $secret }}, key: SECRET_KEY}}
{{- if .Values.postgres.enabled }}
- name: POSTGRES_PASSWORD
  valueFrom: {secretKeyRef: {name: {{ $secret }}, key: POSTGRES_PASSWORD}}
- name: DATABASE_URL
  value: {{ printf "postgresql://%s:$(POSTGRES_PASSWORD)@%s:5432/%s" .Values.postgres.user (include "prowl.postgresHost" .) .Values.postgres.database | quote }}
{{- end }}
{{- if .Values.redis.enabled }}
- name: REDIS_URL
  value: {{ printf "redis://%s:6379/0" (include "prowl.redisHost" .) | quote }}
{{- end }}
{{- if or .Values.redis.enabled .Values.coordination.backend }}
{{- /* G1: runs, approvals, steer/stop and the shared browser are coordinated
     across backend replicas and workers through Redis. */}}
- name: COORDINATION_BACKEND
  value: {{ .Values.coordination.backend | default "redis" | quote }}
{{- end }}
- name: AGENT_PROBE_RUNNER_TOKEN
  valueFrom: {secretKeyRef: {name: {{ $secret }}, key: AGENT_PROBE_RUNNER_TOKEN}}
{{- range .Values.secrets.optionalKeys }}
{{- if not (and (eq . "DATABASE_URL") $.Values.postgres.enabled) }}
{{- if not (and (eq . "REDIS_URL") $.Values.redis.enabled) }}
- name: {{ . }}
  valueFrom: {secretKeyRef: {name: {{ $secret }}, key: {{ . }}, optional: true}}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* DNS egress rule for NetworkPolicies */}}
{{- define "prowl.dnsEgress" -}}
- to:
    - namespaceSelector:
        {{- toYaml .Values.networkPolicy.dns.namespaceSelector | nindent 8 }}
      podSelector:
        {{- toYaml .Values.networkPolicy.dns.podSelector | nindent 8 }}
  ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
{{- end -}}

{{/* Peer selector for another component of this release: (list . "component") */}}
{{- define "prowl.peer" -}}
{{- $root := index . 0 -}}
- podSelector:
    matchLabels:
      {{- include "prowl.selector" . | nindent 6 }}
{{- if ne (include "prowl.sandboxNamespace" $root) $root.Release.Namespace }}
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ $root.Release.Namespace }}
{{- end }}
{{- end -}}

{{/* Peer selector for this release's sandbox Pods of a kind: (list . "worker") */}}
{{- define "prowl.sandboxPeer" -}}
{{- $root := index . 0 -}}
- podSelector:
    matchLabels:
      sandbox.prowl.io/kind: {{ index . 1 }}
      sandbox.prowl.io/owner: {{ include "prowl.sandboxOwner" $root }}
{{- if ne (include "prowl.sandboxNamespace" $root) $root.Release.Namespace }}
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ include "prowl.sandboxNamespace" $root }}
{{- end }}
{{- end -}}

{{/* Internet egress: 0.0.0.0/0 and ::/0 minus the given lists: (list . strict) */}}
{{- define "prowl.internetEgress" -}}
{{- $root := index . 0 -}}
{{- $strict := index . 1 -}}
{{- $np := $root.Values.networkPolicy -}}
{{- $v4 := concat $np.clusterCIDRs $np.metadataCIDRs -}}
{{- if $strict }}{{- $v4 = concat $v4 $np.privateCIDRs $np.privateCIDRsV6 }}{{- end -}}
{{- $except4 := list -}}
{{- $except6 := list -}}
{{- range $v4 }}{{- if contains ":" . }}{{- $except6 = append $except6 . }}{{- else }}{{- $except4 = append $except4 . }}{{- end }}{{- end }}
- to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
          {{- toYaml (uniq $except4) | nindent 10 }}
    - ipBlock:
        cidr: ::/0
        {{- with uniq $except6 }}
        except:
          {{- toYaml . | nindent 10 }}
        {{- end }}
{{- end -}}

{{- define "prowl.platformEnabled" -}}
{{- $on := .Values.backend.enabled -}}
{{- range $name, $w := .Values.workers }}{{- if $w.enabled }}{{- $on = true }}{{- end }}{{- end -}}
{{- if $on }}true{{- end -}}
{{- end -}}
