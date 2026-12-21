{{- define "o2router.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "o2router.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Names of the per-component objects; suffixes stay within 63 characters. */}}
{{- define "o2router.gateway.fullname" -}}{{ include "o2router.fullname" . | trunc 55 | trimSuffix "-" }}{{- end -}}
{{- define "o2router.admin.fullname" -}}{{ printf "%s-admin" (include "o2router.fullname" . | trunc 57 | trimSuffix "-") }}{{- end -}}
{{- define "o2router.test.fullname" -}}{{ printf "%s-test-livez" (include "o2router.fullname" . | trunc 52 | trimSuffix "-") }}{{- end -}}
{{- define "o2router.dashboard.fullname" -}}{{ printf "%s-dashboard" (include "o2router.fullname" . | trunc 53 | trimSuffix "-") }}{{- end -}}

{{- define "o2router.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/name: {{ include "o2router.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* Selector labels for one component: pass (dict "ctx" $ "component" "gateway"). */}}
{{- define "o2router.selectorLabels" -}}
app.kubernetes.io/name: {{ include "o2router.name" .ctx | quote }}
app.kubernetes.io/instance: {{ .ctx.Release.Name | quote }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}

{{/* Typed scalar renderers so --skip-schema-validation cannot splice extra YAML keys. */}}
{{- define "o2router.int" -}}
{{- if not (or (kindIs "int" .) (kindIs "int64" .) (kindIs "float64" .)) -}}
{{- fail (printf "expected integer value, got %T" .) -}}
{{- end -}}
{{- if ne (float64 (int64 .)) (float64 .) -}}
{{- fail (printf "expected whole integer value, got %v" .) -}}
{{- end -}}
{{- int64 . -}}
{{- end -}}

{{- define "o2router.bool" -}}
{{- if not (kindIs "bool" .) -}}
{{- fail (printf "expected boolean value, got %T" .) -}}
{{- end -}}
{{- . -}}
{{- end -}}

{{- define "o2router.intOrString" -}}
{{- if or (kindIs "int" .) (kindIs "int64" .) (kindIs "float64" .) -}}
{{- include "o2router.int" . -}}
{{- else -}}
{{- toString . | quote -}}
{{- end -}}
{{- end -}}

{{- define "o2router.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "o2router.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Image reference: pass (dict "image" .Values.x.image "ctx" $). */}}
{{- define "o2router.image" -}}
{{- if .image.digest -}}
{{- printf "%s@%s" .image.repository .image.digest -}}
{{- else -}}
{{- printf "%s:%s" .image.repository (default .ctx.Chart.AppVersion .image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "o2router.adminEnabled" -}}
{{- if or .Values.gateway.adminApi.enabled .Values.dashboard.enabled -}}true{{- end -}}
{{- end -}}

{{/* True when more than one gateway replica can run at once. */}}
{{- define "o2router.gateway.multiReplica" -}}
{{- if or .Values.gateway.autoscaling.enabled (gt (int64 (include "o2router.int" .Values.gateway.replicaCount)) 1) -}}true{{- end -}}
{{- end -}}

{{- define "o2router.gateway.configMapName" -}}
{{- default (include "o2router.gateway.fullname" .) .Values.gateway.existingConfigMap.name -}}
{{- end -}}

{{- define "o2router.gateway.mountConfigJson" -}}
{{- if .Values.gateway.existingConfigMap.name -}}
{{- if .Values.gateway.existingConfigMap.configJson -}}true{{- end -}}
{{- else if .Values.gateway.configJson -}}true{{- end -}}
{{- end -}}

{{/*
o2router.yaml as rendered. With the admin listener on, the admin Service and the
NetworkPolicy depend on admin_api listening on 0.0.0.0 at adminApi.port, so the
chart sets those keys and refuses values in o2routerYaml that contradict them.
*/}}
{{- define "o2router.gateway.o2routerYaml" -}}
{{- $cfg := deepCopy (.Values.gateway.o2routerYaml | default dict) -}}
{{- if include "o2router.adminEnabled" . -}}
{{- $listen := printf "0.0.0.0:%s" (include "o2router.int" .Values.gateway.adminApi.port) -}}
{{- $admin := get $cfg "admin_api" | default dict -}}
{{- if and (hasKey $admin "enabled") (ne (toString $admin.enabled) "true") -}}
{{- fail "gateway.o2routerYaml.admin_api.enabled must be true while gateway.adminApi.enabled or dashboard.enabled is set" -}}
{{- end -}}
{{- if and (hasKey $admin "allow_non_loopback") (ne (toString $admin.allow_non_loopback) "true") -}}
{{- fail "gateway.o2routerYaml.admin_api.allow_non_loopback must be true while gateway.adminApi.enabled or dashboard.enabled is set" -}}
{{- end -}}
{{- if and (hasKey $admin "listen") (ne (toString $admin.listen) $listen) -}}
{{- fail (printf "gateway.o2routerYaml.admin_api.listen must be %s (set the port with gateway.adminApi.port)" $listen) -}}
{{- end -}}
{{- $_ := set $cfg "admin_api" (merge (dict "enabled" true "listen" $listen "allow_non_loopback" true) $admin) -}}
{{- end -}}
{{- if $cfg -}}{{ toYaml $cfg }}{{- else -}}{}{{- end -}}
{{- end -}}

{{/* The chart's default admin URL: the in-cluster admin Service over plain HTTP. */}}
{{- define "o2router.dashboard.defaultApiUrl" -}}
{{- printf "http://%s:%s" (include "o2router.admin.fullname" .) (include "o2router.int" .Values.gateway.adminApi.port) -}}
{{- end -}}

{{/*
o2router-ui.yaml as rendered. An explicit dashboard.apiUrl (passed as
O2ROUTER_API_URL) or o2routerUiYaml.api_url is the operator's own. Otherwise the
chart points api_url at the in-cluster admin Service, which is plain HTTP on a
non-loopback host, so the dashboard needs allow_insecure_upstream for it.
*/}}
{{- define "o2router.dashboard.o2routerUiYaml" -}}
{{- $cfg := deepCopy (.Values.dashboard.o2routerUiYaml | default dict) -}}
{{- if not (or .Values.dashboard.apiUrl (get $cfg "api_url")) -}}
{{- if and (hasKey $cfg "allow_insecure_upstream") (ne (toString $cfg.allow_insecure_upstream) "true") -}}
{{- fail "dashboard.o2routerUiYaml.allow_insecure_upstream cannot be false with the default http:// admin URL: set dashboard.apiUrl or o2routerUiYaml.api_url to an https:// URL" -}}
{{- end -}}
{{- $_ := set $cfg "api_url" (include "o2router.dashboard.defaultApiUrl" .) -}}
{{- $_ := set $cfg "allow_insecure_upstream" true -}}
{{- end -}}
{{ toYaml $cfg }}
{{- end -}}

{{/* Fails when dashboard.apiUrl and o2routerUiYaml.api_url disagree. */}}
{{- define "o2router.dashboard.checkApiUrl" -}}
{{- $fileUrl := toString (get (.Values.dashboard.o2routerUiYaml | default dict) "api_url" | default "") -}}
{{- if and .Values.dashboard.apiUrl $fileUrl (ne (trimSuffix "/" .Values.dashboard.apiUrl) (trimSuffix "/" $fileUrl)) -}}
{{- fail "dashboard.apiUrl and dashboard.o2routerUiYaml.api_url disagree: set one of them, or the same URL in both" -}}
{{- end -}}
{{- end -}}

{{/* Preferred spreading across nodes: pass (dict "ctx" $ "component" "gateway"). */}}
{{- define "o2router.defaultAntiAffinity" -}}
podAntiAffinity:
  preferredDuringSchedulingIgnoredDuringExecution:
    - weight: 100
      podAffinityTerm:
        topologyKey: kubernetes.io/hostname
        labelSelector:
          matchLabels:
            {{- include "o2router.selectorLabels" . | nindent 12 }}
{{- end -}}

{{/* DNS egress. Some clusters run CoreDNS on 5353 behind the kube-dns Service, and the policy sees the pod port. */}}
{{- define "o2router.dnsEgress" -}}
- ports:
    - port: 53
      protocol: UDP
    - port: 53
      protocol: TCP
    - port: 5353
      protocol: UDP
    - port: 5353
      protocol: TCP
{{- end -}}

{{/* Ingress for one Service: pass (dict "ctx" $ "ingress" ... "name" ... "component" ...). */}}
{{- define "o2router.ingress" -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ .name | quote }}
  labels:
    {{- include "o2router.labels" .ctx | nindent 4 }}
    app.kubernetes.io/component: {{ .component | quote }}
  {{- with .ingress.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  {{- with .ingress.className }}
  ingressClassName: {{ . | quote }}
  {{- end }}
  {{- with .ingress.tls }}
  tls:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  rules:
    {{- range .ingress.hosts }}
    - host: {{ .host | quote }}
      http:
        paths:
          {{- range .paths }}
          - path: {{ .path | quote }}
            pathType: {{ .pathType | quote }}
            backend:
              service:
                name: {{ $.name | quote }}
                port:
                  name: http
          {{- end }}
    {{- end }}
{{- end -}}
