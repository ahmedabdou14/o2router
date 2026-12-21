# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Chart checks, built from the repository root by the bake "chart-test" target.

FROM ghcr.io/yannh/kubeconform:v0.8.0@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e AS kubeconform
FROM helmunittest/helm-unittest:4.3.2-1.3.0@sha256:417b0cd795f7448a0489d4434997b032074a8c89268abc35f37a334621dd224e AS helm-unittest
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

# Network stays on: kubeconform reads commit-pinned schemas and trivy fetches its misconfig checks bundle.
FROM alpine/helm:4.3.3@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba AS test
ARG TARGETARCH
COPY --from=kubeconform /kubeconform /usr/local/bin/kubeconform
COPY --from=helm-unittest /usr/local/share/helm/plugins/unittest/untt-linux-${TARGETARCH} /usr/local/bin/helm-unittest
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /repo
COPY LICENSE .
COPY charts charts
RUN ["sh", "charts/check.sh"]
