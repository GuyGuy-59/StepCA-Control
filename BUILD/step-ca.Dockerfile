# step-ca with ML-DSA (FIPS 204) support.
#
# No released step-ca (latest: 0.30.2) can sign ML-DSA certificates yet: support is
# merged on `master` and needs Go >= 1.27. This image builds step-ca and the `step`
# CLI from pinned refs and drops them into the official image (same entrypoint,
# user and layout), so it is a drop-in replacement for `smallstep/step-ca`.
#
# To use the stock image instead, see the commented `image:` line in
# docker-compose.yml, and set PQC_ENABLED=false in .env.

ARG GO_VERSION=1.27
ARG BASE_IMAGE=smallstep/step-ca:0.30.2

FROM golang:${GO_VERSION} AS build
# Pinned: change deliberately, then re-run the tests (see README, "Tests").
ARG STEP_CA_REF=0626075      # smallstep/certificates master, 2026-12-02 (ML-DSA merged)
ARG STEP_CLI_REF=v0.31.0     # smallstep/cli, first release with `--kty ML-DSA-*`
ENV CGO_ENABLED=0
WORKDIR /src
RUN git clone https://github.com/smallstep/certificates.git ca \
 && git -C ca checkout "${STEP_CA_REF}" \
 && git clone https://github.com/smallstep/cli.git cli \
 && git -C cli checkout "${STEP_CLI_REF}" \
 && (cd ca  && go build -trimpath -o /out/step-ca ./cmd/step-ca) \
 && (cd cli && go build -trimpath -o /out/step    ./cmd/step)

FROM ${BASE_IMAGE}
COPY --from=build /out/step-ca /usr/local/bin/step-ca
COPY --from=build /out/step    /usr/local/bin/step
