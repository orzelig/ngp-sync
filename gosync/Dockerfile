# Builds brave/go-sync at GO_SYNC_REF with the ngp patches applied, in order:
# 0001 JWT auth, 0002 account deletion (admin endpoint on :8296, ADR 0008),
# 0003 the sync data lock (sealed rows, keys from identity's vault; ADR 0010, ADR 0012).
#
# The build stage runs on the building machine's platform and cross-compiles
# for the target's, so the VM's image is built on a Mac with
#   docker buildx build --platform linux/amd64 -t ngp-sync-gosync:0003 --load gosync
# and loaded on the VM, never built there (docs/runbooks/key-vault.md).
FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/golang:1.27 AS builder
# The tested commit; .env.example pins the same one.
ARG GO_SYNC_REF=31ad41afd4d33e3fd7434b4cc54c17c2f2f6f9c0
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
RUN git clone https://github.com/brave/go-sync.git . \
 && git checkout --detach "${GO_SYNC_REF}"
COPY 0001-ngp-jwt-auth.patch /tmp/0001-ngp-jwt-auth.patch
RUN git apply --index /tmp/0001-ngp-jwt-auth.patch
COPY 0002-ngp-account-delete.patch /tmp/0002-ngp-account-delete.patch
RUN git apply --index /tmp/0002-ngp-account-delete.patch
COPY 0003-ngp-seal.patch /tmp/0003-ngp-seal.patch
RUN git apply --index /tmp/0003-ngp-seal.patch
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -o main .

FROM alpine:3.24
RUN apk add --update ca-certificates
COPY --from=builder /src/main main
EXPOSE 8295
CMD ["./main"]
