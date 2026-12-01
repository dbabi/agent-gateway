# agent-gateway: one static binary, as a non-root user, with CA roots for the vendors' TLS. That image is the default
# target, the last stage; the vendors' stand-in for tests has a stage of its own (docker build --target fake-upstream).
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /agent-gateway ./cmd/agent-gateway && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /fake-upstream ./cmd/fake-upstream && \
    mkdir -p /out/run/agent-gateway /out/var/lib/agent-gateway && chmod 0750 /out/run/agent-gateway && chmod 0700 /out/var/lib/agent-gateway

# the stand-in alone, as the gateway's user, so it can log into the gateway's audit volume (scripts/docker-quickstart.sh)
FROM scratch AS fake-upstream
COPY --from=build /fake-upstream /usr/local/bin/
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/fake-upstream"]

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /agent-gateway /usr/local/bin/
# a named volume mounted on these dirs starts with this owner and mode: sockets for the agent's group, the audit log
# for the gateway alone
COPY --from=build --chown=10001:10001 /out/ /
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/agent-gateway"]
