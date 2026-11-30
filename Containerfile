# rookery-agent as a container (the Portainer model: everything runs as a
# container). Deploy with packaging/rookery-agent.container, which bind-mounts
# the host bits the agent needs to reach every scope.

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.25 AS build
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.agentVersion=$VERSION" -o /rookery-agent .

# Not FROM scratch: the agent shells out to systemctl/journalctl against the
# host's systemd (via mounted /run/systemd + /run/dbus) and drops privileges
# via setuid/setgid to reach each user's rootless session.
FROM registry.fedoraproject.org/fedora-minimal:42
RUN microdnf -y --setopt=install_weak_deps=0 install systemd && microdnf clean all
COPY --from=build /rookery-agent /usr/local/bin/rookery-agent

# Safe loopback default; override with TLS (--tls-cert/--tls-key) or a private
# WireGuard/Tailscale address + ROOKERY_AGENT_ALLOW_INSECURE_HTTP=true.
ENV ROOKERY_AGENT_LISTEN=127.0.0.1:7666
EXPOSE 7666
ENTRYPOINT ["/usr/local/bin/rookery-agent"]
