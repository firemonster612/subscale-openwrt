# Subscale in the layout of Headscale's Dockerfile.tailscale-HEAD.
FROM alpine:3.24
RUN apk add --no-cache ca-certificates curl ip6tables iptables iproute2 python3
COPY subscaled /usr/local/bin/tailscaled
RUN ln -s tailscaled /usr/local/bin/tailscale
