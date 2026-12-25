# Egress firewall for the Nemesis sandbox.
#
# This container owns the network namespace that the sandbox joins, so the
# sandbox's traffic is filtered by rules it has no privilege to change. It denies
# everything until Nemesis opens the addresses of one in-scope command.
FROM alpine:3.22

RUN apk add --no-cache nftables
COPY docker/egress-deny.nft /etc/nemesis/deny.nft

CMD ["sh", "-c", "nft -f /etc/nemesis/deny.nft && exec sleep infinity"]
