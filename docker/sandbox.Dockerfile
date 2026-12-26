# Disposable execution sandbox for Nemesis.
#
# All agent tooling runs inside this container, never on the operator's host.
# It is based on Kali's rolling image so standard testing utilities are
# available; extend the apt list for your engagement's toolset.
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        whatweb \
        sslscan \
        nikto \
        ffuf \
        dirb \
        curl \
        sqlmap \
        python3 \
        jq \
        dnsutils \
        iputils-ping \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# The catalog's dir_enum tool reads this wordlist.
RUN test -s /usr/share/dirb/wordlists/common.txt

# Kali starts nmap in privileged mode, which needs raw sockets that the sandbox
# does not have. This wrapper comes first in PATH and selects TCP connect scans.
RUN printf '#!/bin/sh\nexec /usr/lib/nmap/nmap --unprivileged "$@"\n' > /usr/local/bin/nmap \
    && chmod 755 /usr/local/bin/nmap

# Non-root by default (Kali already has an "operator" group, so avoid that name).
RUN useradd -m -s /bin/bash nemesis
USER nemesis
WORKDIR /home/nemesis

# Keep the container alive so `docker exec` can drive it during an engagement.
CMD ["sleep", "infinity"]
