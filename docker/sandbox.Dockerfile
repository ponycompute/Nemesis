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
        curl \
        dnsutils \
        iputils-ping \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Non-root by default (Kali already has an "operator" group, so avoid that name).
RUN useradd -m -s /bin/bash nemesis
USER nemesis
WORKDIR /home/nemesis

# Keep the container alive so `docker exec` can drive it during an engagement.
CMD ["sleep", "infinity"]
