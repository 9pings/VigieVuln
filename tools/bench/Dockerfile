# The one image every bench process runs in: Node (VigieVuln, the egress proxy), Python (bounded archive extraction)
# and tar. It holds no project code and no scanner: the checkout and the pinned reference executables are mounted
# read-only when a container starts.
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates unzip \
 && rm -rf /var/lib/apt/lists/*
# Defense in depth if an entry point is used without the orchestrator's explicit --user.
RUN find /usr -xdev -type f -perm /6000 -exec chmod a-s {} +
USER 65534:65534
