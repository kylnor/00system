FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates python3 curl less jq \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/00system-lab /work && chmod 0755 /opt/00system-lab /work
COPY identity.js /opt/00system-lab/identity.js
COPY scanner.js /opt/00system-lab/scanner.js
COPY extract.py /opt/00system-lab/extract.py
RUN chmod 0644 /opt/00system-lab/identity.js && chmod 0755 /opt/00system-lab/scanner.js /opt/00system-lab/extract.py

WORKDIR /work
CMD ["bash"]
