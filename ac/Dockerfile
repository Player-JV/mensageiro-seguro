FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /ac
COPY openssl /ac/openssl
COPY scripts /ac/scripts
RUN chmod +x /ac/scripts/*.sh

CMD ["bash", "-c", "while true; do for f in /troca_csr/*.csr; do [ -e \"$f\" ] || continue; base=$(basename \"$f\" .csr); if /ac/scripts/emitir.sh usuario \"$f\" \"/troca_csr/${base}.pem\" >/dev/null 2>&1; then :; else touch \"/troca_csr/${base}.erro\"; fi; rm -f \"$f\"; done; for r in /troca_csr/revogar_*.req; do [ -e \"$r\" ] || continue; serial=$(cat \"$r\"); /ac/scripts/revogar.sh \"$serial\" >/dev/null 2>&1 || true; rm -f \"$r\"; done; sleep 0.3; done"]
