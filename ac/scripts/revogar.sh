#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Uso: revogar.sh <serial_hex_ou_caminho_cert>"
  exit 1
fi

ALVO="$1"
if [ -f "$ALVO" ]; then
  SERIAL=$(openssl x509 -in "$ALVO" -noout -serial | cut -d= -f2)
else
  SERIAL=$(echo "$ALVO" | tr '[:lower:]' '[:upper:]')
fi

CERT_ARQ="/dados_ac/inter/newcerts/${SERIAL}.pem"
if [ ! -f "$CERT_ARQ" ]; then
  echo "ERRO: certificado com serial $SERIAL nao encontrado na base da AC."
  exit 1
fi

openssl ca -config /ac/openssl/intermediaria.cnf \
  -revoke "$CERT_ARQ" -passin env:SENHA_AC_INTER

/ac/scripts/gerar_lcr.sh
echo "Certificado serial $SERIAL revogado com sucesso."
