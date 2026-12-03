#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "Uso: emitir.sh <servidor|usuario> <caminho_csr> <caminho_cert_saida>"
  exit 1
fi

TIPO="$1"
CSR="$2"
SAIDA="$3"

if [ ! -f "$CSR" ]; then
  echo "ERRO: CSR nao encontrado em $CSR"
  exit 1
fi

if ! openssl req -in "$CSR" -noout -verify >/dev/null 2>&1; then
  echo "RECUSADO: assinatura do CSR invalida (falha na prova de posse)."
  exit 1
fi

if openssl req -in "$CSR" -noout -text | grep -Eqi "CA:\s*TRUE"; then
  echo "RECUSADO: CSR nao pode solicitar extensao CA:TRUE."
  exit 1
fi

EXT_TMP=$(mktemp)
trap 'rm -f "$EXT_TMP"' EXIT

if [ "$TIPO" = "servidor" ]; then
  DIAS=90
  cat << 'EXTEOF' > "$EXT_TMP"
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:mensageiro.lab
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXTEOF
elif [ "$TIPO" = "usuario" ]; then
  DIAS=365
  CN=$(openssl req -in "$CSR" -noout -subject -nameopt multiline | awk -F'= ' '/commonName/ {print $2}')
  if [ -z "$CN" ]; then
    echo "RECUSADO: CSR de usuario sem commonName."
    exit 1
  fi
  cat << EXTEOF > "$EXT_TMP"
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = email:${CN}@cerradosaude.lab
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXTEOF
else
  echo "ERRO: tipo invalido ($TIPO). Use 'servidor' ou 'usuario'."
  exit 1
fi

openssl ca -batch -config /ac/openssl/intermediaria.cnf \
  -extfile "$EXT_TMP" -days "$DIAS" -notext \
  -passin env:SENHA_AC_INTER \
  -in "$CSR" -out "$SAIDA"

echo "Certificado ($TIPO) emitido com sucesso em$SAIDA."
