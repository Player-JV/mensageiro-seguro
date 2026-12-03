#!/usr/bin/env bash
set -euo pipefail

rm -rf /dados_ac/raiz
mkdir -p /dados_ac/raiz/{certs,crl,newcerts,private}
chmod 700 /dados_ac/raiz/private
touch /dados_ac/raiz/index.txt
echo 1000 > /dados_ac/raiz/serial
echo 1000 > /dados_ac/raiz/crlnumber

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 \
  -aes-256-cbc -pass env:SENHA_AC_RAIZ \
  -out /dados_ac/raiz/private/raiz.key
chmod 600 /dados_ac/raiz/private/raiz.key

openssl req -config /ac/openssl/raiz.cnf \
  -key /dados_ac/raiz/private/raiz.key -passin env:SENHA_AC_RAIZ \
  -new -x509 -days 3650 -extensions v3_ca \
  -subj "/CN=AC Raiz Mensageiro ${MATRICULA}" \
  -out /dados_ac/raiz/raiz.pem

openssl ca -config /ac/openssl/raiz.cnf -gencrl \
  -passin env:SENHA_AC_RAIZ \
  -out /dados_ac/raiz/crl/lcr_raiz.pem

cp /dados_ac/raiz/raiz.pem /certs_publicos/raiz.pem
echo "AC Raiz criada com sucesso (CN=AC Raiz Mensageiro ${MATRICULA})."
