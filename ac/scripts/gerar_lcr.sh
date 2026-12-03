#!/usr/bin/env bash
set -euo pipefail

openssl ca -config /ac/openssl/intermediaria.cnf -gencrl \
  -passin env:SENHA_AC_INTER \
  -out /dados_ac/inter/crl/lcr_inter.pem

cat /dados_ac/inter/crl/lcr_inter.pem /dados_ac/raiz/crl/lcr_raiz.pem > /certs_publicos/lcr.pem
echo "LCR atualizada em /certs_publicos/lcr.pem."
