#!/usr/bin/env bash
set -euo pipefail

rm -rf /dados_ac/inter
mkdir -p /dados_ac/inter/{certs,crl,newcerts,private}
chmod 700 /dados_ac/inter/private
touch /dados_ac/inter/index.txt
echo 1000 > /dados_ac/inter/serial
echo 1000 > /dados_ac/inter/crlnumber

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -aes-256-cbc -pass env:SENHA_AC_INTER \
  -out /dados_ac/inter/private/intermediaria.key
chmod 600 /dados_ac/inter/private/intermediaria.key

openssl req -config /ac/openssl/intermediaria.cnf \
  -new -key /dados_ac/inter/private/intermediaria.key -passin env:SENHA_AC_INTER \
  -subj "/CN=AC Intermediaria Mensageiro" \
  -out /dados_ac/inter/intermediaria.csr

openssl ca -batch -config /ac/openssl/raiz.cnf \
  -extensions v3_intermediate_ca -days 1825 -notext \
  -passin env:SENHA_AC_RAIZ \
  -in /dados_ac/inter/intermediaria.csr \
  -out /dados_ac/inter/intermediaria.pem

cp /dados_ac/inter/intermediaria.pem /certs_publicos/intermediaria.pem
cat /dados_ac/inter/intermediaria.pem /dados_ac/raiz/raiz.pem > /certs_publicos/cadeia_ac.pem

/ac/scripts/gerar_lcr.sh
echo "AC Intermediaria criada. Chave da AC Raiz nao sera mais usada."
