#!/usr/bin/env bash
set -uo pipefail

APROVADOS=0
TOTAL=0

registrar_resultado() {
  local codigo="$1"
  local descricao="$2"
  TOTAL=$((TOTAL + 1))
  if [ "$codigo" -eq 0 ]; then
    APROVADOS=$((APROVADOS + 1))
    echo "[OK]     $descricao"
  else
    echo "[FALHOU] $descricao"
  fi
}

echo "=== Iniciando suite automatizada do Mensageiro Seguro ==="

# 0. Testes unitarios em cripto.py
docker compose exec -T cliente pytest -q >/dev/null 2>&1
registrar_resultado $? "Testes unitarios de cripto.py (pytest)"

# 1. Limpar dados antigos de usuarios e servidor
docker compose exec -T servidor rm -rf /dados/chaves.json /dados/mensagens.json >/dev/null 2>&1
docker compose exec -T cliente sh -c "rm -rf /dados/alice/* /dados/bruno/* /dados/eva/* /troca_csr/*" >/dev/null 2>&1
registrar_resultado $? "Limpeza de estado anterior dos volumes"

# 2. Recriar AC Raiz, AC Intermediaria e certificado do servidor
docker compose exec -T ac bash -c '
  rm -rf /dados_proxy/* /certs_publicos/*
  /ac/scripts/criar_raiz.sh >/dev/null
  /ac/scripts/criar_intermediaria.sh >/dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out /dados_proxy/servidor.key
  chmod 600 /dados_proxy/servidor.key
  openssl req -new -key /dados_proxy/servidor.key -subj "/CN=mensageiro.lab" -out /tmp/servidor.csr
  /ac/scripts/emitir.sh servidor /tmp/servidor.csr /dados_proxy/servidor.pem >/dev/null
  cat /dados_proxy/servidor.pem /certs_publicos/intermediaria.pem > /dados_proxy/servidor_cadeia.pem
  rm -f /tmp/servidor.csr
' >/dev/null 2>&1
registrar_resultado $? "Criacao da AC Raiz, AC Intermediaria e certificado do servidor"

docker compose exec -T proxy nginx -s reload >/dev/null 2>&1
sleep 0.5

# 3. Verificar cadeia de certificados com OpenSSL
docker compose exec -T ac openssl verify -CAfile /certs_publicos/raiz.pem -untrusted /certs_publicos/intermediaria.pem /dados_proxy/servidor.pem >/dev/null 2>&1
registrar_resultado $? "Validacao da cadeia X.509 do servidor (openssl verify)"

# 4. Registrar Alice, Bruno e Eva
docker compose exec -T cliente python mensageiro.py -s "SenhaAlice123" registrar alice >/dev/null 2>&1
registrar_resultado $? "Registro e publicacao de chaves de Alice"

docker compose exec -T cliente python mensageiro.py -s "SenhaBruno123" registrar bruno >/dev/null 2>&1
registrar_resultado $? "Registro e publicacao de chaves de Bruno"

docker compose exec -T cliente python mensageiro.py -s "SenhaEva123" registrar eva >/dev/null 2>&1
registrar_resultado $? "Registro e publicacao de chaves de Eva"

# 5. Troca de mensagens nos dois sentidos (Alice -> Bruno e Bruno -> Alice)
docker compose exec -T cliente python mensageiro.py -u alice -s "SenhaAlice123" enviar bruno "Laudo 101: Hemograma normal" >/dev/null 2>&1
registrar_resultado $? "Envio cifrado E2EE de Alice para Bruno"

SAIDA_BRUNO=$(docker compose exec -T cliente python mensageiro.py -u bruno -s "SenhaBruno123" receber 2>/dev/null)
echo "$SAIDA_BRUNO" | grep -q "Laudo 101: Hemograma normal"
registrar_resultado $? "Recebimento e decifragem por Bruno"

docker compose exec -T cliente python mensageiro.py -u bruno -s "SenhaBruno123" enviar alice "Recebido, doutora Alice!" >/dev/null 2>&1
registrar_resultado $? "Resposta cifrada E2EE de Bruno para Alice"

SAIDA_ALICE=$(docker compose exec -T cliente python mensageiro.py -u alice -s "SenhaAlice123" receber 2>/dev/null)
echo "$SAIDA_ALICE" | grep -q "Recebido, doutora Alice!"
registrar_resultado $? "Recebimento e decifragem por Alice"

# 6. Executar todos os 10 cenarios de ataque da Etapa 7
for CENARIO in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave revogado; do
  docker compose exec -T cliente python mensageiro.py atacar "$CENARIO" >/dev/null 2>&1
  registrar_resultado $? "Bloqueio do ataque: $CENARIO"
done

echo "========================================================="
echo "Resumo: $APROVADOS / $TOTAL testes aprovados."
if [ "$APROVADOS" -eq "$TOTAL" ]; then
  exit 0
else
  exit 1
fi
