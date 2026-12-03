# Mensageiro Seguro com Docker — Rede Cerrado Saúde

Protótipo de mensageiro interno com cifragem de ponta a ponta (E2EE), assinatura digital e autenticação mútua (mTLS) baseado em infraestrutura de chaves públicas (PKI) própria, desenvolvido para a disciplina de **Criptografia Aplicada** (PUC Goiás — Escola Politécnica).

## Arquitetura do Sistema

O ambiente é composto por quatro contêineres isolados na rede interna `mensageiro`:

* **`ac`:** Autoridade Certificadora própria com AC Raiz (ECDSA P-384, fora de uso rotineiro) e AC Intermediária (ECDSA P-256, `pathlen:0`), responsável por validar CSRs, emitir certificados e manter a Lista de Certificados Revogados (LCR).
* **`proxy` (`mensageiro.lab:8443`):** Único ponto de entrada publicado no hospedeiro. Termina conexões em **TLS 1.3**, exige certificado de cliente validado pela cadeia e pela LCR (`mTLS`), e repassa a identidade autenticada via cabeçalhos HTTP internos ao servidor.
* **`servidor`:** API FastAPI isolada na rede interna (`expose: 8000`). Publica o diretório de chaves públicas e armazena apenas envelopes cifrados, sem possuir nenhuma chave capaz de decifrar mensagens.
* **`cliente`:** Ferramenta CLI (`mensageiro.py`) utilizada por Alice, Bruno e Eva para gerar chaves locais protegidas em repouso (`scrypt` + `AES-256-GCM`), validar contatos (TOFU), cifrar, assinar, verificar e decifrar mensagens.

## Como Subir e Testar

1. Crie o arquivo `.env` na raiz do projeto (não versionado no Git) com `MATRICULA`, `SENHA_AC_RAIZ` e `SENHA_AC_INTER`.
2. Suba os serviços a partir de um estado limpo: `docker compose up -d --build` e confira com `docker compose ps`.
3. Execute a suíte automatizada completa: `./testar.sh`.
4. Comandos manuais da CLI:
   * Registrar: `docker compose exec cliente python mensageiro.py -s "SenhaAlice123" registrar alice`
   * Enviar: `docker compose exec cliente python mensageiro.py -u alice -s "SenhaAlice123" enviar bruno "Laudo: normal"`
   * Receber: `docker compose exec cliente python mensageiro.py -u bruno -s "SenhaBruno123" receber`
   * Simular ataques: `docker compose exec cliente python mensageiro.py atacar todos`

## Justificativas das Decisões Criptográficas (Etapa 5)

1. **Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens?**
   O uso de um novo par efêmero X25519 a cada envio garante **sigilo futuro por mensagem** (*forward secrecy*): mesmo que a chave efêmera de uma mensagem específica seja comprometida, ela não permite derivar as chaves simétricas de mensagens anteriores nem posteriores.

2. **Por que o cabeçalho entra como AAD, e não é cifrado?**
   O servidor atua como intermediário de entrega e precisa ler campos de roteamento (`de` e `para`) para validar a identidade mTLS e encaminhar o envelope sem possuir chaves de decifragem. Ao incluir o cabeçalho serializado como **Dados Associados Autenticados (AAD)** no AES-256-GCM, qualquer alteração em remetente, destinatário, timestamp ou chave efêmera invalida a tag de autenticação e faz a decifragem falhar.

3. **Por que se assina o texto cifrado (`cabecalho || nonce || cifrado`), e não o texto claro?**
   Seguir a composição *Encrypt-then-Sign* permite que o destinatário valide a assinatura Ed25519 **antes** de realizar qualquer operação de decifragem, descartando imediatamente envelopes forjados sem desperdiçar processamento e evitando ataques baseados em oráculos de erro de decifragem.

4. **Por que o remetente e o destinatário entram no `info` da HKDF?**
   Incluir `mensageiro-v1|<remetente>|<destinatario>` no parâmetro `info` da **HKDF-SHA256** realiza vinculação criptográfica de contexto, garantindo que a chave simétrica derivada esteja amarrada àquela direção específica de comunicação e impedindo ataques de reflexão.

## Limitação Conhecida (Exposição de Metadados)

Embora o conteúdo das mensagens seja totalmente ilegível para o proxy, para o servidor e para o provedor de nuvem, **os metadados da comunicação** — quem envia mensagens para quem (`de` e `para`), horários de envio e tamanho aproximado dos envelopes — permanecem visíveis ao servidor para possibilitar o roteamento e o controle de acesso. Ocultar metadados exigiria técnicas adicionais (como redes de roteamento cebola ou mixnets), fora do escopo deste protótipo.
