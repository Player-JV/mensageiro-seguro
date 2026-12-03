#!/usr/bin/env python3
import argparse
import base64
import getpass
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cripto import (
    BASE_DADOS,
    CERTS_PUBLICOS,
    ErroChaveAlterada,
    ErroCredenciais,
    ErroVerificacaoEnvelope,
    abrir_envelope,
    carregar_chaves_cifradas,
    criar_envelope,
    criar_pacote_publico,
    gerar_chaves_usuario,
    gerar_csr_usuario,
    ler_mensagens_locais_cifradas,
    registrar_log,
    salvar_chaves_cifradas,
    salvar_mensagem_local_cifrada,
    verificar_ou_fixar_chave,
    verificar_pacote_publico,
)

URL_SERVIDOR = "https://mensageiro.lab:8443"
TROCA_CSR = Path("/troca_csr")
DADOS_SERVIDOR = Path("/dados_servidor")
RAIZ_PEM = str(CERTS_PUBLICOS / "raiz.pem")

CENARIOS_ATAQUE = [
    "sem-certificado",
    "ac-falsa",
    "publicar-como-bruno",
    "ler-servidor",
    "adulterar",
    "redirecionar",
    "repetir",
    "falsificar",
    "trocar-chave",
    "revogado",
]


def obter_senha(senha_arg: str | None, confirmar: bool = False) -> str:
    if senha_arg:
        return senha_arg
    senha = getpass.getpass("Senha: ")
    if confirmar:
        senha2 = getpass.getpass("Confirme a senha: ")
        if senha != senha2:
            print("Erro: as senhas nao coincidem.", file=sys.stderr)
            sys.exit(1)
    return senha


def requisicao_mtls(usuario: str, senha: str, metodo: str, rota: str, **kwargs) -> requests.Response:
    chaves = carregar_chaves_cifradas(usuario, senha)
    cert_path = BASE_DADOS / usuario / "cert.pem"
    if not cert_path.exists():
        raise ErroCredenciais("Credenciais invalidas ou perfil indisponivel.")

    key_pem = chaves["tls"].private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    tmp = tempfile.NamedTemporaryFile(delete=False)
    try:
        os.chmod(tmp.name, 0o600)
        tmp.write(key_pem)
        tmp.close()
        return requests.request(
            metodo,
            f"{URL_SERVIDOR}{rota}",
            cert=(str(cert_path), tmp.name),
            verify=RAIZ_PEM,
            timeout=10,
            **kwargs,
        )
    finally:
        if os.path.exists(tmp.name):
            with open(tmp.name, "wb") as f:
                f.write(b"\x00" * len(key_pem))
            os.remove(tmp.name)


def cmd_registrar(args: argparse.Namespace) -> None:
    usuario = args.usuario.strip().lower()
    senha = obter_senha(args.senha, confirmar=(args.senha is None))

    chaves = gerar_chaves_usuario()
    csr_bytes = gerar_csr_usuario(usuario, chaves["tls"])

    csr_tmp = TROCA_CSR / f"{usuario}.csr.tmp"
    csr_final = TROCA_CSR / f"{usuario}.csr"
    cert_saida = TROCA_CSR / f"{usuario}.pem"
    erro_saida = TROCA_CSR / f"{usuario}.erro"

    cert_saida.unlink(missing_ok=True)
    erro_saida.unlink(missing_ok=True)
    csr_tmp.write_bytes(csr_bytes)
    csr_tmp.rename(csr_final)

    for _ in range(40):
        if cert_saida.exists():
            break
        if erro_saida.exists():
            erro_saida.unlink(missing_ok=True)
            print("Erro: a AC recusou a emissao do certificado.", file=sys.stderr)
            sys.exit(1)
        time.sleep(0.25)
    else:
        print("Erro: tempo esgotado aguardando emissao pela AC.", file=sys.stderr)
        sys.exit(1)

    cert_pem = cert_saida.read_text(encoding="utf-8")
    cert_saida.unlink(missing_ok=True)

    salvar_chaves_cifradas(usuario, senha, chaves)
    cert_local = BASE_DADOS / usuario / "cert.pem"
    cert_local.write_text(cert_pem, encoding="utf-8")

    pacote = criar_pacote_publico(usuario, chaves, cert_pem)
    resp = requisicao_mtls(usuario, senha, "POST", "/chaves", json=pacote)
    if resp.status_code != 200:
        print(f"Erro ao publicar pacote ({resp.status_code}): {resp.text}", file=sys.stderr)
        sys.exit(1)

    print(f"Usuario '{usuario}' registrado com sucesso (chaves cifradas e pacote publicado).")


def cmd_listar_chaves(args: argparse.Namespace) -> None:
    senha = obter_senha(args.senha)
    resp = requisicao_mtls(args.usuario, senha, "GET", "/chaves")
    if resp.status_code != 200:
        print(f"Erro ({resp.status_code}): {resp.text}", file=sys.stderr)
        sys.exit(1)
    for ident, info in resp.json().items():
        print(f"- {ident} | publicado em {info['data_publicacao']}")


def cmd_enviar(args: argparse.Namespace) -> None:
    remetente = args.usuario.strip().lower()
    destinatario = args.destinatario.strip().lower()
    senha = obter_senha(args.senha)

    chaves = carregar_chaves_cifradas(remetente, senha)

    resp_pacote = requisicao_mtls(remetente, senha, "GET", f"/chaves/{destinatario}")
    if resp_pacote.status_code != 200:
        print(f"Erro ao obter pacote de '{destinatario}': {resp_pacote.text}", file=sys.stderr)
        sys.exit(1)

    pacote_dest = resp_pacote.json()
    try:
        _, dest_x25519_pub = verificar_pacote_publico(pacote_dest)
    except Exception as exc:
        print(f"Erro na validacao do pacote de '{destinatario}': {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        verificar_ou_fixar_chave(remetente, pacote_dest, confirmar_troca=args.aceitar_nova_chave)
    except ErroChaveAlterada as alerta:
        print(str(alerta), file=sys.stderr)
        if sys.stdin.isatty():
            resp_conf = input("Deseja aceitar a nova chave e prosseguir? [s/N]: ").strip().lower()
            if resp_conf in ("s", "sim"):
                verificar_ou_fixar_chave(remetente, pacote_dest, confirmar_troca=True)
            else:
                print("Envio cancelado por seguranca.", file=sys.stderr)
                sys.exit(1)
        else:
            print("Envio bloqueado: confirmacao explicita necessaria.", file=sys.stderr)
            sys.exit(1)

    envelope = criar_envelope(
        remetente=remetente,
        destinatario=destinatario,
        texto=args.texto,
        remetente_ed25519_priv=chaves["ed25519"],
        dest_x25519_pub=dest_x25519_pub,
    )

    resp_envio = requisicao_mtls(remetente, senha, "POST", "/mensagens", json=envelope)
    if resp_envio.status_code != 200:
        print(f"Erro ao enviar mensagem ({resp_envio.status_code}): {resp_envio.text}", file=sys.stderr)
        sys.exit(1)

    print(f"Mensagem enviada com sucesso para '{destinatario}' (id={envelope['cabecalho']['id']}).")


def cmd_receber(args: argparse.Namespace) -> None:
    usuario = args.usuario.strip().lower()
    senha = obter_senha(args.senha)
    chaves = carregar_chaves_cifradas(usuario, senha)

    resp = requisicao_mtls(usuario, senha, "GET", "/mensagens")
    if resp.status_code != 200:
        print(f"Erro ao buscar mensagens ({resp.status_code}): {resp.text}", file=sys.stderr)
        sys.exit(1)

    envelopes = resp.json()
    if not envelopes:
        print("Nenhuma mensagem pendente.")
        return

    cache_pacotes: dict[str, dict | None] = {}
    for env in envelopes:
        cab = env.get("cabecalho", {})
        remetente = cab.get("de", "")
        msg_id = cab.get("id", "<sem-id>")

        if remetente and remetente not in cache_pacotes:
            r_pac = requisicao_mtls(usuario, senha, "GET", f"/chaves/{remetente}")
            cache_pacotes[remetente] = r_pac.json() if r_pac.status_code == 200 else None

        try:
            texto = abrir_envelope(
                usuario_local=usuario,
                envelope=env,
                pacote_remetente=cache_pacotes.get(remetente),
                destinatario_x25519_priv=chaves["x25519"],
                confirmar_troca_chave=args.aceitar_nova_chave,
            )
            salvar_mensagem_local_cifrada(
                usuario,
                senha,
                {
                    "id": msg_id,
                    "de": remetente,
                    "para": usuario,
                    "momento": cab.get("momento"),
                    "texto": texto,
                },
            )
            print(f"[{cab.get('momento')}] De: {remetente} | Mensagem: {texto}")
            requisicao_mtls(usuario, senha, "DELETE", f"/mensagens/{msg_id}")
        except ErroVerificacaoEnvelope as erro:
            registrar_log(usuario, f"Envelope descartado ({erro.motivo_usuario}): {erro.detalhe_tecnico}")
            print(f"Mensagem descartada (id={msg_id[:12]}...): {erro.motivo_usuario}.", file=sys.stderr)


def cmd_historico(args: argparse.Namespace) -> None:
    usuario = args.usuario.strip().lower()
    senha = obter_senha(args.senha)
    itens = ler_mensagens_locais_cifradas(usuario, senha)
    if not itens:
        print("Historico local vazio.")
        return
    for item in itens:
        print(f"[{item['momento']}] De: {item['de']} -> Para: {item['para']} | {item['texto']}")


def executar_cenario_ataque(
    cenario: str,
    senha_alice: str,
    senha_bruno: str,
    senha_eva: str,
) -> bool:
    if cenario == "sem-certificado":
        try:
            r = requests.get(f"{URL_SERVIDOR}/saude", verify=RAIZ_PEM, timeout=5)
            if r.status_code >= 400:
                print(f"[ataque sem-certificado] BLOQUEADO — proxy recusou conexao (HTTP {r.status_code}).")
                return True
        except requests.exceptions.RequestException:
            print("[ataque sem-certificado] BLOQUEADO — conexao recusada pelo proxy (certificado ausente).")
            return True
        print("[ataque sem-certificado] FALHOU — conexao aceita sem certificado!")
        return False

    if cenario == "ac-falsa":
        chave_falsa = ec.generate_private_key(ec.SECP256R1())
        sujeito = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")])
        cert_falso = (
            x509.CertificateBuilder()
            .subject_name(sujeito)
            .issuer_name(sujeito)
            .public_key(chave_falsa.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .sign(chave_falsa, hashes.SHA256())
        )
        with tempfile.NamedTemporaryFile(delete=False) as fc, tempfile.NamedTemporaryFile(delete=False) as fk:
            fc.write(cert_falso.public_bytes(serialization.Encoding.PEM))
            fk.write(
                chave_falsa.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            fc.close()
            fk.close()
            try:
                r = requests.get(f"{URL_SERVIDOR}/saude", cert=(fc.name, fk.name), verify=RAIZ_PEM, timeout=5)
                if r.status_code >= 400:
                    print(f"[ataque ac-falsa] BLOQUEADO — proxy recusou AC nao confiavel (HTTP {r.status_code}).")
                    return True
            except requests.exceptions.RequestException:
                print("[ataque ac-falsa] BLOQUEADO — conexao recusada pelo proxy (AC emissora nao confiavel).")
                return True
            finally:
                os.remove(fc.name)
                os.remove(fk.name)
        print("[ataque ac-falsa] FALHOU — proxy aceitou certificado de AC falsa!")
        return False

    if cenario == "publicar-como-bruno":
        chaves_eva = carregar_chaves_cifradas("eva", senha_eva)
        cert_eva = (BASE_DADOS / "eva" / "cert.pem").read_text(encoding="utf-8")
        pacote_forjado = criar_pacote_publico("bruno", chaves_eva, cert_eva)
        r = requisicao_mtls("eva", senha_eva, "POST", "/chaves", json=pacote_forjado)
        if r.status_code == 403:
            print("[ataque publicar-como-bruno] BLOQUEADO — servidor recusou pacote (HTTP 403: identidade mTLS nao confere).")
            return True
        print(f"[ataque publicar-como-bruno] FALHOU — status inesperado {r.status_code}")
        return False

    if cenario == "ler-servidor":
        segredo = "SEGREDO-CLINICO-987654"
        chaves_alice = carregar_chaves_cifradas("alice", senha_alice)
        pac_bruno = requisicao_mtls("alice", senha_alice, "GET", "/chaves/bruno").json()
        _, bruno_x = verificar_pacote_publico(pac_bruno)
        env = criar_envelope("alice", "bruno", segredo, chaves_alice["ed25519"], bruno_x)
        requisicao_mtls("alice", senha_alice, "POST", "/mensagens", json=env)

        arq_msgs = DADOS_SERVIDOR / "mensagens.json"
        conteudo_bruto = arq_msgs.read_text(encoding="utf-8") if arq_msgs.exists() else ""
        requisicao_mtls("bruno", senha_bruno, "DELETE", f"/mensagens/{env['cabecalho']['id']}")

        if segredo not in conteudo_bruto and len(conteudo_bruto) > 0:
            print("[ataque ler-servidor] BLOQUEADO — nenhum texto legivel encontrado no volume do servidor.")
            return True
        print("[ataque ler-servidor] FALHOU — texto legivel exposto no servidor!")
        return False

    if cenario == "adulterar":
        chaves_alice = carregar_chaves_cifradas("alice", senha_alice)
        chaves_bruno = carregar_chaves_cifradas("bruno", senha_bruno)
        pac_alice = requisicao_mtls("bruno", senha_bruno, "GET", "/chaves/alice").json()
        pac_bruno = requisicao_mtls("alice", senha_alice, "GET", "/chaves/bruno").json()
        _, bruno_x = verificar_pacote_publico(pac_bruno)

        env = criar_envelope("alice", "bruno", "Exame original", chaves_alice["ed25519"], bruno_x)
        bruto = bytearray(base64.b64decode(env["cifrado"]))
        bruto[0] ^= 0x01
        env["cifrado"] = base64.b64encode(bytes(bruto)).decode("ascii")

        try:
            abrir_envelope("bruno", env, pac_alice, chaves_bruno["x25519"])
        except ErroVerificacaoEnvelope as erro:
            print(f"[ataque adulterar] BLOQUEADO — {erro.motivo_usuario}.")
            return True
        print("[ataque adulterar] FALHOU — envelope adulterado foi aceito!")
        return False

    if cenario == "redirecionar":
        chaves_alice = carregar_chaves_cifradas("alice", senha_alice)
        chaves_eva = carregar_chaves_cifradas("eva", senha_eva)
        pac_alice = requisicao_mtls("eva", senha_eva, "GET", "/chaves/alice").json()
        pac_bruno = requisicao_mtls("alice", senha_alice, "GET", "/chaves/bruno").json()
        _, bruno_x = verificar_pacote_publico(pac_bruno)

        env = criar_envelope("alice", "bruno", "Mensagem restrita", chaves_alice["ed25519"], bruno_x)
        try:
            abrir_envelope("eva", env, pac_alice, chaves_eva["x25519"])
        except ErroVerificacaoEnvelope as erro:
            print(f"[ataque redirecionar] BLOQUEADO — {erro.motivo_usuario}.")
            return True
        print("[ataque redirecionar] FALHOU — envelope redirecionado foi aceito!")
        return False

    if cenario == "repetir":
        chaves_alice = carregar_chaves_cifradas("alice", senha_alice)
        chaves_bruno = carregar_chaves_cifradas("bruno", senha_bruno)
        pac_alice = requisicao_mtls("bruno", senha_bruno, "GET", "/chaves/alice").json()
        pac_bruno = requisicao_mtls("alice", senha_alice, "GET", "/chaves/bruno").json()
        _, bruno_x = verificar_pacote_publico(pac_bruno)

        env = criar_envelope("alice", "bruno", "Prescricao unica", chaves_alice["ed25519"], bruno_x)
        abrir_envelope("bruno", env, pac_alice, chaves_bruno["x25519"])
        try:
            abrir_envelope("bruno", env, pac_alice, chaves_bruno["x25519"])
        except ErroVerificacaoEnvelope as erro:
            print(f"[ataque repetir] BLOQUEADO — {erro.motivo_usuario}.")
            return True
        print("[ataque repetir] FALHOU — replay foi aceito!")
        return False

    if cenario == "falsificar":
        chaves_eva = carregar_chaves_cifradas("eva", senha_eva)
        chaves_bruno = carregar_chaves_cifradas("bruno", senha_bruno)
        pac_alice = requisicao_mtls("bruno", senha_bruno, "GET", "/chaves/alice").json()
        pac_bruno = requisicao_mtls("eva", senha_eva, "GET", "/chaves/bruno").json()
        _, bruno_x = verificar_pacote_publico(pac_bruno)

        # Eva monta envelope alegando remetente 'alice', mas assina com a chave de Eva
        env_forjado = criar_envelope("alice", "bruno", "Ordem falsa de Alice", chaves_eva["ed25519"], bruno_x)
        try:
            abrir_envelope("bruno", env_forjado, pac_alice, chaves_bruno["x25519"])
        except ErroVerificacaoEnvelope as erro:
            print(f"[ataque falsificar] BLOQUEADO — {erro.motivo_usuario}.")
            return True
        print("[ataque falsificar] FALHOU — mensagem falsificada foi aceita!")
        return False

    if cenario == "trocar-chave":
        arq_chaves = DADOS_SERVIDOR / "chaves.json"
        backup_original = arq_chaves.read_text(encoding="utf-8")
        try:
            diretorio = json.loads(backup_original)
            # Garante que Alice ja tem a chave legitima de Bruno fixada
            verificar_ou_fixar_chave("alice", diretorio["bruno"], confirmar_troca=False)

            # Simula servidor comprometido substituindo as chaves publicas de Bruno pelas de Eva
            chaves_eva = carregar_chaves_cifradas("eva", senha_eva)
            cert_eva = (BASE_DADOS / "eva" / "cert.pem").read_text(encoding="utf-8")
            pacote_eva = criar_pacote_publico("eva", chaves_eva, cert_eva)
            diretorio["bruno"]["ed25519_pub"] = pacote_eva["ed25519_pub"]
            diretorio["bruno"]["x25519_pub"] = pacote_eva["x25519_pub"]
            arq_chaves.write_text(json.dumps(diretorio, indent=2), encoding="utf-8")

            pac_adulterado = requisicao_mtls("alice", senha_alice, "GET", "/chaves/bruno").json()
            try:
                verificar_ou_fixar_chave("alice", pac_adulterado, confirmar_troca=False)
            except ErroChaveAlterada:
                print("[ataque trocar-chave] BLOQUEADO — alerta de chave alterada no cliente de Alice.")
                return True
        finally:
            arq_chaves.write_text(backup_original, encoding="utf-8")
        print("[ataque trocar-chave] FALHOU — troca de chave nao foi detectada!")
        return False

    if cenario == "revogado":
        cert_eva_path = BASE_DADOS / "eva" / "cert.pem"
        cert_eva = x509.load_pem_x509_certificate(cert_eva_path.read_bytes())
        serial_hex = format(cert_eva.serial_number, "X")

        # Se ainda nao estiver revogado na LCR, solicita revogacao a AC e aguarda recarga do proxy
        lcr_raw = (CERTS_PUBLICOS / "lcr.pem").read_bytes()
        ja_revogado = any(
            x509.load_pem_x509_crl(b"-----BEGIN X509 CRL-----" + b).get_revoked_certificate_by_serial_number(
                cert_eva.serial_number
            )
            is not None
            for b in lcr_raw.split(b"-----BEGIN X509 CRL-----")[1:]
        )
        if not ja_revogado:
            req_tmp = TROCA_CSR / f"revogar_{serial_hex}.req.tmp"
            req_final = TROCA_CSR / f"revogar_{serial_hex}.req"
            req_tmp.write_text(serial_hex, encoding="utf-8")
            req_tmp.rename(req_final)
            for _ in range(30):
                if not req_final.exists():
                    break
                time.sleep(0.2)
            time.sleep(1.0)

        try:
            r = requisicao_mtls("eva", senha_eva, "GET", "/saude")
            if r.status_code >= 400:
                print(f"[ataque revogado] BLOQUEADO — conexao recusada pela LCR (HTTP {r.status_code}).")
                return True
        except requests.exceptions.RequestException:
            print("[ataque revogado] BLOQUEADO — conexao recusada pela LCR (certificado revogado).")
            return True
        print("[ataque revogado] FALHOU — certificado revogado ainda foi aceito!")
        return False

    print(f"Cenario desconhecido: {cenario}", file=sys.stderr)
    return False


def cmd_atacar(args: argparse.Namespace) -> None:
    alvos = CENARIOS_ATAQUE if args.cenario == "todos" else [args.cenario]
    todos_ok = True
    for cenario in alvos:
        ok = executar_cenario_ataque(
            cenario=cenario,
            senha_alice=args.senha_alice,
            senha_bruno=args.senha_bruno,
            senha_eva=args.senha_eva,
        )
        if not ok:
            todos_ok = False
    if not todos_ok:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="mensageiro.py")
    parser.add_argument("-u", "--usuario", default=os.environ.get("USUARIO", "alice"))
    parser.add_argument("-s", "--senha", default=os.environ.get("SENHA_USUARIO"))
    sub = parser.add_subparsers(dest="comando", required=True)

    p_reg = sub.add_parser("registrar", help="Gera chaves, solicita certificado e publica pacote")
    p_reg.add_argument("usuario", help="Identificador do usuario (ex: alice, bruno, eva)")
    p_reg.set_defaults(func=cmd_registrar)

    p_lst = sub.add_parser("listar-chaves", help="Lista usuarios no diretorio do servidor")
    p_lst.set_defaults(func=cmd_listar_chaves)

    p_env = sub.add_parser("enviar", help="Envia mensagem cifrada de ponta a ponta")
    p_env.add_argument("destinatario", help="Identificador do destinatario")
    p_env.add_argument("texto", help="Conteudo da mensagem")
    p_env.add_argument(
        "--aceitar-nova-chave",
        action="store_true",
        help="Aceita explicitamente uma alteracao na chave fixada do destinatario",
    )
    p_env.set_defaults(func=cmd_enviar)

    p_rec = sub.add_parser("receber", help="Baixa, verifica e decifra mensagens pendentes")
    p_rec.add_argument(
        "--aceitar-nova-chave",
        action="store_true",
        help="Aceita explicitamente uma alteracao na chave fixada do remetente",
    )
    p_rec.set_defaults(func=cmd_receber)

    p_hist = sub.add_parser("historico", help="Exibe mensagens decifradas salvas localmente (cifradas)")
    p_hist.set_defaults(func=cmd_historico)

    p_atk = sub.add_parser("atacar", help="Executa cenarios de ataque da Eva (Etapa 7)")
    p_atk.add_argument("cenario", choices=CENARIOS_ATAQUE + ["todos"], help="Nome do cenario ou 'todos'")
    p_atk.add_argument("--senha-alice", default="SenhaAlice123")
    p_atk.add_argument("--senha-bruno", default="SenhaBruno123")
    p_atk.add_argument("--senha-eva", default="SenhaEva123")
    p_atk.set_defaults(func=cmd_atacar)

    args = parser.parse_args()
    try:
        args.func(args)
    except ErroCredenciais as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
