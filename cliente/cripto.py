import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import NameOID

BASE_DADOS = Path("/dados")
CERTS_PUBLICOS = Path("/certs_publicos")


class ErroCredenciais(Exception):
    """Erro generico para falha ao abrir chaves cifradas sem vazar detalhes."""


class ErroChaveAlterada(Exception):
    """Alerta disparado quando a impressao digital da chave publica de um contato muda."""


class ErroVerificacaoEnvelope(Exception):
    """Erro estruturado ao validar um envelope recebido."""

    def __init__(self, motivo_usuario: str, detalhe_tecnico: str):
        super().__init__(motivo_usuario)
        self.motivo_usuario = motivo_usuario
        self.detalhe_tecnico = detalhe_tecnico


def b64_enc(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def b64_dec(texto: str) -> bytes:
    return base64.b64decode(texto.encode("ascii"))


def json_canonico(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def registrar_log(usuario: str, mensagem: str) -> None:
    pasta = BASE_DADOS / usuario
    pasta.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with (pasta / "cliente.log").open("a", encoding="utf-8") as f:
        f.write(f"[{ts}] {mensagem}\n")


def gerar_chaves_usuario() -> dict:
    return {
        "tls": ec.generate_private_key(ec.SECP256R1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
        "x25519": x25519.X25519PrivateKey.generate(),
    }


def gerar_csr_usuario(usuario: str, chave_tls: ec.EllipticCurvePrivateKey) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
        .sign(chave_tls, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def _derivar_chave_scrypt(senha: str, sal: bytes) -> bytes:
    kdf = Scrypt(salt=sal, length=32, n=2**15, r=8, p=1)
    return kdf.derive(senha.encode("utf-8"))


def _cifrar_blob_local(usuario: str, senha: str, dados_bytes: bytes) -> bytes:
    sal = os.urandom(16)
    nonce = os.urandom(12)
    chave_aes = _derivar_chave_scrypt(senha, sal)
    try:
        cifrado = AESGCM(chave_aes).encrypt(nonce, dados_bytes, usuario.encode("utf-8"))
        return sal + nonce + cifrado
    finally:
        del chave_aes


def _decifrar_blob_local(usuario: str, senha: str, bruto: bytes) -> bytes:
    if len(bruto) < 44:
        raise ErroCredenciais("Credenciais invalidas ou perfil indisponivel.")
    sal, nonce, cifrado = bruto[:16], bruto[16:28], bruto[28:]
    chave_aes = _derivar_chave_scrypt(senha, sal)
    try:
        return AESGCM(chave_aes).decrypt(nonce, cifrado, usuario.encode("utf-8"))
    finally:
        del chave_aes


def salvar_chaves_cifradas(usuario: str, senha: str, chaves: dict) -> Path:
    pasta = BASE_DADOS / usuario
    pasta.mkdir(parents=True, exist_ok=True)
    arquivo = pasta / "chaves.enc"

    payload = json.dumps(
        {
            "tls_pem": chaves["tls"]
            .private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            .decode("ascii"),
            "ed25519_b64": b64_enc(
                chaves["ed25519"].private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ),
            "x25519_b64": b64_enc(
                chaves["x25519"].private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ),
        }
    ).encode("utf-8")

    arquivo.write_bytes(_cifrar_blob_local(usuario, senha, payload))
    os.chmod(arquivo, 0o600)
    return arquivo


def carregar_chaves_cifradas(usuario: str, senha: str) -> dict:
    arquivo = BASE_DADOS / usuario / "chaves.enc"
    try:
        bruto = arquivo.read_bytes()
        texto_claro = _decifrar_blob_local(usuario, senha, bruto)
        dados = json.loads(texto_claro.decode("utf-8"))
        return {
            "tls": serialization.load_pem_private_key(dados["tls_pem"].encode("ascii"), password=None),
            "ed25519": ed25519.Ed25519PrivateKey.from_private_bytes(b64_dec(dados["ed25519_b64"])),
            "x25519": x25519.X25519PrivateKey.from_private_bytes(b64_dec(dados["x25519_b64"])),
        }
    except (FileNotFoundError, InvalidTag, ValueError, KeyError, OSError, ErroCredenciais):
        raise ErroCredenciais("Credenciais invalidas ou perfil indisponivel.")


def salvar_mensagem_local_cifrada(usuario: str, senha: str, entrada: dict) -> None:
    arquivo = BASE_DADOS / usuario / "mensagens.enc"
    historico = ler_mensagens_locais_cifradas(usuario, senha)
    historico.append(entrada)
    arquivo.write_bytes(_cifrar_blob_local(usuario, senha, json.dumps(historico, ensure_ascii=False).encode("utf-8")))
    os.chmod(arquivo, 0o600)


def ler_mensagens_locais_cifradas(usuario: str, senha: str) -> list[dict]:
    arquivo = BASE_DADOS / usuario / "mensagens.enc"
    if not arquivo.exists():
        return []
    try:
        bruto = arquivo.read_bytes()
        texto_claro = _decifrar_blob_local(usuario, senha, bruto)
        return json.loads(texto_claro.decode("utf-8"))
    except (InvalidTag, ValueError, OSError, ErroCredenciais):
        raise ErroCredenciais("Credenciais invalidas ou historico corrompido.")


def criar_pacote_publico(usuario: str, chaves: dict, cert_pem: str) -> dict:
    ed_pub_b64 = b64_enc(
        chaves["ed25519"].public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    x_pub_b64 = b64_enc(
        chaves["x25519"].public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )

    mensagem_vinculo = f"vinculo-ed25519|{usuario}|{ed_pub_b64}".encode("utf-8")
    vinculo_cert = b64_enc(chaves["tls"].sign(mensagem_vinculo, ec.ECDSA(hashes.SHA256())))

    corpo = {
        "identificador": usuario,
        "ed25519_pub": ed_pub_b64,
        "x25519_pub": x_pub_b64,
        "certificado_pem": cert_pem,
        "data_publicacao": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vinculo_cert": vinculo_cert,
    }
    assinatura = b64_enc(chaves["ed25519"].sign(json_canonico(corpo)))
    corpo["assinatura_ed25519"] = assinatura
    return corpo


def verificar_pacote_publico(pacote: dict) -> tuple[ed25519.Ed25519PublicKey, x25519.X25519PublicKey]:
    raiz = x509.load_pem_x509_certificate((CERTS_PUBLICOS / "raiz.pem").read_bytes())
    inter = x509.load_pem_x509_certificate((CERTS_PUBLICOS / "intermediaria.pem").read_bytes())
    cert = x509.load_pem_x509_certificate(pacote["certificado_pem"].encode("utf-8"))

    agora = datetime.now(timezone.utc)
    if not (inter.not_valid_before_utc <= agora <= inter.not_valid_after_utc):
        raise ValueError("Certificado da AC intermediaria fora da validade.")
    if not (cert.not_valid_before_utc <= agora <= cert.not_valid_after_utc):
        raise ValueError("Certificado do usuario fora da validade.")

    inter.verify_directly_issued_by(raiz)
    cert.verify_directly_issued_by(inter)

    lcr_raw = (CERTS_PUBLICOS / "lcr.pem").read_bytes()
    crls = [
        x509.load_pem_x509_crl(b"-----BEGIN X509 CRL-----" + b)
        for b in lcr_raw.split(b"-----BEGIN X509 CRL-----")[1:]
    ]
    for crl in crls:
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise ValueError("Certificado do usuario foi revogado.")

    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if cn != pacote["identificador"]:
        raise ValueError("CN do certificado nao corresponde ao identificador do pacote.")

    mensagem_vinculo = f"vinculo-ed25519|{pacote['identificador']}|{pacote['ed25519_pub']}".encode("utf-8")
    cert.public_key().verify(
        b64_dec(pacote["vinculo_cert"]),
        mensagem_vinculo,
        ec.ECDSA(hashes.SHA256()),
    )

    ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(b64_dec(pacote["ed25519_pub"]))
    corpo = {k: v for k, v in pacote.items() if k != "assinatura_ed25519"}
    ed_pub.verify(b64_dec(pacote["assinatura_ed25519"]), json_canonico(corpo))

    x_pub = x25519.X25519PublicKey.from_public_bytes(b64_dec(pacote["x25519_pub"]))
    return ed_pub, x_pub


def calcular_impressao_digital(pacote: dict) -> str:
    material = b64_dec(pacote["ed25519_pub"]) + b64_dec(pacote["x25519_pub"])
    return hashlib.sha256(material).hexdigest()


def verificar_ou_fixar_chave(usuario_local: str, pacote: dict, confirmar_troca: bool = False) -> None:
    arquivo = BASE_DADOS / usuario_local / "chaves_fixadas.json"
    arquivo.parent.mkdir(parents=True, exist_ok=True)
    fixadas = json.loads(arquivo.read_text(encoding="utf-8")) if arquivo.exists() else {}

    contato = pacote["identificador"]
    impressao_atual = calcular_impressao_digital(pacote)

    if contato not in fixadas:
        fixadas[contato] = {
            "sha256": impressao_atual,
            "fixado_em": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        arquivo.write_text(json.dumps(fixadas, indent=2), encoding="utf-8")
        return

    impressao_salva = fixadas[contato]["sha256"]
    if impressao_salva != impressao_atual:
        if not confirmar_troca:
            raise ErroChaveAlterada(
                f"ALERTA DE SEGURANCA: A chave publica de '{contato}' mudou! "
                f"Anterior: {impressao_salva[:16]}... | Atual: {impressao_atual[:16]}..."
            )
        fixadas[contato] = {
            "sha256": impressao_atual,
            "fixado_em": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        arquivo.write_text(json.dumps(fixadas, indent=2), encoding="utf-8")


def ja_recebeu_id(usuario_local: str, msg_id: str) -> bool:
    arquivo = BASE_DADOS / usuario_local / "ids_recebidos.json"
    if not arquivo.exists():
        return False
    ids = json.loads(arquivo.read_text(encoding="utf-8"))
    return msg_id in ids


def marcar_id_recebido(usuario_local: str, msg_id: str) -> None:
    pasta = BASE_DADOS / usuario_local
    pasta.mkdir(parents=True, exist_ok=True)
    arquivo = pasta / "ids_recebidos.json"
    ids = json.loads(arquivo.read_text(encoding="utf-8")) if arquivo.exists() else []
    if msg_id not in ids:
        ids.append(msg_id)
        arquivo.write_text(json.dumps(ids, indent=2), encoding="utf-8")


def criar_envelope(
    remetente: str,
    destinatario: str,
    texto: str,
    remetente_ed25519_priv: ed25519.Ed25519PrivateKey,
    dest_x25519_pub: x25519.X25519PublicKey,
) -> dict:
    efemera_priv = x25519.X25519PrivateKey.generate()
    efemera_pub_bytes = efemera_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    segredo_compartilhado = efemera_priv.exchange(dest_x25519_pub)

    sal = os.urandom(16)
    info = f"mensageiro-v1|{remetente}|{destinatario}".encode("utf-8")
    chave_mensagem = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sal,
        info=info,
    ).derive(segredo_compartilhado)

    cabecalho = {
        "versao": 1,
        "de": remetente,
        "para": destinatario,
        "id": b64_enc(os.urandom(16)),
        "momento": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "efemera_pub": b64_enc(efemera_pub_bytes),
        "sal": b64_enc(sal),
    }
    cabecalho_bytes = json_canonico(cabecalho)

    nonce = os.urandom(12)
    cifrado = AESGCM(chave_mensagem).encrypt(nonce, texto.encode("utf-8"), cabecalho_bytes)
    assinatura = remetente_ed25519_priv.sign(cabecalho_bytes + nonce + cifrado)

    del efemera_priv, segredo_compartilhado, chave_mensagem

    return {
        "cabecalho": cabecalho,
        "nonce": b64_enc(nonce),
        "cifrado": b64_enc(cifrado),
        "assinatura": b64_enc(assinatura),
    }


def abrir_envelope(
    usuario_local: str,
    envelope: dict,
    pacote_remetente: dict | None,
    destinatario_x25519_priv: x25519.X25519PrivateKey,
    confirmar_troca_chave: bool = False,
) -> str:
    cabecalho = envelope.get("cabecalho", {})
    msg_id = cabecalho.get("id", "<desconhecido>")

    # 1. Destinatario do cabecalho deve ser o proprio usuario
    if cabecalho.get("para") != usuario_local:
        raise ErroVerificacaoEnvelope(
            "destinatario nao confere",
            f"Envelope {msg_id} destinado a '{cabecalho.get('para')}', mas usuario local e '{usuario_local}'.",
        )

    # 2. Pacote do remetente valido: cadeia, validade, LCR e chave fixada
    remetente = cabecalho.get("de", "")
    if not pacote_remetente or pacote_remetente.get("identificador") != remetente:
        raise ErroVerificacaoEnvelope(
            "remetente desconhecido ou pacote ausente",
            f"Pacote publico ausente ou inconsistente para remetente '{remetente}' (msg {msg_id}).",
        )

    try:
        remetente_ed25519_pub, _ = verificar_pacote_publico(pacote_remetente)
    except Exception as exc:
        raise ErroVerificacaoEnvelope(
            "certificado ou pacote do remetente invalido",
            f"Falha ao validar pacote de '{remetente}' na msg {msg_id}: {exc}",
        )

    try:
        verificar_ou_fixar_chave(usuario_local, pacote_remetente, confirmar_troca=confirmar_troca_chave)
    except ErroChaveAlterada as exc:
        raise ErroVerificacaoEnvelope(
            "chave publica do remetente alterada",
            f"Chave fixada divergente para '{remetente}' na msg {msg_id}: {exc}",
        )

    # 3. Assinatura Ed25519 confere (ANTES da decifragem)
    try:
        cabecalho_bytes = json_canonico(cabecalho)
        nonce = b64_dec(envelope["nonce"])
        cifrado = b64_dec(envelope["cifrado"])
        assinatura = b64_dec(envelope["assinatura"])
        remetente_ed25519_pub.verify(assinatura, cabecalho_bytes + nonce + cifrado)
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise ErroVerificacaoEnvelope(
            "assinatura invalida",
            f"Assinatura Ed25519 invalida na msg {msg_id} de '{remetente}': {exc}",
        )

    # 4. Carimbo de tempo dentro da janela aceitavel (-7 dias a +5 minutos)
    try:
        momento_dt = datetime.strptime(cabecalho["momento"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        agora = datetime.now(timezone.utc)
        if momento_dt > agora + timedelta(minutes=5) or momento_dt < agora - timedelta(days=7):
            raise ErroVerificacaoEnvelope(
                "carimbo de tempo fora da janela aceitavel",
                f"Timestamp '{cabecalho['momento']}' fora da janela [-7d, +5m] na msg {msg_id}.",
            )
    except (KeyError, ValueError) as exc:
        raise ErroVerificacaoEnvelope(
            "carimbo de tempo invalido",
            f"Formato de data invalido na msg {msg_id}: {exc}",
        )

    # 5. Identificador da mensagem ainda nao foi recebido (anti-replay)
    if ja_recebeu_id(usuario_local, msg_id):
        raise ErroVerificacaoEnvelope(
            "mensagem repetida",
            f"Replay detectado: identificador '{msg_id}' ja foi processado anteriormente.",
        )

    # 6. Decifragem AES-GCM com o cabecalho como AAD
    segredo_compartilhado = None
    chave_mensagem = None
    try:
        efemera_pub = x25519.X25519PublicKey.from_public_bytes(b64_dec(cabecalho["efemera_pub"]))
        sal = b64_dec(cabecalho["sal"])
        segredo_compartilhado = destinatario_x25519_priv.exchange(efemera_pub)
        info = f"mensageiro-v1|{remetente}|{usuario_local}".encode("utf-8")
        chave_mensagem = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=sal,
            info=info,
        ).derive(segredo_compartilhado)

        texto_bytes = AESGCM(chave_mensagem).decrypt(nonce, cifrado, cabecalho_bytes)
        texto = texto_bytes.decode("utf-8")
    except (InvalidTag, KeyError, ValueError, UnicodeDecodeError) as exc:
        raise ErroVerificacaoEnvelope(
            "falha na decifragem (envelope adulterado)",
            f"Falha no AES-256-GCM da msg {msg_id}: {exc}",
        )
    finally:
        if segredo_compartilhado is not None:
            del segredo_compartilhado
        if chave_mensagem is not None:
            del chave_mensagem

    marcar_id_recebido(usuario_local, msg_id)
    return texto
