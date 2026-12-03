import json
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI()

DADOS_DIR = Path("/dados")
ARQ_CHAVES = DADOS_DIR / "chaves.json"
ARQ_MENSAGENS = DADOS_DIR / "mensagens.json"


class PacoteChaves(BaseModel):
    identificador: str
    ed25519_pub: str
    x25519_pub: str
    certificado_pem: str
    data_publicacao: str
    vinculo_cert: str
    assinatura_ed25519: str


class CabecalhoEnvelope(BaseModel):
    versao: int
    de: str
    para: str
    id: str
    momento: str
    efemera_pub: str
    sal: str


class EnvelopeMensagem(BaseModel):
    cabecalho: CabecalhoEnvelope
    nonce: str
    cifrado: str
    assinatura: str


def ler_json(caminho: Path, padrao):
    if not caminho.exists():
        return padrao
    return json.loads(caminho.read_text(encoding="utf-8"))


def salvar_json(caminho: Path, conteudo) -> None:
    DADOS_DIR.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(conteudo, indent=2, ensure_ascii=False), encoding="utf-8")


def extrair_cn(dn: str) -> str:
    for parte in dn.replace("/", ",").split(","):
        parte = parte.strip()
        if parte.startswith("CN="):
            return parte[3:]
    return ""


def exigir_mtls(verify: str, dn: str) -> str:
    if verify != "SUCCESS":
        raise HTTPException(status_code=403, detail="Certificado de cliente nao verificado.")
    cn = extrair_cn(dn)
    if not cn:
        raise HTTPException(status_code=403, detail="Certificado sem Common Name.")
    return cn


@app.get("/saude")
def saude(
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
    x_client_serial: str = Header(default=""),
):
    usuario = exigir_mtls(x_client_verify, x_client_dn)
    return {"status": "ok", "usuario": usuario, "dn": x_client_dn, "serial": x_client_serial}


@app.post("/chaves")
def publicar_chaves(
    pacote: PacoteChaves,
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    usuario_mtls = exigir_mtls(x_client_verify, x_client_dn)
    if usuario_mtls != pacote.identificador:
        raise HTTPException(
            status_code=403,
            detail=f"Identidade mTLS ({usuario_mtls}) difere do identificador ({pacote.identificador}).",
        )

    diretorio = ler_json(ARQ_CHAVES, {})
    diretorio[pacote.identificador] = pacote.model_dump()
    salvar_json(ARQ_CHAVES, diretorio)
    return {"status": "publicado", "identificador": pacote.identificador}


@app.get("/chaves")
def listar_chaves(
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    exigir_mtls(x_client_verify, x_client_dn)
    return ler_json(ARQ_CHAVES, {})


@app.get("/chaves/{identificador}")
def obter_chave(
    identificador: str,
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    exigir_mtls(x_client_verify, x_client_dn)
    diretorio = ler_json(ARQ_CHAVES, {})
    if identificador not in diretorio:
        raise HTTPException(status_code=404, detail="Usuario nao encontrado no diretorio.")
    return diretorio[identificador]


@app.post("/mensagens")
def enviar_mensagem(
    envelope: EnvelopeMensagem,
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    usuario_mtls = exigir_mtls(x_client_verify, x_client_dn)
    if usuario_mtls != envelope.cabecalho.de:
        raise HTTPException(
            status_code=403,
            detail=f"Remetente do cabecalho ({envelope.cabecalho.de}) difere do certificado mTLS ({usuario_mtls}).",
        )

    diretorio = ler_json(ARQ_CHAVES, {})
    if envelope.cabecalho.para not in diretorio:
        raise HTTPException(status_code=404, detail="Destinatario nao encontrado.")

    mensagens = ler_json(ARQ_MENSAGENS, [])
    mensagens.append(envelope.model_dump())
    salvar_json(ARQ_MENSAGENS, mensagens)
    return {"status": "enviado", "id": envelope.cabecalho.id}


@app.get("/mensagens")
def listar_mensagens(
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    usuario_mtls = exigir_mtls(x_client_verify, x_client_dn)
    mensagens = ler_json(ARQ_MENSAGENS, [])
    return [m for m in mensagens if m["cabecalho"]["para"] == usuario_mtls]


@app.delete("/mensagens/{msg_id}")
def remover_mensagem(
    msg_id: str,
    x_client_verify: str = Header(default=""),
    x_client_dn: str = Header(default=""),
):
    usuario_mtls = exigir_mtls(x_client_verify, x_client_dn)
    mensagens = ler_json(ARQ_MENSAGENS, [])
    restantes = [
        m
        for m in mensagens
        if not (m["cabecalho"]["para"] == usuario_mtls and m["cabecalho"]["id"] == msg_id)
    ]
    salvar_json(ARQ_MENSAGENS, restantes)
    return {"status": "removido", "id": msg_id}
