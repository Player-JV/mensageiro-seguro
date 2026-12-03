import base64
import pytest

import cripto


@pytest.fixture
def ambiente_isolado(tmp_path, monkeypatch):
    monkeypatch.setattr(cripto, "BASE_DADOS", tmp_path)
    return tmp_path


def test_chaves_em_repouso_scrypt_aes_gcm(ambiente_isolado):
    chaves = cripto.gerar_chaves_usuario()
    arq = cripto.salvar_chaves_cifradas("alice", "SenhaForte123", chaves)

    bruto = arq.read_bytes()
    assert b"PRIVATE KEY" not in bruto
    assert b"alice" not in bruto

    recuperadas = cripto.carregar_chaves_cifradas("alice", "SenhaForte123")
    assert recuperadas["ed25519"].public_key().public_bytes_raw() == chaves["ed25519"].public_key().public_bytes_raw()

    with pytest.raises(cripto.ErroCredenciais):
        cripto.carregar_chaves_cifradas("alice", "SenhaErrada")


def test_envelope_e2ee_ida_volta_e_protecoes(ambiente_isolado):
    alice = cripto.gerar_chaves_usuario()
    bruno = cripto.gerar_chaves_usuario()
    eva = cripto.gerar_chaves_usuario()

    pacote_alice = {
        "identificador": "alice",
        "ed25519_pub": cripto.b64_enc(alice["ed25519"].public_key().public_bytes_raw()),
        "x25519_pub": cripto.b64_enc(alice["x25519"].public_key().public_bytes_raw()),
    }

    # Evita validacao de cadeia X.509 externa no teste unitario puro
    import unittest.mock as mock

    with mock.patch(
        "cripto.verificar_pacote_publico",
        return_value=(alice["ed25519"].public_key(), alice["x25519"].public_key()),
    ):
        env1 = cripto.criar_envelope("alice", "bruno", "Laudo confidencial", alice["ed25519"], bruno["x25519"].public_key())
        env2 = cripto.criar_envelope("alice", "bruno", "Laudo confidencial", alice["ed25519"], bruno["x25519"].public_key())

        # Chaves efemeras garantem envelopes distintos para textos identicos
        assert env1["cifrado"] != env2["cifrado"]
        assert env1["cabecalho"]["efemera_pub"] != env2["cabecalho"]["efemera_pub"]

        # Leitura legitima por Bruno
        texto = cripto.abrir_envelope("bruno", env1, pacote_alice, bruno["x25519"])
        assert texto == "Laudo confidencial"

        # Protecao contra replay
        with pytest.raises(cripto.ErroVerificacaoEnvelope, match="repetida"):
            cripto.abrir_envelope("bruno", env1, pacote_alice, bruno["x25519"])

        # Eva nao consegue abrir envelope destinado a Bruno
        with pytest.raises(cripto.ErroVerificacaoEnvelope, match="destinatario"):
            cripto.abrir_envelope("eva", env2, pacote_alice, eva["x25519"])

        # Adulteracao de 1 byte e bloqueada
        raw = bytearray(base64.b64decode(env2["cifrado"]))
        raw[0] ^= 0xFF
        env_adulterado = dict(env2, cifrado=base64.b64encode(bytes(raw)).decode("ascii"))
        with pytest.raises(cripto.ErroVerificacaoEnvelope, match="assinatura"):
            cripto.abrir_envelope("bruno", env_adulterado, pacote_alice, bruno["x25519"])
