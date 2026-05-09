import sys, json, time, base64, secrets, copy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from nacl.signing import SigningKey
from nacl.encoding import HexEncoder
from nacl.utils import random as nacl_random

from crypto.crypto_engine import (
    FileKey, E2EEncryption, EncryptedFile,
    IntegrityError, StorageError
)
from gateway.jwt_zerotrust import (
    register_node, issue_token, verify_token,
    AuthenticationError, AuthorizationError
)


# ── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def data():
    return b"Donnees confidentielles projet 4 zero trust " * 50

@pytest.fixture
def fk():
    return FileKey.generate("test-file-001")

@pytest.fixture
def enc(data, fk):
    return E2EEncryption.encrypt_file(data, fk)

@pytest.fixture
def client_node():
    sk = SigningKey.generate()
    node_id = f"client-{secrets.token_hex(4)}"
    register_node(
        node_id=node_id,
        verify_key_hex=sk.verify_key.encode(HexEncoder).decode(),
        public_key_hex="0" * 64,
        permissions=["read", "write", "list"]
    )
    return {"node_id": node_id, "sk": sk}

def make_pop(node_id, sk):
    pop_data = json.dumps({
        "node_id": node_id,
        "timestamp": time.time(),
        "nonce": secrets.token_hex(16)
    }).encode()
    return sk.sign(pop_data).signature, pop_data


# ── Tests Chiffrement E2E ────────────────────────────────────────────────────

class TestChiffrement:

    def test_ciphertext_different_du_plaintext(self, data, fk, enc):
        assert enc.ciphertext != data

    def test_dechiffrement_identique(self, data, fk, enc):
        assert E2EEncryption.decrypt_file(enc, fk) == data

    def test_nonce_aleatoire(self, data, fk):
        enc1 = E2EEncryption.encrypt_file(data, fk)
        enc2 = E2EEncryption.encrypt_file(data, fk)
        assert enc1.nonce != enc2.nonce

    def test_merkle_hash_present(self, enc):
        assert enc.merkle_hash
        assert len(enc.merkle_hash) >= 64

    def test_3_shards_crees(self, enc):
        assert len(enc.shards) == 3


# ── Tests Détection Tampering ────────────────────────────────────────────────

class TestTampering:

    def test_modification_ciphertext(self, fk, enc):
        tampered = copy.copy(enc)
        ct = bytearray(tampered.ciphertext)
        ct[-1] ^= 0xFF
        tampered.ciphertext = bytes(ct)
        with pytest.raises(IntegrityError):
            E2EEncryption.decrypt_file(tampered, fk)

    def test_mauvaise_cle(self, enc):
        wrong_key = FileKey.generate("autre-fichier")
        with pytest.raises(IntegrityError):
            E2EEncryption.decrypt_file(enc, wrong_key)

    def test_hash_merkle_falsifie(self, fk, enc):
        tampered = copy.copy(enc)
        tampered.merkle_hash = "a" * 64
        with pytest.raises(IntegrityError):
            E2EEncryption.decrypt_file(tampered, fk)


# ── Tests Reconstruction Shards ──────────────────────────────────────────────

class TestShards:

    def test_reconstruction_complete(self, enc):
        result = E2EEncryption.reconstruct_from_shards(
            enc.shards, 3, len(enc.ciphertext)
        )
        assert result == enc.ciphertext

    def test_reconstruction_sans_shard_2(self, enc):
        shards = {0: enc.shards[0], 1: enc.shards[1]}
        result = E2EEncryption.reconstruct_from_shards(
            shards, 3, len(enc.ciphertext)
        )
        assert result == enc.ciphertext

    def test_reconstruction_sans_shard_0(self, enc):
        shards = {1: enc.shards[1], 2: enc.shards[2]}
        result = E2EEncryption.reconstruct_from_shards(
            shards, 3, len(enc.ciphertext)
        )
        assert result == enc.ciphertext

    def test_trop_de_shards_manquants(self, enc):
        with pytest.raises(StorageError):
            E2EEncryption.reconstruct_from_shards(
                {0: enc.shards[0]}, 3, len(enc.ciphertext)
            )

    def test_pipeline_complet_noeud_en_panne(self, data, fk, enc):
        # Simuler nœud 1 en panne
        shards = {0: enc.shards[0], 2: enc.shards[2]}
        ciphertext = E2EEncryption.reconstruct_from_shards(
            shards, 3, len(enc.ciphertext)
        )
        enc2 = copy.copy(enc)
        enc2.ciphertext = ciphertext
        assert E2EEncryption.decrypt_file(enc2, fk) == data


# ── Tests JWT Zero-Trust ─────────────────────────────────────────────────────

class TestJWT:

    def test_token_emis(self, client_node):
        sig, pop = make_pop(client_node["node_id"], client_node["sk"])
        token = issue_token(client_node["node_id"], sig, pop)
        assert token.token

    def test_token_verifie(self, client_node):
        sig, pop = make_pop(client_node["node_id"], client_node["sk"])
        token = issue_token(client_node["node_id"], sig, pop)
        payload = verify_token(token.token, required_permission="read")
        assert payload["sub"] == client_node["node_id"]

    def test_mauvaise_signature(self, client_node):
        _, pop = make_pop(client_node["node_id"], client_node["sk"])
        bad_sig = nacl_random(64)
        with pytest.raises(AuthenticationError):
            issue_token(client_node["node_id"], bad_sig, pop)

    def test_noeud_inconnu(self):
        sk = SigningKey.generate()
        pop_data = json.dumps({
            "node_id": "inconnu",
            "timestamp": time.time(),
            "nonce": secrets.token_hex(16)
        }).encode()
        sig = sk.sign(pop_data).signature
        with pytest.raises(AuthenticationError):
            issue_token("inconnu", sig, pop_data)

    def test_replay_attack(self, client_node):
        sig, pop = make_pop(client_node["node_id"], client_node["sk"])
        issue_token(client_node["node_id"], sig, pop)
        with pytest.raises(AuthenticationError):
            issue_token(client_node["node_id"], sig, pop)

    def test_preuve_expiree(self, client_node):
        old_pop = json.dumps({
            "node_id": client_node["node_id"],
            "timestamp": time.time() - 120,
            "nonce": secrets.token_hex(16)
        }).encode()
        sig = client_node["sk"].sign(old_pop).signature
        with pytest.raises(AuthenticationError):
            issue_token(client_node["node_id"], sig, old_pop)

    def test_permission_manquante(self, client_node):
        sig, pop = make_pop(client_node["node_id"], client_node["sk"])
        token = issue_token(client_node["node_id"], sig, pop)
        with pytest.raises(AuthorizationError):
            verify_token(token.token, required_permission="admin")