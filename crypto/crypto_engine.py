from nacl.secret import SecretBox
from nacl.public import PrivateKey, PublicKey, Box
from nacl.signing import SigningKey, VerifyKey
from nacl.utils import random as nacl_random
from nacl.hash import blake2b
from nacl.encoding import HexEncoder
import nacl.exceptions
import base64, json, hmac, time, uuid
from dataclasses import dataclass
from typing import Dict

@dataclass
class FileKey:
    key_bytes: bytes
    file_id: str
    created_at: float

    def to_b64(self):
        return base64.urlsafe_b64encode(self.key_bytes).decode()

    @classmethod
    def generate(cls, file_id):
        return cls(key_bytes=nacl_random(32), file_id=file_id, created_at=time.time())


@dataclass
class EncryptedFile:
    file_id: str
    ciphertext: bytes
    nonce: bytes
    tag: bytes
    merkle_hash: str
    original_size: int
    encrypted_size: int
    shards: Dict[int, bytes]


class IntegrityError(Exception):
    pass

class StorageError(Exception):
    pass


class E2EEncryption:

    @staticmethod
    def encrypt_file(data: bytes, file_key: FileKey) -> EncryptedFile:
        box = SecretBox(file_key.key_bytes)
        encrypted = box.encrypt(data)
        nonce = encrypted.nonce
        ciphertext = encrypted.ciphertext
        tag = ciphertext[-16:]
        merkle_hash = blake2b(ciphertext, key=file_key.key_bytes, encoder=HexEncoder).decode()
        shards = E2EEncryption._create_shards(ciphertext, n_shards=3)
        return EncryptedFile(
            file_id=file_key.file_id,
            ciphertext=ciphertext,
            nonce=nonce,
            tag=tag,
            merkle_hash=merkle_hash,
            original_size=len(data),
            encrypted_size=len(ciphertext),
            shards=shards
        )

    @staticmethod
    def decrypt_file(enc_file: EncryptedFile, file_key: FileKey) -> bytes:
        expected = blake2b(enc_file.ciphertext, key=file_key.key_bytes, encoder=HexEncoder).decode()
        if not hmac.compare_digest(expected, enc_file.merkle_hash):
            raise IntegrityError("Merkle hash invalide — tampering détecté !")
        box = SecretBox(file_key.key_bytes)
        try:
            return box.decrypt(enc_file.ciphertext, nonce=enc_file.nonce)
        except nacl.exceptions.CryptoError as e:
            raise IntegrityError(f"Tag invalide — données corrompues : {e}")

    @staticmethod
    def _create_shards(data: bytes, n_shards=3) -> Dict[int, bytes]:
        chunk_size = (len(data) + n_shards - 2) // (n_shards - 1)
        shards = {}
        parity = bytearray(chunk_size)
        for i in range(n_shards - 1):
            chunk = data[i * chunk_size:(i + 1) * chunk_size].ljust(chunk_size, b'\x00')
            shards[i] = chunk
            for j, b in enumerate(chunk):
                parity[j] ^= b
        shards[n_shards - 1] = bytes(parity)
        return shards

    @staticmethod
    def reconstruct_from_shards(shards: Dict[int, bytes], n_shards: int, original_size: int) -> bytes:
        if len(shards) == n_shards:
            return (b"".join(shards[i] for i in range(n_shards - 1)))[:original_size]
        missing = set(range(n_shards)) - set(shards.keys())
        if len(missing) > 1:
            raise StorageError(f"Trop de shards manquants : {missing}")
        if missing == {n_shards - 1}:
            return (b"".join(shards[i] for i in range(n_shards - 1)))[:original_size]
        missing_idx = list(missing)[0]
        ref = next(iter(shards.values()))
        parity = bytearray(len(ref))
        for shard in shards.values():
            for j, b in enumerate(shard):
                parity[j] ^= b
        shards[missing_idx] = bytes(parity)
        return (b"".join(shards[i] for i in range(n_shards - 1)))[:original_size]


if __name__ == "__main__":
    print("=== Test crypto_engine ===")

    fk = FileKey.generate("test-001")
    data = b"Bonjour projet 4 zero trust!"
    enc = E2EEncryption.encrypt_file(data, fk)
    print(f"Original  : {data}")
    print(f"Chiffre   : {enc.ciphertext[:20]}...")
    print(f"Merkle    : {enc.merkle_hash[:30]}...")
    print(f"Shards    : {len(enc.shards)}")

    dec = E2EEncryption.decrypt_file(enc, fk)
    assert dec == data
    print(f"Dechiffre : {dec}")
    print("OK tout fonctionne !")