import os, sys, json, time, base64, secrets, asyncio
from pathlib import Path
from typing import Dict, List, Optional
import httpx

sys.path.insert(0, str(Path(__file__).parent.parent))

from nacl.signing import SigningKey
from nacl.public import PrivateKey
from nacl.encoding import HexEncoder
from nacl.hash import blake2b

from crypto.crypto_engine import FileKey, E2EEncryption, EncryptedFile, IntegrityError, StorageError
from gateway.jwt_zerotrust import register_node, issue_token, AuthenticationError


class KeyStore:
    def __init__(self, path="keystore.json"):
        self.path = Path(path)
        self._store: Dict[str, str] = {}
        self._load()

    def _load(self):
        if self.path.exists():
            self._store = json.loads(self.path.read_text())

    def save(self, file_id, file_key):
        self._store[file_id] = file_key.to_b64()
        self.path.write_text(json.dumps(self._store, indent=2))

    def load(self, file_id) -> Optional[FileKey]:
        if file_id not in self._store:
            return None
        key_bytes = base64.urlsafe_b64decode(self._store[file_id])
        return FileKey(key_bytes=key_bytes, file_id=file_id, created_at=0.0)

    def list_files(self):
        return list(self._store.keys())


class ZeroTrustStorageClient:
    def __init__(self, node_urls: List[str], client_id="client-001"):
        self.node_urls = node_urls
        self.client_id = client_id
        self.keystore = KeyStore()
        self.signing_key = SigningKey.generate()
        self.private_key = PrivateKey.generate()
        self._token = None
        self._token_expires = 0
        print(f"[Client] Initialise : {client_id}")
        print(f"[Client] Noeuds     : {node_urls}")

    def register(self):
        register_node(
            node_id=self.client_id,
            verify_key_hex=self.signing_key.verify_key.encode(HexEncoder).decode(),
            public_key_hex=self.private_key.public_key.encode(HexEncoder).decode(),
            permissions=["read", "write", "list"]
        )

    def _get_token(self):
        if self._token and time.time() < self._token_expires - 60:
            return self._token
        pop_data = json.dumps({
            "node_id": self.client_id,
            "timestamp": time.time(),
            "nonce": secrets.token_hex(16)
        }).encode()
        sig = self.signing_key.sign(pop_data).signature
        zt = issue_token(self.client_id, sig, pop_data)
        self._token = zt.token
        self._token_expires = zt.expires_at
        return self._token

    def _headers(self):
        return {"Authorization": f"Bearer {self._get_token()}"}

    @staticmethod
    def _shard_hash(data):
        return blake2b(data, encoder=HexEncoder).decode()

    def _save_manifest(self, file_id, manifest):
        Path("manifests").mkdir(exist_ok=True)
        (Path("manifests") / f"{file_id}.json").write_text(json.dumps(manifest, indent=2))

    def _load_manifest(self, file_id):
        p = Path("manifests") / f"{file_id}.json"
        return json.loads(p.read_text()) if p.exists() else None

    async def upload(self, file_path: str, file_id: str = None) -> dict:
        path = Path(file_path)
        data = path.read_bytes()
        file_id = file_id or f"file-{secrets.token_hex(6)}"
        print(f"\n[Upload] {path.name} ({len(data)} bytes) → {file_id}")

        # Chiffrement côté client
        fk = FileKey.generate(file_id)
        enc = E2EEncryption.encrypt_file(data, fk)
        print(f"[Upload] Chiffre  : {enc.encrypted_size} bytes")
        print(f"[Upload] Merkle   : {enc.merkle_hash[:30]}...")
        print(f"[Upload] Shards   : {len(enc.shards)}")

        # Envoi des shards sur les noeuds
        shard_map = {}
        async with httpx.AsyncClient(timeout=30.0) as http:
            for shard_id, shard_data in enc.shards.items():
                node_url = self.node_urls[shard_id % len(self.node_urls)]
                shard_hash = self._shard_hash(shard_data)
                payload = {
                    "file_id": file_id,
                    "shard_id": shard_id,
                    "shard_data_b64": base64.urlsafe_b64encode(shard_data).decode(),
                    "merkle_hash": shard_hash,
                    "total_shards": len(enc.shards),
                    "original_file_size": enc.original_size,
                    "metadata": {"nonce_b64": base64.urlsafe_b64encode(enc.nonce).decode()}
                }
                try:
                    r = await http.post(f"{node_url}/shard/upload", json=payload, headers=self._headers())
                    status = "OK" if r.status_code == 200 else f"ERREUR {r.status_code}"
                except httpx.ConnectError:
                    status = "NOEUD INACCESSIBLE"
                print(f"[Upload] Shard {shard_id} → {node_url} : {status}")
                shard_map[str(shard_id)] = node_url

        # Sauvegarder la clé et le manifest
        self.keystore.save(file_id, fk)
        manifest = {
            "file_id": file_id,
            "original_name": path.name,
            "original_size": enc.original_size,
            "encrypted_size": enc.encrypted_size,
            "merkle_hash": enc.merkle_hash,
            "nonce_b64": base64.urlsafe_b64encode(enc.nonce).decode(),
            "shard_map": shard_map,
            "shard_hashes": {str(k): self._shard_hash(v) for k, v in enc.shards.items()},
            "uploaded_at": time.time()
        }
        self._save_manifest(file_id, manifest)
        print(f"[Upload] Termine ✓")
        return manifest

    async def download(self, file_id: str, output_path: str = None) -> bytes:
        manifest = self._load_manifest(file_id)
        if not manifest:
            raise StorageError(f"Manifest non trouve pour {file_id}")
        fk = self.keystore.load(file_id)
        if not fk:
            raise StorageError(f"Cle non trouvee pour {file_id}")

        print(f"\n[Download] {file_id} ({manifest['original_name']})")

        shards = {}
        async with httpx.AsyncClient(timeout=30.0) as http:
            for shard_id_str, node_url in manifest["shard_map"].items():
                shard_id = int(shard_id_str)
                try:
                    r = await http.get(f"{node_url}/shard/{file_id}/{shard_id}", headers=self._headers())
                    if r.status_code == 200:
                        shard_bytes = base64.urlsafe_b64decode(r.json()["shard_data_b64"])
                        shards[shard_id] = shard_bytes
                        print(f"[Download] Shard {shard_id} recupere ✓")
                    else:
                        print(f"[Download] Shard {shard_id} erreur {r.status_code}")
                except httpx.ConnectError:
                    print(f"[Download] Shard {shard_id} noeud inaccessible")

        if len(shards) < 2:
            raise StorageError("Pas assez de shards disponibles")

        ciphertext = E2EEncryption.reconstruct_from_shards(
            shards, len(manifest["shard_map"]), manifest["encrypted_size"]
        )

        import copy
        enc_file = EncryptedFile(
            file_id=file_id,
            ciphertext=ciphertext,
            nonce=base64.urlsafe_b64decode(manifest["nonce_b64"]),
            tag=ciphertext[-16:],
            merkle_hash=manifest["merkle_hash"],
            original_size=manifest["original_size"],
            encrypted_size=manifest["encrypted_size"],
            shards=shards
        )

        plaintext = E2EEncryption.decrypt_file(enc_file, fk)
        print(f"[Download] Dechiffre ✓ ({len(plaintext)} bytes)")

        if output_path:
            Path(output_path).write_bytes(plaintext)
            print(f"[Download] Sauvegarde : {output_path}")

        return plaintext


async def demo():
    NODES = [
        "http://localhost:8001",
        "http://localhost:8002",
        "http://localhost:8003",
    ]

    client = ZeroTrustStorageClient(NODES, "demo-client")
    client.register()

    # Créer un fichier test
    test_file = "test_upload.txt"
    Path(test_file).write_bytes(b"Fichier confidentiel - Projet 4 Zero Trust!\n" * 50)

    # Upload
    manifest = await client.upload(test_file, file_id="demo-001")

    # Download
    data = await client.download("demo-001", "test_downloaded.txt")
    original = Path(test_file).read_bytes()
    assert data == original
    print("\n✓ Upload + Download + Dechiffrement OK !")
    print(f"✓ Fichier identique : {len(data)} bytes")


if __name__ == "__main__":
    asyncio.run(demo())