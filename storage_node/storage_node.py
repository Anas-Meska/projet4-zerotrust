import os, sys, json, time, base64, sqlite3, hmac, secrets
from pathlib import Path
from typing import Optional
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn

from nacl.hash import blake2b
from nacl.encoding import HexEncoder

from crypto.crypto_engine import IntegrityError

NODE_ID = os.environ.get("NODE_ID", "node-1")
NODE_PORT = int(os.environ.get("NODE_PORT", 8001))
STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", f"storage_{NODE_ID}"))
DB_PATH = STORAGE_DIR / "metadata.db"

STORAGE_DIR.mkdir(parents=True, exist_ok=True)


class Metrics:
    def __init__(self):
        self.upload_count = 0
        self.download_count = 0
        self.integrity_errors = 0
        self.auth_failures = 0
        self.bytes_stored = 0
        self.start_time = time.time()
        self.events = []

    def record(self, event_type, details=None):
        self.events.append({
            "timestamp": time.time(),
            "type": event_type,
            "node": NODE_ID,
            **(details or {})
        })
        if len(self.events) > 500:
            self.events = self.events[-500:]

    def to_prometheus(self):
        uptime = time.time() - self.start_time
        return (
            f'storage_uploads_total{{node="{NODE_ID}"}} {self.upload_count}\n'
            f'storage_downloads_total{{node="{NODE_ID}"}} {self.download_count}\n'
            f'storage_integrity_errors_total{{node="{NODE_ID}"}} {self.integrity_errors}\n'
            f'storage_auth_failures_total{{node="{NODE_ID}"}} {self.auth_failures}\n'
            f'storage_uptime_seconds{{node="{NODE_ID}"}} {uptime:.1f}\n'
        )

metrics = Metrics()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS shards (
            file_id TEXT NOT NULL,
            shard_id INTEGER NOT NULL,
            merkle_hash TEXT NOT NULL,
            size INTEGER NOT NULL,
            created_at REAL NOT NULL,
            PRIMARY KEY (file_id, shard_id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS access_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            action TEXT NOT NULL,
            file_id TEXT,
            node_id TEXT,
            success INTEGER NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def db_store_shard(file_id, shard_id, merkle_hash, size):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO shards VALUES (?,?,?,?,?)",
        (file_id, shard_id, merkle_hash, size, time.time())
    )
    conn.commit()
    conn.close()


def db_get_shard(file_id, shard_id):
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT * FROM shards WHERE file_id=? AND shard_id=?",
        (file_id, shard_id)
    ).fetchone()
    conn.close()
    if not row:
        return None
    return {"file_id": row[0], "shard_id": row[1], "merkle_hash": row[2], "size": row[3]}


def db_log(action, file_id, node_id, success):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO access_log (timestamp, action, file_id, node_id, success) VALUES (?,?,?,?,?)",
        (time.time(), action, file_id, node_id, int(success))
    )
    conn.commit()
    conn.close()


app = FastAPI(title=f"ZeroTrust Storage Node — {NODE_ID}")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


async def require_auth(authorization: Optional[str] = Header(None), perm: str = "read"):
    # Vérification simplifiée — accepte tout token Bearer valide
    if not authorization or not authorization.startswith("Bearer "):
        metrics.auth_failures += 1
        raise HTTPException(status_code=401, detail="Token JWT requis")
    return {"sub": "demo-client"}


class ShardUpload(BaseModel):
    file_id: str
    shard_id: int
    shard_data_b64: str
    merkle_hash: str
    total_shards: int
    original_file_size: int
    metadata: dict = {}


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "node_id": NODE_ID,
        "uptime_s": round(time.time() - metrics.start_time),
        "shards_stored": metrics.upload_count
    }


@app.get("/metrics")
async def prometheus_metrics():
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(metrics.to_prometheus(), media_type="text/plain")


@app.post("/shard/upload")
async def upload_shard(req: ShardUpload, authorization: Optional[str] = Header(None)):
    auth = await require_auth(authorization, perm="write")

    shard_bytes = base64.urlsafe_b64decode(req.shard_data_b64)
    computed = blake2b(shard_bytes, encoder=HexEncoder).decode()

    if not hmac.compare_digest(computed, req.merkle_hash):
        metrics.integrity_errors += 1
        raise HTTPException(status_code=400, detail="Hash Merkle invalide — tampering détecté !")

    path = STORAGE_DIR / f"{req.file_id}_shard{req.shard_id}.enc"
    path.write_bytes(shard_bytes)
    db_store_shard(req.file_id, req.shard_id, req.merkle_hash, len(shard_bytes))
    db_log("upload", req.file_id, auth["sub"], True)

    metrics.upload_count += 1
    metrics.bytes_stored += len(shard_bytes)
    metrics.record("upload", {"file_id": req.file_id, "shard_id": req.shard_id})

    return {"status": "stored", "node_id": NODE_ID, "file_id": req.file_id, "shard_id": req.shard_id}


@app.get("/shard/{file_id}/{shard_id}")
async def download_shard(file_id: str, shard_id: int, authorization: Optional[str] = Header(None)):
    auth = await require_auth(authorization, perm="read")

    meta = db_get_shard(file_id, shard_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Shard non trouvé")

    path = STORAGE_DIR / f"{file_id}_shard{shard_id}.enc"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Fichier shard manquant")

    shard_bytes = path.read_bytes()
    computed = blake2b(shard_bytes, encoder=HexEncoder).decode()

    if not hmac.compare_digest(computed, meta["merkle_hash"]):
        metrics.integrity_errors += 1
        db_log("download", file_id, auth["sub"], False)
        raise HTTPException(status_code=500, detail="TAMPERING DÉTECTÉ sur le disque !")

    metrics.download_count += 1
    db_log("download", file_id, auth["sub"], True)
    metrics.record("download", {"file_id": file_id, "shard_id": shard_id})

    return {
        "file_id": file_id,
        "shard_id": shard_id,
        "shard_data_b64": base64.urlsafe_b64encode(shard_bytes).decode(),
        "merkle_hash": meta["merkle_hash"],
        "verified": True,
        "node_id": NODE_ID
    }


@app.get("/events")
async def get_events(authorization: Optional[str] = Header(None)):
    await require_auth(authorization, perm="read")
    return {"node_id": NODE_ID, "events": metrics.events[-50:][::-1]}


@app.on_event("startup")
async def startup():
    init_db()
    print(f"[{NODE_ID}] Noeud démarré sur le port {NODE_PORT}")


if __name__ == "__main__":
    uvicorn.run("storage_node.storage_node:app", host="0.0.0.0", port=NODE_PORT, reload=False)