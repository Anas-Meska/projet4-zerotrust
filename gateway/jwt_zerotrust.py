from nacl.signing import SigningKey, VerifyKey
from nacl.encoding import HexEncoder
from nacl.utils import random as nacl_random
import nacl.exceptions
import jwt as pyjwt
import json, time, secrets
from dataclasses import dataclass
from typing import Dict, Optional

JWT_SECRET = b"projet4-zero-trust-secret-key-32b"
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_SECONDS = 300  # 5 minutes

_revoked_tokens: set = set()
_authorized_nodes: Dict[str, dict] = {}


@dataclass
class ZeroTrustToken:
    token: str
    node_id: str
    issued_at: float
    expires_at: float
    pop_nonce: str
    permissions: list


class AuthenticationError(Exception):
    pass

class AuthorizationError(Exception):
    pass


def register_node(node_id, verify_key_hex, public_key_hex, permissions=None):
    _authorized_nodes[node_id] = {
        "node_id": node_id,
        "verify_key_hex": verify_key_hex,
        "public_key_hex": public_key_hex,
        "permissions": permissions or ["read", "write", "list"],
        "registered_at": time.time()
    }
    print(f"[ZeroTrust] Noeud enregistre : {node_id}")


def is_node_authorized(node_id):
    return node_id in _authorized_nodes


def issue_token(node_id, pop_signature, pop_data):
    if not is_node_authorized(node_id):
        raise AuthenticationError(f"Noeud non autorise : {node_id}")

    node_info = _authorized_nodes[node_id]
    verify_key = VerifyKey(bytes.fromhex(node_info["verify_key_hex"]))

    try:
        verify_key.verify(pop_data, pop_signature)
    except nacl.exceptions.BadSignatureError:
        raise AuthenticationError(f"Signature invalide pour {node_id}")

    try:
        pop_json = json.loads(pop_data)
        age = time.time() - pop_json["timestamp"]
        if age > 60:
            raise AuthenticationError(f"Preuve expirée (age: {age:.0f}s)")
        pop_nonce = pop_json["nonce"]
    except (json.JSONDecodeError, KeyError) as e:
        raise AuthenticationError(f"Format de preuve invalide: {e}")

    if pop_nonce in _revoked_tokens:
        raise AuthenticationError("Nonce deja utilise — replay attack !")
    _revoked_tokens.add(pop_nonce)

    now = time.time()
    payload = {
        "sub": node_id,
        "iat": int(now),
        "exp": int(now + JWT_EXPIRY_SECONDS),
        "permissions": node_info["permissions"],
        "pop_nonce": pop_nonce,
        "jti": secrets.token_hex(16),
        "zt_version": "1.0"
    }

    token = pyjwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return ZeroTrustToken(
        token=token,
        node_id=node_id,
        issued_at=now,
        expires_at=now + JWT_EXPIRY_SECONDS,
        pop_nonce=pop_nonce,
        permissions=node_info["permissions"]
    )


def verify_token(token, required_permission=None):
    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except pyjwt.ExpiredSignatureError:
        raise AuthenticationError("Token expire — re-authentification requise")
    except pyjwt.InvalidTokenError as e:
        raise AuthenticationError(f"Token invalide : {e}")

    jti = payload.get("jti")
    if jti and jti in _revoked_tokens:
        raise AuthenticationError("Token revoque")

    node_id = payload.get("sub")
    if not is_node_authorized(node_id):
        raise AuthenticationError(f"Noeud {node_id} plus autorise")

    if required_permission:
        if required_permission not in payload.get("permissions", []):
            raise AuthorizationError(f"Permission '{required_permission}' manquante")

    return payload


def revoke_token(jti):
    _revoked_tokens.add(jti)


if __name__ == "__main__":
    print("=== Test JWT Zero-Trust ===")

    sk = SigningKey.generate()
    vk = sk.verify_key
    node_id = "node-test-01"

    register_node(
        node_id=node_id,
        verify_key_hex=vk.encode(HexEncoder).decode(),
        public_key_hex="0" * 64,
        permissions=["read", "write", "list"]
    )

    pop_data = json.dumps({
        "node_id": node_id,
        "timestamp": time.time(),
        "nonce": secrets.token_hex(16)
    }).encode()
    signature = sk.sign(pop_data).signature

    print("[1] Emission du token...")
    zt = issue_token(node_id, signature, pop_data)
    print(f"    Token : {zt.token[:50]}...")
    print(f"    Expire dans : {JWT_EXPIRY_SECONDS}s")

    print("[2] Verification du token...")
    payload = verify_token(zt.token, required_permission="write")
    print(f"    Noeud identifie : {payload['sub']}")

    print("[3] Test replay attack...")
    try:
        issue_token(node_id, signature, pop_data)
        print("    ECHEC : replay non detecte !")
    except AuthenticationError as e:
        print(f"    Replay bloque : {e}")

    print("OK tout fonctionne !")