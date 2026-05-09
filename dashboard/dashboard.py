import streamlit as st
import httpx
import time
from datetime import datetime

st.set_page_config(
    page_title="ZeroTrust Storage Dashboard",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Stockage Distribué Zero-Trust — Dashboard")
st.caption(f"Mis à jour : {datetime.now().strftime('%H:%M:%S')}")

NODE_URLS = {
    "node-1": "http://localhost:8001",
    "node-2": "http://localhost:8002",
    "node-3": "http://localhost:8003",
}

# Statut des noeuds
st.markdown("## Statut des Noeuds")
cols = st.columns(3)

for i, (node_id, url) in enumerate(NODE_URLS.items()):
    with cols[i]:
        try:
            r = httpx.get(f"{url}/health", timeout=2.0)
            data = r.json()
            st.success(f"ONLINE — {node_id}")
            st.metric("Uptime", f"{data['uptime_s']}s")
            st.metric("Shards stockes", data['shards_stored'])
        except Exception:
            st.error(f"OFFLINE — {node_id}")
            st.metric("Uptime", "—")
            st.metric("Shards stockes", "—")

# Metriques globales
st.markdown("---")
st.markdown("## Metriques de Securite")

total_uploads = 0
total_downloads = 0
total_errors = 0
total_auth_fail = 0

for node_id, url in NODE_URLS.items():
    try:
        r = httpx.get(f"{url}/metrics", timeout=2.0)
        for line in r.text.splitlines():
            if line.startswith("#"):
                continue
            if "uploads_total" in line:
                total_uploads += int(float(line.split()[-1]))
            elif "downloads_total" in line:
                total_downloads += int(float(line.split()[-1]))
            elif "integrity_errors" in line:
                total_errors += int(float(line.split()[-1]))
            elif "auth_failures" in line:
                total_auth_fail += int(float(line.split()[-1]))
    except Exception:
        pass

m1, m2, m3, m4 = st.columns(4)
m1.metric("Uploads totaux", total_uploads)
m2.metric("Downloads totaux", total_downloads)
m3.metric("Erreurs integrite", total_errors)
m4.metric("Echecs auth", total_auth_fail)

# Evenements recents
st.markdown("---")
st.markdown("## Evenements Recents")

all_events = []
for node_id, url in NODE_URLS.items():
    try:
        r = httpx.get(
            f"{url}/events",
            headers={"Authorization": "Bearer demo-token"},
            timeout=2.0
        )
        if r.status_code == 200:
            events = r.json().get("events", [])
            all_events.extend(events)
    except Exception:
        pass

if all_events:
    all_events.sort(key=lambda x: x["timestamp"], reverse=True)
    for ev in all_events[:20]:
        ts = datetime.fromtimestamp(ev["timestamp"]).strftime("%H:%M:%S")
        etype = ev.get("type", "?")
        node = ev.get("node", "?")
        file_id = ev.get("file_id", "")
        if etype == "upload":
            st.write(f"`{ts}` Upload — noeud `{node}` — fichier `{file_id}`")
        elif etype == "download":
            st.write(f"`{ts}` Download — noeud `{node}` — fichier `{file_id}`")
        elif etype == "tampering":
            st.error(f"`{ts}` TAMPERING DETECTE — noeud `{node}` — fichier `{file_id}`")
        else:
            st.write(f"`{ts}` {etype} — noeud `{node}`")
else:
    st.info("Aucun evenement. Lance un upload depuis le client !")

# Simulation d'attaques
st.markdown("---")
st.markdown("## Simulation d'Attaques")

col1, col2 = st.columns(2)

with col1:
    st.markdown("### Eavesdropping")
    st.write("Un attaquant intercepte le trafic reseau.")
    st.write("Resultat : il ne voit que des bytes chiffres. Sans la cle, les donnees sont illisibles.")
    if st.button("Simuler Eavesdropping"):
        st.code("Shard intercepte : a3f2...9d41 (AES-256-GCM)\nSans cle -> illisible")

with col2:
    st.markdown("### Tampering")
    st.write("Un attaquant modifie un shard sur le disque.")
    st.write("Resultat : le hash Merkle ne correspond plus, erreur detectee immediatement.")
    if st.button("Simuler Tampering"):
        st.error("IntegrityError: Merkle hash invalide — tampering detecte !")

st.markdown("---")
st.markdown("### Replay Attack")
st.write("Un attaquant rejoue un ancien token JWT.")
st.write("Resultat : le nonce est en blacklist, token rejete immediatement.")
if st.button("Simuler Replay Attack"):
    st.error("AuthenticationError: Nonce deja utilise — replay attack bloquee !")

# Architecture
st.markdown("---")
st.markdown("## Architecture Zero-Trust")
st.code("""
Client  (chiffrement E2E AES-256-GCM)
    |
    |  JWT proof-of-possession Ed25519
    |
Zero-Trust Gateway
    |  Tokens 5min max + Nonce anti-replay
    |
    +----------+----------+
    |          |          |
 Noeud-1   Noeud-2   Noeud-3
 Shard 0   Shard 1   Shard 2 (parite XOR)
 chiffre   chiffre   chiffre
 +Merkle   +Merkle   +Merkle

Si 1 noeud tombe -> reconstruction depuis les 2 autres
""")

# Auto-refresh
time.sleep(2)
st.rerun()