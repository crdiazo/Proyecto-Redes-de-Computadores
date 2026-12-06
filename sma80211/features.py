"""Extracción de características por ventana de tiempo y por BSSID.

Cada ventana (por defecto 1 s) y cada red (BSSID) produce un vector con dos
grupos de características:

* DEAUTH_FEATURES  -> CVE-2026-26048 (desautenticación sin PMF)
* FRAG_FEATURES    -> CVE-2025-27558 (FragAttack / A-MSDU en redes mesh)
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from .frames import BEACON, BROADCAST, DEAUTH, DISASSOC

WINDOW_S = 1.0

DEAUTH_FEATURES = [
    "n_deauth", "n_disassoc", "deauth_rate", "deauth_ratio_mgmt",
    "bcast_ratio", "n_reason_codes", "n_targets", "rssi_std_deauth",
    "rssi_gap", "seq_gap", "pmf_required",
]
FRAG_FEATURES = [
    "n_data", "n_frag", "frag_ratio", "n_amsdu", "amsdu_ratio", "n_4addr",
    "amsdu_on_4addr", "mixed_prot_groups", "orphan_frags", "plain_frag_ratio",
]
ALL_FEATURES = DEAUTH_FEATURES + FRAG_FEATURES

# Etiquetas crudas (AWID3 o laboratorio) -> clase del proyecto
LABEL_MAP = {
    "normal": "normal",
    "deauth": "deauth", "disas": "deauth", "disassoc": "deauth",
    "frag": "frag", "fragattack": "frag",
}


def map_label(raw: str) -> str:
    return LABEL_MAP.get(str(raw).strip().lower(), "other")


def _seq_distance(a: np.ndarray, b: float) -> float:
    """Distancia media entre números de secuencia (módulo 4096)."""
    if len(a) == 0:
        return 0.0
    d = np.abs(a - b) % 4096
    return float(np.mean(np.minimum(d, 4096 - d)))


def window_features(g: pd.DataFrame, pmf_known: float = 0.0, window_s: float = WINDOW_S) -> dict:
    """Calcula el vector de características de un grupo (una ventana, un BSSID)."""
    st = g["subtype"].values
    is_deauth, is_disas = st == DEAUTH, st == DISASSOC
    kill = g[is_deauth | is_disas]
    beacons = g[st == BEACON]
    mgmt = g[st < 0x10]
    data = g[(st >= 0x20) & (st < 0x30)]

    beacon_rssi = beacons["rssi"].mean() if len(beacons) else np.nan
    kill_rssi = kill["rssi"].mean() if len(kill) else np.nan
    rssi_gap = 0.0 if np.isnan(beacon_rssi) or np.isnan(kill_rssi) else abs(kill_rssi - beacon_rssi)
    beacon_seq = float(beacons["seq"].median()) if len(beacons) else None
    seq_gap = _seq_distance(kill["seq"].values, beacon_seq) if beacon_seq is not None else 0.0
    # Estado PMF: el de las balizas de esta ventana; si no hubo balizas, el último conocido
    pmf = float(beacons["mfpr"].max()) if len(beacons) else pmf_known

    frags = data[(data["frag"] > 0) | (data["more_frag"] > 0)]
    mixed = orphan = 0
    if len(frags):
        for _, fg in frags.groupby(["sa", "seq"]):
            if fg["protected"].nunique() > 1:
                mixed += 1        # fragmentos de una misma trama con y sin cifrado
            if fg["frag"].min() > 0:
                orphan += 1       # fragmentos sin el fragmento inicial
    n_data = len(data)

    return {
        "n_deauth": int(is_deauth.sum()),
        "n_disassoc": int(is_disas.sum()),
        "deauth_rate": len(kill) / window_s,
        "deauth_ratio_mgmt": len(kill) / max(len(mgmt), 1),
        "bcast_ratio": float((kill["da"] == BROADCAST).mean()) if len(kill) else 0.0,
        "n_reason_codes": int(kill["reason"].nunique()),
        "n_targets": int(kill["da"].nunique()),
        "rssi_std_deauth": float(kill["rssi"].std()) if len(kill) > 1 else 0.0,
        "rssi_gap": float(rssi_gap),
        "seq_gap": float(seq_gap),
        "pmf_required": float(pmf),
        "n_data": n_data,
        "n_frag": len(frags),
        "frag_ratio": len(frags) / max(n_data, 1),
        "n_amsdu": int((data["amsdu"] > 0).sum()),
        "amsdu_ratio": float((data["amsdu"] > 0).mean()) if n_data else 0.0,
        "n_4addr": int((data["ds"] == 3).sum()),
        "amsdu_on_4addr": int(((data["amsdu"] > 0) & (data["ds"] == 3)).sum()),
        "mixed_prot_groups": mixed,
        "orphan_frags": orphan,
        "plain_frag_ratio": float((frags["protected"] == 0).mean()) if len(frags) else 0.0,
    }


def network_key(df: pd.DataFrame) -> pd.Series:
    """BSSID de la trama; en tramas de 4 direcciones (mesh) sin BSSID, el emisor."""
    return df["bssid"].where(df["bssid"] != "", df["sa"])


def build_dataset(frames: pd.DataFrame, window_s: float = WINDOW_S) -> pd.DataFrame:
    """Convierte tramas normalizadas en un dataset de ventanas etiquetadas."""
    df = frames.copy()
    df["win"] = np.floor(df["ts"] / window_s).astype(np.int64)
    df["net"] = network_key(df)
    df["cls"] = df["label"].map(map_label)
    pmf_state: dict[str, float] = {}
    rows = []
    for (win, net), g in df.groupby(["win", "net"], sort=True):
        if net == "" or net == BROADCAST:
            continue
        feats = window_features(g, pmf_state.get(net, 0.0), window_s)
        pmf_state[net] = feats["pmf_required"]
        attacks = g.loc[g["cls"].isin(["deauth", "frag"]), "cls"]
        cls = attacks.mode().iat[0] if len(attacks) else (
            "other" if (g["cls"] == "other").all() else "normal")
        rows.append({"win": win, "net": net, **feats, "label": cls})
    return pd.DataFrame(rows)
