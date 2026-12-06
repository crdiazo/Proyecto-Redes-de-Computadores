"""Carga de tramas IEEE 802.11 en un formato normalizado.

Fuentes soportadas (todas de solo lectura / captura pasiva):
  * Archivo pcap/pcapng leído con tshark.
  * Interfaz en modo monitor leída con tshark (captura pasiva en vivo).
  * CSV del dataset AWID3 (columnas con nombres de campos de Wireshark).

Todas producen filas con las columnas de NORMALIZED_COLUMNS, para que el
resto del sistema no dependa de la fuente.
"""
from __future__ import annotations

import csv
import subprocess
from typing import Iterator

import pandas as pd

# Subtipos de trama (valor de wlan.fc.type_subtype en Wireshark)
BEACON = 0x08
DISASSOC = 0x0A
DEAUTH = 0x0C
DATA = 0x20
QOS_DATA = 0x28
BROADCAST = "ff:ff:ff:ff:ff:ff"

# Columna normalizada -> campo de Wireshark/tshark.
# AWID3-CSV usa estos mismos nombres; si tu versión difiere, ajusta aquí.
FIELD_MAP = {
    "ts": "frame.time_epoch",
    "subtype": "wlan.fc.type_subtype",
    "sa": "wlan.sa",
    "da": "wlan.da",
    "bssid": "wlan.bssid",
    "seq": "wlan.seq",
    "frag": "wlan.frag",
    "more_frag": "wlan.fc.frag",
    "protected": "wlan.fc.protected",
    "ds": "wlan.fc.ds",
    "rssi": "radiotap.dbm_antsignal",
    "reason": "wlan.fixed.reason_code",
    "amsdu": "wlan.qos.amsdupresent",
    "mfpc": "wlan.rsn.capabilities.mfpc",
    "mfpr": "wlan.rsn.capabilities.mfpr",
}
NORMALIZED_COLUMNS = list(FIELD_MAP) + ["label"]
NUMERIC = ["ts", "subtype", "seq", "frag", "more_frag", "protected", "ds",
           "rssi", "reason", "amsdu", "mfpc", "mfpr"]


def _to_num(value) -> float:
    """Convierte '0x000c', 'True', '-45,-46' o '' a número."""
    if value is None:
        return 0.0
    s = str(value).strip()
    if s == "" or s.lower() in ("nan", "none", "?"):
        return 0.0
    if s.lower() in ("true", "set"):
        return 1.0
    if s.lower() in ("false", "not set"):
        return 0.0
    s = s.split(",")[0]  # tshark puede repetir el campo (varias antenas)
    try:
        return float(int(s, 0)) if s.lower().startswith("0x") else float(s)
    except ValueError:
        return 0.0


def normalize(df: pd.DataFrame, label_col: str | None = None) -> pd.DataFrame:
    """Renombra columnas de Wireshark a las normalizadas y limpia tipos."""
    out = pd.DataFrame()
    for norm, field in FIELD_MAP.items():
        out[norm] = df[field] if field in df.columns else 0
    for c in NUMERIC:
        out[c] = out[c].map(_to_num)
    for c in ("sa", "da", "bssid"):
        out[c] = out[c].fillna("").astype(str).str.lower()
    out["label"] = df[label_col].astype(str) if label_col and label_col in df.columns else "normal"
    return out.sort_values("ts").reset_index(drop=True)


def load_awid3_csv(path: str, label_col: str = "Label", nrows: int | None = None) -> pd.DataFrame:
    """Carga un CSV de AWID3 (o cualquier CSV con nombres de campos de Wireshark)."""
    df = pd.read_csv(path, nrows=nrows, low_memory=False)
    return normalize(df, label_col)


def _tshark_cmd(source: list[str]) -> list[str]:
    cmd = ["tshark", "-l", "-n", *source, "-T", "fields",
           "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    for field in FIELD_MAP.values():
        cmd += ["-e", field]
    return cmd


def iter_tshark(pcap: str | None = None, interface: str | None = None) -> Iterator[dict]:
    """Itera tramas normalizadas desde un pcap o una interfaz en modo monitor.

    La captura en vivo es pasiva: tshark solo escucha, no transmite nada.
    """
    if not (pcap or interface):
        raise ValueError("Indica pcap o interface")
    source = ["-r", pcap] if pcap else ["-i", interface]
    proc = subprocess.Popen(_tshark_cmd(source), stdout=subprocess.PIPE, text=True)
    reader = csv.DictReader(proc.stdout)
    inverse = {v: k for k, v in FIELD_MAP.items()}
    for row in reader:
        rec = {inverse[k]: v for k, v in row.items() if k in inverse}
        for c in NUMERIC:
            rec[c] = _to_num(rec.get(c))
        for c in ("sa", "da", "bssid"):
            rec[c] = (rec.get(c) or "").lower()
        rec["label"] = "unknown"
        yield rec


def apply_interval_labels(df: pd.DataFrame, labels_csv: str) -> pd.DataFrame:
    """Etiqueta capturas propias con un CSV de intervalos: start,end,label (epoch)."""
    intervals = pd.read_csv(labels_csv)
    df = df.copy()
    df["label"] = "normal"
    for _, r in intervals.iterrows():
        mask = (df["ts"] >= r["start"]) & (df["ts"] <= r["end"])
        df.loc[mask, "label"] = r["label"]
    return df
