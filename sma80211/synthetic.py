"""Generador de registros sintéticos para pruebas y para la demo sin hardware.

IMPORTANTE: esto NO crea ni transmite tramas. Solo produce filas de una tabla
con la misma forma que la salida de tshark, con distribuciones estadísticas
aproximadas, para probar el pipeline (extracción -> modelo -> agentes).
Los resultados del informe deben salir de AWID3 o de capturas reales del
laboratorio; las métricas sobre datos sintéticos solo validan el software.

Escenarios (los mismos de la metodología):
  E1 normal | E2 deauth sin PMF | E3 deauth con PMF | E4 patrón FragAttack mesh | E5 mixto
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from .frames import BEACON, BROADCAST, DEAUTH, DISASSOC, QOS_DATA

AP = "02:00:00:00:00:01"
MESH_A, MESH_B = "02:00:00:00:0a:01", "02:00:00:00:0b:01"
CLIENTS = [f"02:00:00:00:01:{i:02x}" for i in range(1, 9)]


class _Gen:
    def __init__(self, seed: int):
        self.rng = np.random.default_rng(seed)
        self.rows: list[dict] = []
        self.ap_seq = 0
        self.mesh_seq = 0

    def add(self, **kw):
        base = dict(sa="", da="", bssid="", seq=0, frag=0, more_frag=0, protected=0,
                    ds=0, rssi=-50, reason=0, amsdu=0, mfpc=0, mfpr=0, label="normal")
        base.update(kw)
        self.rows.append(base)

    def background(self, t0: float, t1: float, pmf: bool):
        """Tráfico legítimo: balizas, datos de clientes, tráfico mesh y ruido benigno."""
        r = self.rng
        t = t0
        while t < t1:  # balizas cada 102,4 ms
            self.ap_seq = (self.ap_seq + 1) % 4096
            self.add(ts=t, subtype=BEACON, sa=AP, da=BROADCAST, bssid=AP, seq=self.ap_seq,
                     rssi=r.normal(-48, 2), mfpc=1 if pmf else 0, mfpr=1 if pmf else 0)
            t += 0.1024
        for _ in range(r.poisson(40 * (t1 - t0))):  # datos de infraestructura
            c = CLIENTS[r.integers(len(CLIENTS))]
            self.add(ts=r.uniform(t0, t1), subtype=QOS_DATA, sa=c, da=AP, bssid=AP,
                     seq=r.integers(4096), protected=1, ds=1, rssi=r.normal(-60, 6),
                     amsdu=int(r.random() < 0.15))
        for _ in range(r.poisson(25 * (t1 - t0))):  # enlace mesh legítimo (4 direcciones)
            self.mesh_seq = (self.mesh_seq + 1) % 4096
            self.add(ts=r.uniform(t0, t1), subtype=QOS_DATA, sa=MESH_A, da=MESH_B, bssid="",
                     seq=self.mesh_seq, protected=1, ds=3, rssi=r.normal(-55, 4),
                     amsdu=int(r.random() < 0.10))
        if r.random() < 0.15:  # fragmentación legítima ocasional: todo cifrado, empieza en 0
            t, s = r.uniform(t0, t1), r.integers(4096)
            for f in range(3):
                self.add(ts=t + f * 1e-3, subtype=QOS_DATA, sa=MESH_A, da=MESH_B, seq=s,
                         frag=f, more_frag=int(f < 2), protected=1, ds=3, rssi=-55)
        if r.random() < 0.05:  # un cliente que se desconecta de forma normal
            self.add(ts=r.uniform(t0, t1), subtype=DEAUTH, sa=CLIENTS[0], da=AP, bssid=AP,
                     seq=r.integers(4096), reason=3, rssi=r.normal(-60, 3))

    def deauth_pattern(self, t0: float, t1: float, label: str):
        """Firma estadística de desautenticación forjada (tasa, RSSI y secuencia anómalos)."""
        r = self.rng
        rate = r.choice([3, 8, 30, 120])  # incluye variantes de baja tasa, más difíciles
        for _ in range(r.poisson(rate * (t1 - t0))):
            da = BROADCAST if r.random() < 0.5 else CLIENTS[r.integers(len(CLIENTS))]
            self.add(ts=r.uniform(t0, t1), subtype=DEAUTH if r.random() < 0.85 else DISASSOC,
                     sa=AP, da=da, bssid=AP, seq=r.integers(4096), reason=int(r.choice([7, 1, 2])),
                     rssi=r.normal(-35, 8), label=label)

    def frag_pattern(self, t0: float, t1: float, label: str):
        """Firma estadística de FragAttack en mesh: fragmentos mixtos y A-MSDU en 4 direcciones."""
        r = self.rng
        for _ in range(r.poisson(6 * (t1 - t0))):
            t, s = r.uniform(t0, t1), r.integers(4096)
            n = r.integers(2, 4)
            start = int(r.random() < 0.4)  # a veces falta el fragmento inicial
            for f in range(start, n):
                self.add(ts=t + f * 1e-3, subtype=QOS_DATA, sa=MESH_A, da=MESH_B, seq=s, frag=f,
                         more_frag=int(f < n - 1), protected=int(r.random() < 0.5), ds=3,
                         amsdu=int(r.random() < 0.7), rssi=r.normal(-52, 5), label=label)


def generate(seconds_per_scenario: int = 120, seed: int = 7) -> pd.DataFrame:
    """Línea de tiempo con los cinco escenarios, alternando ráfagas de ataque y calma."""
    g = _Gen(seed)
    t = 1_700_000_000.0
    plan = [("E1", False), ("E2", False), ("E3", True), ("E4", False), ("E5", False)]
    for name, pmf in plan:
        for s in range(seconds_per_scenario):
            ts = t + s
            g.background(ts, ts + 1, pmf)
            attack_on = (s // 10) % 2 == 1  # 10 s de calma, 10 s de ataque
            if name in ("E2", "E3", "E5") and attack_on:
                g.deauth_pattern(ts, ts + 1, "deauth")
            if name in ("E4", "E5") and attack_on and (name == "E4" or s % 3 == 0):
                g.frag_pattern(ts, ts + 1, "frag")
        t += seconds_per_scenario
    df = pd.DataFrame(g.rows).sort_values("ts").reset_index(drop=True)
    df["scenario"] = pd.cut(df["ts"], bins=[1_700_000_000.0 + i * seconds_per_scenario
                                             for i in range(len(plan) + 1)],
                            labels=[p[0] for p in plan], right=False).astype(str)
    return df
