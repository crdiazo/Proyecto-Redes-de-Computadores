r"""Sistema multiagente (fase 6 de CRISP-DM).

Seis agentes asíncronos que se comunican por mensajes a través de un bus de
publicación/suscripción (tópicos):

  Sensor --tramas--> Extractor --caracteristicas--> Detector Deauth --+
                                                 \-> Detector Frag  --+--detecciones--> Evaluador de riesgo --riesgo--> Respuesta

El bus es local (asyncio). Para repartir los agentes en varias máquinas basta
con reemplazar Bus por un cliente MQTT o XMPP/SPADE con la misma interfaz.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import Counter, defaultdict
from typing import Iterable

import numpy as np
import pandas as pd

from .features import ALL_FEATURES, WINDOW_S, map_label, network_key, window_features
from .frames import BROADCAST

FIN = {"tipo": "fin"}

RECOMENDACIONES = {
    "deauth": [
        "Habilitar PMF obligatorio (IEEE 802.11w; ieee80211w=2 en hostapd) o migrar a WPA3.",
        "Ubicar el emisor comparando el RSSI de las tramas forjadas con el del AP legítimo.",
        "Verificar que los clientes soporten PMF antes de exigirlo.",
    ],
    "deauth_mitigado": [
        "La red exige PMF: los clientes descartan las tramas de desautenticación no protegidas.",
        "Registrar el evento y vigilar si persiste (puede ser reconocimiento previo a otro ataque).",
    ],
    "frag": [
        "Actualizar firmware y controladores de los nodos mesh (parches de FragAttacks).",
        "Exigir A-MSDU con protección SPP y descartar A-MSDU no SPP.",
        "Restringir la fragmentación y aislar el enlace mesh afectado mientras se corrige.",
    ],
    "anomalia": [
        "Revisar manualmente la captura de esa ventana: comportamiento no visto en entrenamiento.",
    ],
}


class Bus:
    """Bus de mensajes publicación/suscripción en memoria."""

    def __init__(self):
        self.subs: dict[str, list[asyncio.Queue]] = defaultdict(list)
        self.count: Counter = Counter()

    def subscribe(self, topic: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self.subs[topic].append(q)
        return q

    async def publish(self, topic: str, msg: dict):
        self.count[topic] += 1
        for q in self.subs[topic]:
            await q.put(msg)


class Agent:
    name = "agente"

    def __init__(self, bus: Bus):
        self.bus = bus

    async def run(self):
        raise NotImplementedError


class SensorAgent(Agent):
    """Recibe tramas de una fuente (pcap, interfaz en modo monitor, CSV) y las publica."""
    name = "Sensor"

    def __init__(self, bus: Bus, source: Iterable[dict], speed: float = 0.0, batch: int = 200,
                 live: bool = False):
        super().__init__(bus)
        self.source, self.speed, self.batch, self.live = source, speed, batch, live
        self.stopping = False

    def request_stop(self):
        """Cierre ordenado (Ctrl+C): deja de leer y deja que los demás terminen lo pendiente."""
        if not self.stopping:
            print("\nDeteniendo el Sensor; los demás agentes terminan lo pendiente...", flush=True)
        self.stopping = True

    async def run(self):
        it = iter(self.source)
        buf, t_prev = [], None
        while not self.stopping:
            # En vivo, leer de tshark bloquea hasta que llega una trama: se hace en un
            # hilo aparte para que los demás agentes sigan trabajando mientras tanto.
            frame = await asyncio.to_thread(next, it, None) if self.live else next(it, None)
            if frame is None:
                break
            if self.speed > 0 and t_prev is not None:  # reproducción a velocidad real o acelerada
                await asyncio.sleep(max(frame["ts"] - t_prev, 0) / self.speed)
            t_prev = frame["ts"]
            buf.append(frame)
            if len(buf) >= self.batch or self.speed > 0:
                await self.bus.publish("tramas", {"tipo": "tramas", "tramas": buf})
                buf = []
                await asyncio.sleep(0)
        if buf:
            await self.bus.publish("tramas", {"tipo": "tramas", "tramas": buf})
        await self.bus.publish("tramas", FIN)


class ExtractorAgent(Agent):
    """Agrupa tramas en ventanas de tiempo por red y calcula las características."""
    name = "Extractor"

    def __init__(self, bus: Bus, window_s: float = WINDOW_S):
        super().__init__(bus)
        self.inbox = bus.subscribe("tramas")
        self.window_s = window_s
        self.buffer: dict[int, list[dict]] = defaultdict(list)
        self.pmf_state: dict[str, float] = {}

    async def _flush(self, upto: int | None):
        for win in sorted(w for w in self.buffer if upto is None or w < upto):
            g = pd.DataFrame(self.buffer.pop(win))
            g["net"] = network_key(g)
            for net, gg in g.groupby("net"):
                if net in ("", BROADCAST):
                    continue
                feats = window_features(gg, self.pmf_state.get(net, 0.0), self.window_s)
                self.pmf_state[net] = feats["pmf_required"]
                cls = gg["label"].map(map_label)
                attacks = cls[cls.isin(["deauth", "frag"])]
                label = attacks.mode().iat[0] if len(attacks) else (
                    "desconocida" if (gg["label"] == "unknown").all() else "normal")
                scenario = gg["scenario"].mode().iat[0] if "scenario" in gg else None
                await self.bus.publish("caracteristicas", {
                    "tipo": "caracteristicas", "win": int(win), "net": net, "t_emitido": time.perf_counter(),
                    "features": feats, "label": label, "escenario": scenario})

    async def run(self):
        while True:
            msg = await self.inbox.get()
            if msg is FIN or msg.get("tipo") == "fin":
                await self._flush(None)
                await self.bus.publish("caracteristicas", FIN)
                return
            newest = None
            for fr in msg["tramas"]:
                win = int(np.floor(fr["ts"] / self.window_s))
                self.buffer[win].append(fr)
                newest = win if newest is None else max(newest, win)
            await self._flush(newest)  # cierra las ventanas ya completas


class DetectorAgent(Agent):
    """Aplica el modelo especializado en una amenaza (un CVE) a cada ventana."""

    def __init__(self, bus: Bus, name: str, target: str, model, features: list[str]):
        super().__init__(bus)
        self.name, self.target, self.model, self.features = name, target, model, features
        self.inbox = bus.subscribe("caracteristicas")

    async def run(self):
        while True:
            msg = await self.inbox.get()
            if msg.get("tipo") == "fin":
                await self.bus.publish("detecciones", {"tipo": "fin", "agente": self.name})
                return
            x = pd.DataFrame([msg["features"]])[self.features]
            proba = float(self.model.predict_proba(x)[0, 1])
            await self.bus.publish("detecciones", {
                "tipo": "deteccion", "agente": self.name, "amenaza": self.target,
                "probabilidad": proba, **{k: msg[k] for k in
                                          ("win", "net", "features", "label", "escenario", "t_emitido")}})


class RiskAgent(Agent):
    """Correlaciona las detecciones de ambos detectores y asigna un nivel de riesgo."""
    name = "Evaluador de riesgo"
    NIVELES = ["ninguno", "bajo", "medio", "alto", "critico"]

    def __init__(self, bus: Bus, iforest, n_detectors: int = 2, threshold: float = 0.5):
        super().__init__(bus)
        self.inbox = bus.subscribe("detecciones")
        self.iforest, self.n_detectors, self.th = iforest, n_detectors, threshold
        self.pending: dict[tuple, list[dict]] = defaultdict(list)
        self.persist: Counter = Counter()  # ventanas consecutivas con la misma amenaza
        self.decisions: list[dict] = []

    def _evaluate(self, dets: list[dict]) -> dict:
        d = {x["amenaza"]: x for x in dets}
        feats = dets[0]["features"]
        p_de, p_fr = d["deauth"]["probabilidad"], d["frag"]["probabilidad"]
        net = dets[0]["net"]
        anomaly = self.iforest is not None and \
            self.iforest.predict(pd.DataFrame([feats])[ALL_FEATURES])[0] == -1
        amenaza, nivel, cve = None, "ninguno", None

        for t, p in (("deauth", p_de), ("frag", p_fr)):
            self.persist[(net, t)] = self.persist[(net, t)] + 1 if p >= self.th else 0

        if p_fr >= self.th:
            amenaza, cve = "frag", "CVE-2025-27558"
            nivel = "critico" if p_fr >= 0.85 and self.persist[(net, "frag")] >= 2 else "alto"
        if p_de >= self.th:
            if feats["pmf_required"] >= 1:
                n_de, a_de = "bajo", "deauth_mitigado"
            elif p_de >= 0.9 and self.persist[(net, "deauth")] >= 3:
                n_de, a_de = "critico", "deauth"
            elif p_de >= 0.75:
                n_de, a_de = "alto", "deauth"
            else:
                n_de, a_de = "medio", "deauth"
            if self.NIVELES.index(n_de) > self.NIVELES.index(nivel):
                amenaza, nivel, cve = a_de, n_de, "CVE-2026-26048"
        if amenaza is None and anomaly:
            amenaza, nivel = "anomalia", "bajo"

        return {"win": dets[0]["win"], "net": net, "label": dets[0]["label"],
                "escenario": dets[0]["escenario"], "p_deauth": round(p_de, 4),
                "p_frag": round(p_fr, 4), "anomalia": bool(anomaly), "amenaza": amenaza,
                "cve": cve, "nivel": nivel, "pmf_requerido": bool(feats["pmf_required"] >= 1),
                "deauth_rate": feats["deauth_rate"], "t_emitido": dets[0]["t_emitido"]}

    async def run(self):
        finished = 0
        while True:
            msg = await self.inbox.get()
            if msg.get("tipo") == "fin":
                finished += 1
                if finished == self.n_detectors:
                    await self.bus.publish("riesgo", FIN)
                    return
                continue
            key = (msg["win"], msg["net"])
            self.pending[key].append(msg)
            if len(self.pending[key]) == self.n_detectors:
                decision = self._evaluate(self.pending.pop(key))
                self.decisions.append(decision)
                if decision["nivel"] != "ninguno":
                    await self.bus.publish("riesgo", {"tipo": "riesgo", **decision})


class ResponseAgent(Agent):
    """Emite alertas con nivel de riesgo y recomendaciones de mitigación."""
    name = "Respuesta"

    def __init__(self, bus: Bus, alerts_path: str, cooldown_windows: int = 10, verbose: bool = True):
        super().__init__(bus)
        self.inbox = bus.subscribe("riesgo")
        self.path, self.cooldown, self.verbose = alerts_path, cooldown_windows, verbose
        self.last: dict[tuple, int] = {}
        self.alerts: list[dict] = []
        self.latencies_ms: list[float] = []

    async def run(self):
        with open(self.path, "w", encoding="utf-8") as out:
            while True:
                msg = await self.inbox.get()
                if msg.get("tipo") == "fin":
                    return
                self.latencies_ms.append((time.perf_counter() - msg["t_emitido"]) * 1000)
                key = (msg["net"], msg["amenaza"], msg["nivel"])
                if key in self.last and msg["win"] - self.last[key] < self.cooldown:
                    continue  # evita repetir la misma alerta en cada ventana
                self.last[key] = msg["win"]
                alert = {k: v for k, v in msg.items() if k not in ("tipo", "t_emitido")}
                alert["recomendaciones"] = RECOMENDACIONES[msg["amenaza"]]
                alert["hora"] = time.strftime("%Y-%m-%d %H:%M:%S")
                self.alerts.append(alert)
                out.write(json.dumps(alert, ensure_ascii=False) + "\n")
                out.flush()
                if self.verbose:
                    print(f"[ALERTA {alert['nivel'].upper():8}] red={alert['net']} "
                          f"amenaza={alert['amenaza']} {alert['cve'] or ''} "
                          f"p_deauth={alert['p_deauth']:.2f} p_frag={alert['p_frag']:.2f}")
