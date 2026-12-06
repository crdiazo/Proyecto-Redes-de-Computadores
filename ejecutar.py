"""Fase 6: pone en marcha los seis agentes sobre una fuente de tráfico.

Ejemplos:
  python ejecutar.py --sintetico --velocidad 20           # demo sin hardware (20x tiempo real)
  python ejecutar.py --pcap captura_lab.pcapng            # analizar una captura
  sudo .venv/bin/python ejecutar.py --interfaz hwsim0     # monitoreo pasivo en vivo (Ctrl+C para terminar)
  python ejecutar.py --awid3 datos/AWID3_deauth.csv       # reproducir el dataset
"""
import argparse
import asyncio
import json
import signal
import statistics

import joblib
import pandas as pd

from sma80211 import frames as fr
from sma80211.agents import (Bus, DetectorAgent, ExtractorAgent, ResponseAgent, RiskAgent,
                             SensorAgent)
from sma80211.synthetic import generate


def build_source(args):
    if args.sintetico:
        df = generate(seconds_per_scenario=args.segundos, seed=args.semilla)
    elif args.awid3:
        df = fr.load_awid3_csv(args.awid3, nrows=args.filas)
    elif args.pcap:
        df = pd.DataFrame(list(fr.iter_tshark(pcap=args.pcap)))
        if args.etiquetas:
            df = fr.apply_interval_labels(df, args.etiquetas)
    else:
        return fr.iter_tshark(interface=args.interfaz)  # flujo en vivo
    return df.to_dict("records")


async def run_system(source, bundle, alerts_path, speed, verbose=True, live=False):
    bus = Bus()
    feats = bundle["features"]
    extractor = ExtractorAgent(bus)
    det_deauth = DetectorAgent(bus, "Detector Deauth", "deauth", bundle["deauth"], feats["deauth"])
    det_frag = DetectorAgent(bus, "Detector Frag", "frag", bundle["frag"], feats["frag"])
    risk = RiskAgent(bus, bundle.get("iforest"))
    response = ResponseAgent(bus, alerts_path, verbose=verbose)
    # En vivo cada trama se envía de inmediato; con archivos se envían en lotes (más rápido)
    sensor = SensorAgent(bus, source, speed=speed, batch=1 if live else 200, live=live)
    try:  # Ctrl+C = cierre ordenado: se procesa lo pendiente y se imprime el resumen
        asyncio.get_running_loop().add_signal_handler(signal.SIGINT, sensor.request_stop)
    except (NotImplementedError, RuntimeError):
        pass
    await asyncio.gather(*(a.run() for a in (sensor, extractor, det_deauth, det_frag, risk, response)))
    return bus, risk, response


def summarize(risk: RiskAgent, response: ResponseAgent, bus: Bus) -> dict:
    d = pd.DataFrame(risk.decisions)
    out = {"mensajes_por_topico": dict(bus.count), "ventanas_analizadas": len(d),
           "alertas_emitidas": len(response.alerts)}
    if response.latencies_ms:
        lat = sorted(response.latencies_ms)
        out["latencia_ms"] = {"mediana": round(statistics.median(lat), 2),
                              "p95": round(lat[int(0.95 * (len(lat) - 1))], 2)}
    if len(d) and d["label"].isin(["normal", "deauth", "frag"]).any():
        d["alerta"] = d["nivel"] != "ninguno"
        rows = []
        for esc, g in d.groupby("escenario", dropna=False):
            atk, nor = g[g["label"] != "normal"], g[g["label"] == "normal"]
            rows.append({
                "escenario": esc, "ventanas": len(g), "ventanas_ataque": len(atk),
                "detectadas": int(atk["alerta"].sum()),
                # nivel medio o superior sobre tráfico normal = falsa alarma
                "falsas_alarmas": int(nor["nivel"].isin(["medio", "alto", "critico"]).sum()),
                # nivel bajo sobre tráfico normal = aviso informativo (anomalía no clasificada)
                "avisos_bajos_en_normal": int((nor["nivel"] == "bajo").sum()),
                "niveles": g.loc[g["alerta"], "nivel"].value_counts().to_dict(),
            })
        out["por_escenario"] = rows
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--sintetico", action="store_true")
    src.add_argument("--awid3")
    src.add_argument("--pcap")
    src.add_argument("--interfaz", help="interfaz en modo monitor (captura pasiva)")
    ap.add_argument("--etiquetas")
    ap.add_argument("--filas", type=int)
    ap.add_argument("--segundos", type=int, default=60, help="segundos por escenario (sintético)")
    ap.add_argument("--semilla", type=int, default=99, help="semilla distinta a la de entrenamiento")
    ap.add_argument("--velocidad", type=float, default=0.0, help="0 = lo más rápido posible")
    ap.add_argument("--modelo", default="modelos/sma80211.joblib")
    ap.add_argument("--alertas", default="reportes/alertas.jsonl")
    ap.add_argument("--silencioso", action="store_true")
    args = ap.parse_args()

    bundle = joblib.load(args.modelo)
    bus, risk, response = asyncio.run(run_system(build_source(args), bundle, args.alertas,
                                                 args.velocidad, not args.silencioso,
                                                 live=bool(args.interfaz)))
    summary = summarize(risk, response, bus)
    with open("reportes/resumen_ejecucion.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
