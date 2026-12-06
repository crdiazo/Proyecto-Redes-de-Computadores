"""Fases 2 a 5: carga de datos, extracción de características, entrenamiento y evaluación.

Ejemplos:
  python entrenar.py --sintetico                      # validar el software sin hardware
  python entrenar.py --awid3 datos/AWID3_deauth.csv   # dataset público
  python entrenar.py --pcap lab.pcapng --etiquetas intervalos.csv   # capturas propias
  python entrenar.py --awid3 a.csv --pcap lab.pcapng --etiquetas intervalos.csv  # combinadas
"""
import argparse
import json
import os

import pandas as pd

from sma80211 import frames as fr
from sma80211.features import build_dataset
from sma80211.models import save, train
from sma80211.synthetic import generate


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sintetico", action="store_true", help="usar datos sintéticos de prueba")
    ap.add_argument("--awid3", nargs="*", default=[], help="uno o más CSV de AWID3")
    ap.add_argument("--pcap", nargs="*", default=[], help="capturas propias (pcap/pcapng)")
    ap.add_argument("--etiquetas", help="CSV start,end,label para las capturas propias")
    ap.add_argument("--filas", type=int, help="leer solo N filas de cada CSV (pruebas rápidas)")
    ap.add_argument("--ventana", type=float, default=1.0, help="tamaño de ventana en segundos")
    ap.add_argument("--salida", default="modelos/sma80211.joblib")
    args = ap.parse_args()

    parts = []
    if args.sintetico:
        parts.append(generate())
    for path in args.awid3:
        parts.append(fr.load_awid3_csv(path, nrows=args.filas))
    for path in args.pcap:
        df = pd.DataFrame(list(fr.iter_tshark(pcap=path)))
        if args.etiquetas:
            df = fr.apply_interval_labels(df, args.etiquetas)
        parts.append(df)
    if not parts:
        ap.error("indica al menos una fuente: --sintetico, --awid3 o --pcap")

    frames = pd.concat(parts, ignore_index=True)
    print(f"Tramas cargadas: {len(frames):,}")
    ds = build_dataset(frames, args.ventana)
    os.makedirs("reportes", exist_ok=True)
    ds.to_csv("reportes/dataset_ventanas.csv", index=False)
    print(f"Ventanas: {len(ds):,} -> {ds['label'].value_counts().to_dict()}")

    bundle, report = train(ds)
    os.makedirs(os.path.dirname(args.salida) or ".", exist_ok=True)
    save(bundle, report, args.salida, "reportes/metricas.json")
    for target in ("deauth", "frag"):
        m, b = report[target]["modelo_random_forest"], report[target]["linea_base_reglas"]
        print(f"[{target:6}] RF  P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} FPR={m['fpr']:.3f}"
              f" | Reglas P={b['precision']:.3f} R={b['recall']:.3f} F1={b['f1']:.3f} FPR={b['fpr']:.3f}")
    print("Detalle en reportes/metricas.json; modelo en", args.salida)


if __name__ == "__main__":
    main()
