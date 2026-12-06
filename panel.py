"""Panel de alertas para la demostración: streamlit run panel.py

Lee reportes/alertas.jsonl (lo escribe el Agente de Respuesta) y se refresca solo.
"""
import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

RUTA = Path("reportes/alertas.jsonl")
COLOR = {"critico": "🔴", "alto": "🟠", "medio": "🟡", "bajo": "🔵"}

st.set_page_config(page_title="SMA IEEE 802.11", layout="wide")
st.title("Sistema multiagente: alertas IEEE 802.11")

alertas = [json.loads(l) for l in RUTA.read_text(encoding="utf-8").splitlines()] if RUTA.exists() else []
if not alertas:
    st.info("Sin alertas todavía. Ejecuta: python ejecutar.py --sintetico --velocidad 5")
else:
    df = pd.DataFrame(alertas)
    c1, c2, c3 = st.columns(3)
    c1.metric("Alertas", len(df))
    c2.metric("CVE-2026-26048 (deauth)", int((df["cve"] == "CVE-2026-26048").sum()))
    c3.metric("CVE-2025-27558 (frag)", int((df["cve"] == "CVE-2025-27558").sum()))
    df["nivel"] = df["nivel"].map(lambda n: f"{COLOR.get(n, '')} {n}")
    st.dataframe(df[["hora", "nivel", "amenaza", "cve", "net", "p_deauth", "p_frag", "pmf_requerido"]]
                 .iloc[::-1], use_container_width=True)
    ultima = alertas[-1]
    st.subheader(f"Recomendaciones para la última alerta ({ultima['amenaza']})")
    for r in ultima["recomendaciones"]:
        st.write("- " + r)

time.sleep(2)
st.rerun()
