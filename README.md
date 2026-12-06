# Sistema Multiagente para la Detección y Respuesta ante Anomalías en IEEE 802.11

Proyecto de Redes de Computadores — detección de **CVE-2026-26048** (desautenticación sin PMF)
y **CVE-2025-27558** (FragAttack / A-MSDU en redes mesh). Metodología CRISP-DM.

## Estructura

```
sma80211/
├── sma80211/
│   ├── frames.py      # Fase 2: carga de tramas (tshark pcap/en vivo, CSV AWID3) -> formato normalizado
│   ├── features.py    # Fase 3: características por ventana de 1 s y por red (21 en total)
│   ├── models.py      # Fases 4-5: Random Forest por amenaza, Isolation Forest, línea base de reglas
│   ├── agents.py      # Fase 6: bus de mensajes + 6 agentes
│   └── synthetic.py   # registros sintéticos SOLO para probar el software
├── entrenar.py        # entrena y evalúa -> modelos/, reportes/metricas.json
├── ejecutar.py        # pone en marcha los agentes -> reportes/alertas.jsonl, resumen_ejecucion.json
├── panel.py           # panel Streamlit para la demo
├── laboratorio/       # laboratorio Wi-Fi virtual (mac80211_hwsim) y configuraciones
└── tests/             # pruebas automáticas (pytest)
```

## Paso a paso

### 1. Instalar (VM Ubuntu/Debian)

```bash
sudo apt install python3-venv tshark hostapd wpasupplicant iw
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q          # deben pasar las 5 pruebas
```

### 2. Probar todo sin hardware (datos sintéticos)

```bash
python entrenar.py --sintetico
python ejecutar.py --sintetico --velocidad 10
```

En otra terminal, para ver el panel: `streamlit run panel.py`.

> Las métricas con datos sintéticos solo demuestran que el software funciona: los patrones
> son fáciles de separar. **Las métricas del informe deben salir de AWID3 y de tus capturas.**

### 3. Entrenar con AWID3

1. Descarga AWID3 (versión CSV) desde https://icsdweb.aegean.gr/awid/ (requiere registro).
2. Usa los CSV de las clases *Deauth*, *Disas* y tráfico normal.
3. Verifica que los nombres de columna coinciden con `FIELD_MAP` en `sma80211/frames.py`
   (`frame.time_epoch`, `wlan.fc.type_subtype`, `radiotap.dbm_antsignal`, ..., columna `Label`).
   Si alguno cambia, ajústalo ahí. Revisa también `LABEL_MAP` en `features.py`.

```bash
python entrenar.py --awid3 datos/Deauth.csv datos/Disas.csv --filas 500000
```

### 4. Laboratorio virtual y capturas propias (máquina virtual Linux, no WSL)

WSL normalmente no incluye el módulo `mac80211_hwsim`; usa una máquina virtual Ubuntu.

```bash
sudo ./laboratorio/laboratorio.sh iniciar sin_pmf      # o con_pmf para el escenario E3
sudo ./laboratorio/laboratorio.sh estado               # clientes conectados y enlace mesh ESTAB
sudo ./laboratorio/laboratorio.sh trafico              # tráfico normal en segundo plano (ping)
sudo ./laboratorio/laboratorio.sh capturar lab_e1.pcapng
sudo ./laboratorio/laboratorio.sh detener
```

* Cada cliente y nodo mesh vive en su propio espacio de red (*network namespace*); así el
  tráfico entre ellos viaja de verdad por las radios simuladas y aparece en `hwsim0`.
* Limitaciones del entorno virtual: todas las radios reportan el mismo RSSI (−30 dBm) y las
  balizas llevan número de secuencia 0, por lo que las características basadas en RSSI y en
  secuencia no aportan información aquí. El laboratorio valida la arquitectura, no reemplaza
  las pruebas con radios reales.
* El tráfico de ataque (E2–E5) se genera **solo dentro de este laboratorio aislado**, con las
  herramientas que autorice el docente. Este repositorio no incluye código de ataque.
* Anota inicio y fin de cada escenario (`date +%s.%N`) en un CSV como `laboratorio/intervalos_ejemplo.csv`.

```bash
python entrenar.py --awid3 datos/Deauth.csv --pcap lab_e1.pcapng --etiquetas intervalos.csv
python ejecutar.py --pcap lab_e1.pcapng --etiquetas intervalos.csv
```

### 5. Monitoreo en vivo (demo)

```bash
sudo .venv/bin/python ejecutar.py --interfaz hwsim0
sudo chown -R $USER reportes/     # después: los reportes quedaron a nombre de root
```

En vivo, cada trama se procesa apenas llega. **Ctrl+C** detiene el Sensor de forma ordenada:
los demás agentes terminan lo pendiente y se imprime el resumen.

## Los seis agentes

| Agente | Entrada (tópico) | Salida (tópico) | Función |
|---|---|---|---|
| Sensor | pcap / interfaz / CSV | `tramas` | Captura pasiva y normalización |
| Extractor | `tramas` | `caracteristicas` | Ventanas de 1 s por red, 21 características |
| Detector Deauth | `caracteristicas` | `detecciones` | Random Forest para CVE-2026-26048 |
| Detector Frag | `caracteristicas` | `detecciones` | Random Forest para CVE-2025-27558 |
| Evaluador de riesgo | `detecciones` | `riesgo` | Correlación, persistencia, PMF, Isolation Forest |
| Respuesta | `riesgo` | `alertas.jsonl` | Alertas con recomendaciones, sin repeticiones |

## Niveles de riesgo

| Situación | Nivel |
|---|---|
| Deauth detectado, red con PMF obligatorio | bajo (ataque mitigado) |
| Deauth sin PMF, p < 0,75 | medio |
| Deauth sin PMF, p ≥ 0,75 | alto |
| Deauth sin PMF, p ≥ 0,9 durante ≥ 3 ventanas | crítico |
| Patrón FragAttack, p ≥ 0,5 | alto |
| Patrón FragAttack, p ≥ 0,85 durante ≥ 2 ventanas | crítico (CVSS 9.1) |
| Solo Isolation Forest marca anomalía | bajo (revisión manual) |

## Escalar a varias máquinas

`Bus` (en `agents.py`) es un bus en memoria. Para distribuir los agentes se reemplaza por un
cliente MQTT (Mosquitto) o por SPADE/XMPP con los mismos métodos `subscribe` y `publish`.
