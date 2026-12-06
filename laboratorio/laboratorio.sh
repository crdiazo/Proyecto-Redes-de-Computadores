#!/usr/bin/env bash
# Laboratorio Wi-Fi 100 % virtual con mac80211_hwsim (no usa ninguna radio real).
# Crea: 1 AP + 2 clientes (infraestructura) y 2 nodos mesh 802.11s, y deja
# la interfaz hwsim0 escuchando todo el tráfico simulado (captura pasiva).
#
# Uso:  sudo ./laboratorio.sh iniciar [sin_pmf|con_pmf]
#       sudo ./laboratorio.sh capturar archivo.pcapng
#       sudo ./laboratorio.sh detener
# Requiere: hostapd, wpa_supplicant, iw, tshark (apt install hostapd wpasupplicant iw tshark)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"

iniciar() {
  local modo="${1:-sin_pmf}"
  modprobe mac80211_hwsim radios=5
  sleep 1
  for i in 0 1 2 3 4; do nmcli dev set "wlan$i" managed no 2>/dev/null || true; done
  ip link set hwsim0 up                       # interfaz de monitoreo: ve todas las radios simuladas

  hostapd -B "$DIR/ap_${modo}.conf"           # wlan0 = AP
  wpa_supplicant -B -i wlan1 -c "$DIR/cliente.conf"
  wpa_supplicant -B -i wlan2 -c "$DIR/cliente.conf"

  for i in 3 4; do                            # wlan3, wlan4 = nodos mesh
    ip link set "wlan$i" down                 # no se puede cambiar el modo con la interfaz activa
    iw dev "wlan$i" set type mp
    wpa_supplicant -B -i "wlan$i" -c "$DIR/mesh.conf"
  done
  sleep 5
  ip addr add 10.0.0.1/24 dev wlan1 || true; ip addr add 10.0.0.2/24 dev wlan2 || true
  ip addr add 10.1.0.3/24 dev wlan3 || true;  ip addr add 10.1.0.4/24 dev wlan4 || true
  echo "Laboratorio listo (AP $modo). Genera tráfico normal, p. ej.:"
  echo "  ping -I wlan1 10.0.0.2      ping -I wlan3 10.1.0.4"
}

capturar() {
  local salida="${1:-captura.pcapng}"
  echo "Capturando en hwsim0 -> $salida (Ctrl+C para terminar)"
  echo "Anota en laboratorio/intervalos.csv el inicio y fin (epoch: date +%s.%N) de cada escenario."
  tshark -i hwsim0 -w "$salida"
}

detener() {
  pkill hostapd || true; pkill wpa_supplicant || true
  modprobe -r mac80211_hwsim || true
  echo "Laboratorio detenido."
}

case "${1:-}" in
  iniciar) iniciar "${2:-sin_pmf}" ;;
  capturar) capturar "${2:-captura.pcapng}" ;;
  detener) detener ;;
  *) echo "Uso: $0 {iniciar [sin_pmf|con_pmf]|capturar archivo|detener}"; exit 1 ;;
esac
