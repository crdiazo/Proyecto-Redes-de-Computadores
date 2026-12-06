#!/usr/bin/env bash
# Laboratorio Wi-Fi 100 % virtual con mac80211_hwsim (no usa ninguna radio real).
#
# Topología:
#   wlan0  (espacio principal)  punto de acceso LAB-SMA, con o sin PMF
#   wlan1  (espacio "cli1")     cliente 10.0.0.1
#   wlan2  (espacio "cli2")     cliente 10.0.0.2
#   wlan3  (espacio "mesh3")    nodo mesh 802.11s cifrado con SAE, 10.1.0.3
#   wlan4  (espacio "mesh4")    nodo mesh 802.11s cifrado con SAE, 10.1.0.4
#   hwsim0                      monitor: ve todas las tramas del medio simulado
#
# Cada cliente y nodo mesh vive en su propio espacio de red (network namespace).
# Sin eso, Linux reconoce que las direcciones de destino son locales y entrega
# los paquetes internamente, sin que viajen por las radios simuladas.
#
# Uso:  sudo ./laboratorio.sh iniciar [sin_pmf|con_pmf]
#       sudo ./laboratorio.sh estado
#       sudo ./laboratorio.sh trafico          # tráfico normal (ping) en segundo plano
#       sudo ./laboratorio.sh capturar archivo.pcapng
#       sudo ./laboratorio.sh detener
# Requiere: hostapd, wpa_supplicant, iw, tshark (apt install hostapd wpasupplicant iw tshark)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
ESPACIOS="cli1 cli2 mesh3 mesh4"

phy_de() {  # radio física (phyN) de una interfaz
  iw dev "$1" info | awk '/wiphy/ {print "phy" $2}'
}

mover_a_espacio() {  # mover_a_espacio <interfaz> <espacio>
  local phy
  phy="$(phy_de "$1")"
  ip netns add "$2"
  iw phy "$phy" set netns name "$2"
  ip netns exec "$2" ip link set lo up
}

iniciar() {
  local modo="${1:-sin_pmf}"
  modprobe mac80211_hwsim radios=5
  sleep 1
  for i in 0 1 2 3 4; do nmcli dev set "wlan$i" managed no 2>/dev/null || true; done
  ip link set hwsim0 up

  hostapd -B "$DIR/ap_${modo}.conf"                     # punto de acceso (espacio principal)

  mover_a_espacio wlan1 cli1
  mover_a_espacio wlan2 cli2
  ip netns exec cli1 wpa_supplicant -B -i wlan1 -c "$DIR/cliente.conf"
  ip netns exec cli2 wpa_supplicant -B -i wlan2 -c "$DIR/cliente.conf"

  for i in 3 4; do                                      # nodos mesh
    mover_a_espacio "wlan$i" "mesh$i"
    ip netns exec "mesh$i" ip link set "wlan$i" down    # no se puede cambiar el modo con la interfaz activa
    ip netns exec "mesh$i" iw dev "wlan$i" set type mp
    ip netns exec "mesh$i" wpa_supplicant -B -i "wlan$i" -c "$DIR/mesh.conf"
  done

  sleep 5
  ip netns exec cli1  ip addr add 10.0.0.1/24 dev wlan1
  ip netns exec cli2  ip addr add 10.0.0.2/24 dev wlan2
  ip netns exec mesh3 ip addr add 10.1.0.3/24 dev wlan3
  ip netns exec mesh4 ip addr add 10.1.0.4/24 dev wlan4
  echo "Laboratorio listo (AP $modo). Verifica con: sudo $0 estado"
}

estado() {
  echo "== Cliente 1 (cli1) =="; ip netns exec cli1 iw dev wlan1 link | head -2
  echo "== Cliente 2 (cli2) =="; ip netns exec cli2 iw dev wlan2 link | head -2
  echo "== Enlace mesh (mesh3) =="; ip netns exec mesh3 iw dev wlan3 station dump | grep -E "^Station|plink"
  echo "== Configuración del AP =="; ps -o args= -C hostapd | grep -o "ap_[a-z_]*\.conf" || echo "hostapd no está corriendo"
}

trafico() {
  ip netns exec cli1  ping -q -i 0.2 10.0.0.2 >/dev/null 2>&1 &
  ip netns exec mesh3 ping -q -i 0.2 10.1.0.4 >/dev/null 2>&1 &
  sleep 3
  echo "Tráfico normal en curso: 5 pings/s entre los clientes y 5 pings/s en la red mesh."
  echo "Comprobación (debe decir 0% packet loss):"
  ip netns exec cli1  ping -c 3 10.0.0.2 | grep "packet loss" || echo "  clientes: sin respuesta"
  ip netns exec mesh3 ping -c 3 10.1.0.4 | grep "packet loss" || echo "  mesh: sin respuesta"
}

capturar() {
  local salida="${1:-captura.pcapng}"
  echo "Capturando en hwsim0 -> $salida (Ctrl+C para terminar)"
  echo "Anota inicio y fin de cada escenario (date +%s.%N) en un CSV como intervalos_ejemplo.csv."
  tshark -i hwsim0 -w "$salida"
}

detener() {
  pkill -f "ping -q -i 0.2" || true
  pkill hostapd || true
  pkill wpa_supplicant || true
  sleep 1
  for ns in $ESPACIOS; do ip netns del "$ns" 2>/dev/null || true; done
  sleep 1
  modprobe -r mac80211_hwsim || true
  echo "Laboratorio detenido."
}

case "${1:-}" in
  iniciar)  iniciar "${2:-sin_pmf}" ;;
  estado)   estado ;;
  trafico)  trafico ;;
  capturar) capturar "${2:-captura.pcapng}" ;;
  detener)  detener ;;
  *) echo "Uso: $0 {iniciar [sin_pmf|con_pmf]|estado|trafico|capturar archivo|detener}"; exit 1 ;;
esac
