#!/bin/sh
# Raptor VPN - accesso di servizio: Wi-Fi collegabile per configurare la scheda dal telefono.
#
#   sh install_access.sh                          chiede cosa fare (sessione SSH interattiva)
#   sh install_access.sh --ap on|off              attiva / disattiva il Wi-Fi di servizio
#   sh install_access.sh --password               cambia la password del Wi-Fi
#
# Richiede il pannello gia' installato (install_tailscale_panel.sh). Si puo' rilanciare.
# La configurazione sta SOLO sulla scheda (/etc/raptor-ap.conf, password in /etc/raptor-ap.psk).
set -eu
export LC_ALL=C

say() { printf '\n== %s ==\n' "$*"; }
die() { printf '\nERRORE: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die 'Eseguire come root: sh ./install_access.sh'
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
NET_HELPER=/usr/local/libexec/tailscale-panel-net-helper
AP_BIN=/usr/local/libexec/raptor-ap
AP_CONF=/etc/raptor-ap.conf
AP_PSK=/etc/raptor-ap.psk
AP_UNIT=/etc/systemd/system/raptor-ap.service
PANEL_SOCKET=/etc/systemd/system/tailscale-panel.socket
WIFI_SOCKET=/etc/systemd/system/tailscale-panel-wifi.socket
WIFI_DROPIN_DIR=/etc/systemd/system/tailscale-panel.service.d
WIFI_DROPIN=$WIFI_DROPIN_DIR/wifi.conf
AP_ADDRESS=10.250.250.1    # lo stesso di AP_ADDRESS in raptor_ap.py (c'e' un test che lo controlla)

AP=""
CHANGE_PASSWORD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ap) [ $# -ge 2 ] || die '--ap richiede on oppure off'; AP=$2; shift 2 ;;
    --password) CHANGE_PASSWORD=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "Argomento sconosciuto: $1" ;;
  esac
done
case "$AP" in ''|on|off) ;; *) die '--ap: usare on oppure off' ;; esac

[ -x "$NET_HELPER" ] || die 'Pannello non installato: eseguire prima install_tailscale_panel.sh'

# Solo cambio password: non tocca nient'altro.
if [ "$CHANGE_PASSWORD" = 1 ] && [ -z "$AP" ]; then
  [ -x "$AP_BIN" ] || die 'Wi-Fi di servizio non installato: eseguire sh install_access.sh'
  [ -t 0 ] || die 'La password si sceglie da una sessione SSH interattiva (terminale).'
  "$AP_BIN" --set-password || die 'Password del Wi-Fi non modificata.'
  echo 'La nuova password vale dal prossimo avvio del Wi-Fi (riavvia la scheda, oppure: systemctl restart raptor-ap).'
  exit 0
fi

# ---------------------------------------------------------------------------
say 'Wi-Fi di servizio (Raptor VPN - <IP>)'
if [ -z "$AP" ]; then
  if [ -t 0 ]; then
    cat <<'TEXT'
Dopo ogni avvio la scheda crea per 10 minuti una rete Wi-Fi chiamata "Raptor VPN - <IP>", protetta
dalla password che scegli adesso. Dal telefono ti colleghi e apri il pannello: configuri la scheda
anche senza conoscere la rete cablata a cui e' attaccata. Dal Wi-Fi si raggiunge SOLO il pannello
(con la sua password): niente SSH, niente rete del cliente, niente Tailscale.
TEXT
    printf 'Attivare il Wi-Fi di servizio? [S/n]: '
    IFS= read -r ANSWER || die 'Impossibile leggere la scelta dal terminale'
    case "$ANSWER" in ''|s|S|si|SI|Si|y|Y|yes) AP=on ;; n|N|no|NO|No) AP=off ;; *) die 'Risposta non riconosciuta' ;; esac
  else
    AP=on
  fi
fi

# Rimette il pannello a due socket (cavo + Wi-Fi) o a uno solo: il processo prende i socket all'avvio.
restart_panel() {
  systemctl daemon-reload
  systemctl stop tailscale-panel.service >/dev/null 2>&1 || true
  if [ -e "$WIFI_SOCKET" ]; then
    if ! systemctl restart tailscale-panel.socket tailscale-panel-wifi.socket; then
      # Mai lasciare il pannello sul cavo in uno stato dubbio: si toglie il socket del Wi-Fi e si riparte con uno solo.
      echo 'ERRORE: il socket del Wi-Fi non parte. Rimetto il pannello come prima (solo cavo).' >&2
      journalctl -u tailscale-panel-wifi.socket -n 8 --no-pager >&2 2>/dev/null || true
      systemctl disable tailscale-panel-wifi.socket >/dev/null 2>&1 || true
      rm -f "$WIFI_SOCKET" "$WIFI_DROPIN"
      rmdir "$WIFI_DROPIN_DIR" 2>/dev/null || true
      systemctl daemon-reload
      systemctl reset-failed tailscale-panel-wifi.socket >/dev/null 2>&1 || true
      systemctl restart tailscale-panel.socket >/dev/null 2>&1 || true
      die 'Impossibile avviare il socket del Wi-Fi: pannello rimesso solo sul cavo. Mandami le righe qui sopra.'
    fi
  else
    systemctl restart tailscale-panel.socket || die 'Impossibile riavviare il socket del pannello'
  fi
}

# Scrive un file solo se il contenuto cambia; dice con la variabile FILE_CHANGED se e' cambiato.
write_if_changed() {   # $1 = percorso, il contenuto arriva dallo standard input
  _new=$(mktemp)
  cat > "$_new"
  if [ -f "$1" ] && [ ! -L "$1" ] && cmp -s "$_new" "$1"; then
    rm -f "$_new"
  else
    install -m 0644 -o root -g root "$_new" "$1"
    rm -f "$_new"
    FILE_CHANGED=1
  fi
}

if [ "$AP" = on ]; then
  [ -s "$BASE/raptor_ap.py" ] || die 'File mancante nel pacchetto: raptor_ap.py'
  python3 - "$BASE/raptor_ap.py" <<'PYCOMPILE' || die 'Errore di sintassi in raptor_ap.py'
import ast, sys
with open(sys.argv[1], encoding='utf-8') as fd:
    ast.parse(fd.read(), filename=sys.argv[1])
PYCOMPILE
  grep -q "^AP_ADDRESS = '$AP_ADDRESS'" "$BASE/raptor_ap.py" || die 'AP_ADDRESS in raptor_ap.py non coincide con quello di install_access.sh'
  [ -e /sys/class/net/wlan0 ] || echo 'AVVISO: wlan0 non presente ora (driver non caricato?): il servizio verra'"'"' installato comunque.' >&2

  # Porta del pannello: quella del socket sul cavo (si puo' cambiare dal pannello, il Wi-Fi la segue).
  PORT=$(sed -n 's/^ListenStream=0\.0\.0\.0:\([0-9]\{1,5\}\)$/\1/p' "$PANEL_SOCKET" 2>/dev/null | head -n 1)
  case "$PORT" in ''|*[!0-9]*) die "Porta del pannello non leggibile in $PANEL_SOCKET" ;; esac
  [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || die "Porta del pannello fuori intervallo: $PORT"

  NEED=""
  command -v hostapd >/dev/null 2>&1 || NEED="$NEED hostapd"
  command -v dnsmasq >/dev/null 2>&1 || NEED="$NEED dnsmasq-base"   # solo il programma, senza servizio DNS in ascolto
  command -v iw >/dev/null 2>&1 || NEED="$NEED iw"
  command -v rfkill >/dev/null 2>&1 || NEED="$NEED rfkill"
  command -v iptables >/dev/null 2>&1 || NEED="$NEED iptables"
  if [ -n "$NEED" ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    # shellcheck disable=SC2086
    apt-get install -y --no-install-recommends $NEED || die "Installazione pacchetti non riuscita:$NEED"
  fi
  # Il servizio standard di Debian resta spento: usiamo hostapd solo tramite raptor-ap.service.
  systemctl mask hostapd.service >/dev/null 2>&1 || true
  install -d -m 0755 -o root -g root /usr/local/libexec
  install -m 0755 -o root -g root "$BASE/raptor_ap.py" "$AP_BIN"

  # Configurazione. Una versione precedente (rete che annunciava solo l'IP, 3 minuti) lasciava un
  # file con i vecchi tempi: lo si rifa', tenendo canale e interfaccia scelti.
  if [ -e "$AP_CONF" ] && grep -q "Wi-Fi che annuncia l'IP" "$AP_CONF" 2>/dev/null; then
    OLD_CHANNEL=$(sed -n 's/^CHANNEL=\([0-9]\{1,2\}\).*/\1/p' "$AP_CONF" | head -n 1)
    OLD_IFACE=$(sed -n 's/^IFACE=\([a-z][a-z0-9]\{0,14\}\).*/\1/p' "$AP_CONF" | head -n 1)
    OLD_ENABLED=$(sed -n 's/^ENABLED=\([01]\).*/\1/p' "$AP_CONF" | head -n 1)
    mv "$AP_CONF" "$AP_CONF.vecchio"
    echo "Configurazione del vecchio Wi-Fi sostituita (copia in $AP_CONF.vecchio)."
  else
    OLD_CHANNEL=""; OLD_IFACE=""; OLD_ENABLED=""
  fi
  if [ ! -e "$AP_CONF" ]; then
    cat > "$AP_CONF" <<'EOF'
# Raptor VPN - Wi-Fi di servizio (punto di accesso). Modifica e poi: systemctl restart raptor-ap
ENABLED=1      # 0 = mai
DURATION=600   # secondi di vita della rete dopo l'avvio (60-3600)
CHANNEL=6      # canale 1-11
IFACE=wlan0
WAIT_IP=40     # secondi massimi di attesa dell'IP del cavo, per scriverlo nel nome (poi "nessun IP")
KEEP_WHILE_CONNECTED=1   # 1 = a fine tempo, se c'e' ancora un telefono collegato, resta accesa (max 30 minuti in piu')
EOF
    chmod 0644 "$AP_CONF"
    [ -z "$OLD_CHANNEL" ] || sed -i "s/^CHANNEL=[0-9]*/CHANNEL=$OLD_CHANNEL/" "$AP_CONF"
    [ -z "$OLD_IFACE" ] || sed -i "s/^IFACE=[a-z0-9]*/IFACE=$OLD_IFACE/" "$AP_CONF"
    [ -z "$OLD_ENABLED" ] || sed -i "s/^ENABLED=[01]/ENABLED=$OLD_ENABLED/" "$AP_CONF"
  fi

  # Password del Wi-Fi: la sceglie chi installa (12-63 caratteri). Mai in chiaro altrove che in questo file.
  if [ "$CHANGE_PASSWORD" = 1 ] || [ ! -s "$AP_PSK" ]; then
    if [ -t 0 ]; then
      "$AP_BIN" --set-password || die 'Password del Wi-Fi non impostata. Rilanciare: sh install_access.sh --password'
    elif [ "$CHANGE_PASSWORD" = 1 ]; then
      die 'La password si sceglie da una sessione SSH interattiva (terminale).'
    else
      echo 'AVVISO: nessuna password del Wi-Fi e nessun terminale per chiederla: il Wi-Fi NON partira'"'"' finche'"'"' non la imposti (sh install_access.sh --password).' >&2
    fi
  fi

  # Il socket sul cavo (0.0.0.0:PORTA) e quello del Wi-Fi (10.250.250.1:PORTA) hanno la stessa porta: per Linux si
  # scontrano ("Address already in use") se NON dichiarano entrambi ReusePort. Il pannello installato da una versione
  # precedente non ce l'ha: lo aggiungo qui.
  FILE_CHANGED=0
  if ! grep -q '^ReusePort=true$' "$PANEL_SOCKET"; then
    sed -i '/^\[Socket\]$/a ReusePort=true' "$PANEL_SOCKET"
    grep -q '^ReusePort=true$' "$PANEL_SOCKET" || die "Impossibile aggiungere ReusePort a $PANEL_SOCKET"
    FILE_CHANGED=1
  fi

  # Secondo socket del pannello, sull'indirizzo privato del Wi-Fi. FreeBind: esiste anche quando
  # wlan0 non c'e' ancora, quindi non puo' far fallire l'avvio.
  write_if_changed "$WIFI_SOCKET" <<EOF
[Unit]
Description=Raptor VPN - pannello sul Wi-Fi di servizio ($AP_ADDRESS)

[Socket]
ListenStream=$AP_ADDRESS:$PORT
FreeBind=true
ReusePort=true
Service=tailscale-panel.service
NoDelay=true

[Install]
WantedBy=sockets.target
EOF
  install -d -m 0755 -o root -g root "$WIFI_DROPIN_DIR"
  write_if_changed "$WIFI_DROPIN" <<'EOF'
[Service]
# Il pannello e' un solo servizio con due socket: quello sul cavo e quello sul Wi-Fi di servizio.
Sockets=tailscale-panel.socket tailscale-panel-wifi.socket
EOF
  systemctl daemon-reload
  systemctl enable tailscale-panel-wifi.socket >/dev/null 2>&1 || die 'Impossibile abilitare tailscale-panel-wifi.socket'
  if [ "$FILE_CHANGED" = 1 ] || ! systemctl is-active --quiet tailscale-panel-wifi.socket; then
    restart_panel
  fi

  # Mai scrivere "attraverso" una unit mascherata (collegamento a /dev/null) o rimasta vuota:
  # la si toglie prima e si ricrea da zero.
  systemctl unmask raptor-ap.service >/dev/null 2>&1 || true
  rm -f "$AP_UNIT"
  cat > "$AP_UNIT" <<EOF
[Unit]
Description=Raptor VPN - Wi-Fi di servizio (punto di accesso per configurare la scheda)
After=systemd-networkd.service wpa_supplicant.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 $AP_BIN
RuntimeDirectory=raptor-ap
RuntimeDirectoryMode=0755
TimeoutStopSec=30
Restart=no
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$AP_UNIT"
  [ -s "$AP_UNIT" ] && [ ! -L "$AP_UNIT" ] || die "Unit $AP_UNIT non scritta correttamente"
  systemctl daemon-reload
  systemctl enable raptor-ap.service >/dev/null 2>&1 || die 'Impossibile abilitare raptor-ap.service'
  [ "$(systemctl is-enabled raptor-ap.service 2>/dev/null || true)" = enabled ] || die 'raptor-ap.service non risulta abilitato (mascherato?): controllare systemctl status raptor-ap'
  systemctl restart --no-block raptor-ap.service || true
  echo
  echo 'Wi-Fi di servizio installato: parte ad ogni avvio e dura 10 minuti.'
  if [ -s "$AP_PSK" ]; then
    echo 'Prova subito: sul telefono cerca la rete "Raptor VPN - <IP>", collegati con la password scelta'
    echo "e apri https://$AP_ADDRESS:$PORT (l'avviso del certificato e' normale)."
    echo 'Android: se dice "senza Internet", scegli di restare collegato (o spegni i dati mobili).'
  fi
  echo 'Per riaccenderlo dopo i 10 minuti: togli e ridai corrente. Se la scheda si bloccasse con il Wi-Fi: ENABLED=0 in /etc/raptor-ap.conf.'
elif [ "$AP" = off ]; then
  if [ -e "$AP_UNIT" ]; then
    systemctl disable --now raptor-ap.service >/dev/null 2>&1 || true
    echo 'Wi-Fi di servizio disattivato (il servizio resta installato, spento).'
  else
    echo 'Wi-Fi di servizio: non installato.'
  fi
  # Il pannello torna a un solo socket (cavo): niente porta aperta sull'indirizzo del Wi-Fi.
  if [ -e "$WIFI_SOCKET" ] || [ -e "$WIFI_DROPIN" ]; then
    systemctl disable --now tailscale-panel-wifi.socket >/dev/null 2>&1 || true
    rm -f "$WIFI_SOCKET" "$WIFI_DROPIN"
    rmdir "$WIFI_DROPIN_DIR" 2>/dev/null || true
    restart_panel
  fi
  echo "La password scelta resta in $AP_PSK: se riattivi il Wi-Fi viene riusata (cambiarla: sh install_access.sh --password)."
fi
# Scrive tutto sulla microSD: se si stacca l'alimentazione subito dopo, i file non restano vuoti.
sync
printf '\nFatto.\n'
