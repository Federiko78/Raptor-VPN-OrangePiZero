#!/bin/sh
# Read-only checks. No credentials, keys, peer list or Tailscale identity are printed.
set -u
ok=1
FRESH=false
if [ "${1:-}" = --fresh ]; then FRESH=true; fi
line() { printf '%-42s %s\n' "$1" "$2"; }
expect_active() {
  name=$1
  status=$(timeout 10 systemctl is-active "$name" 2>/dev/null || true)
  if [ "$status" = active ]; then line "$name" 'OK (active)'; else line "$name" "ERRORE ($status)"; ok=0; fi
}
line '===== FACTORY CHECK =====' ''
if python3 -c 'import sys; sys.path.insert(0, "/opt/tailscale-panel"); from password_policy import password_error; assert password_error("Abcdefghij12") is None; assert password_error("abcdefghij12") is not None; assert password_error("Abcdefgh1") is not None' 2>/dev/null; then
  line 'Regole password v1.5.0' 'OK (12-128, maiuscola/minuscola/numero)'
else
  line 'Regole password v1.5.0' 'ERRORE: modulo non presente o policy incoerente'; ok=0
fi
line 'OS' "$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"')"
line 'Architettura' "$(dpkg --print-architecture)"
line 'Kernel' "$(uname -r)"
expect_active tailscaled.service
expect_active tailscale-panel.socket
# Porta del pannello: la si cambia dal pannello, la fonte e' l'unita' socket.
PANEL_PORT=$(sed -n 's/^ListenStream=0\.0\.0\.0:\([0-9]\{1,5\}\)$/\1/p' /etc/systemd/system/tailscale-panel.socket 2>/dev/null | head -n 1)
PANEL_PORT=${PANEL_PORT:-60000}
# Il pannello e' attivato dalla socket: dopo un riavvio parte alla prima connessione. Lo
# "svegliamo" prima di controllarlo, cosi' il risultato non dipende dal momento. Se non riesce
# a partire, qui resta ERRORE (guasto vero).
WAKE_IP=$(ip -4 -o addr show dev end0 scope global 2>/dev/null | awk '{split($4,a,"/"); if (a[1] !~ /^169\.254\./) {print a[1]; exit}}')
if [ -n "$WAKE_IP" ]; then
  curl --noproxy '*' -sk --connect-timeout 5 --max-time 10 -o /dev/null "https://$WAKE_IP:$PANEL_PORT/login" 2>/dev/null || true
  sleep 1
fi
expect_active tailscale-panel.service
expect_active tailscale-panel-route-guard.service
expect_active avahi-daemon.service
if [ "$(systemctl is-enabled tailscale-panel-net-recovery.service 2>/dev/null || true)" = enabled ]; then
  line 'Recovery Ethernet a riavvio' 'OK (enabled)'
else
  line 'Recovery Ethernet a riavvio' 'ERRORE (not enabled)'; ok=0
fi
if [ -x /usr/local/libexec/tailscale-panel-port-helper ] && \
   grep -Fq '/usr/local/libexec/tailscale-panel-port-helper ""' /etc/sudoers.d/tailscale-panel 2>/dev/null && \
   [ "$(systemctl is-enabled tailscale-panel-port-recovery.service 2>/dev/null || true)" = enabled ] && \
   [ "$(printf '{"action":"nonsense"}' | timeout 12 runuser -u tspanel -- sudo -n /usr/local/libexec/tailscale-panel-port-helper 2>/dev/null | grep -c '"ok": false' || true)" = 1 ]; then
  line "Porta del pannello da GUI (porta $PANEL_PORT)" 'OK (programma root autorizzato, ripristino a riavvio attivo)'
else
  line 'Porta del pannello da GUI' 'ERRORE: programma, regola sudoers o servizio di ripristino mancanti (rilanciare install_tailscale_panel.sh)'; ok=0
fi
if [ -e /var/lib/tailscale-panel-port/pending.json ]; then
  line 'Cambio di porta' 'DA VERIFICARE: in sospeso, non confermato (si ripristina da solo)'
fi
if [ "$(systemctl show tailscale-panel.service -p ReadWritePaths --value 2>/dev/null)" = /etc/tailscale-panel ]; then
  line 'Fix cambio password' 'OK'
else
  line 'Fix cambio password' 'ERRORE: ReadWritePaths non impostato'; ok=0
fi
if [ "$(systemctl show tailscale-panel.service -p MemoryMax --value 2>/dev/null)" = 167772160 ] && \
   [ "$(systemctl show tailscale-panel.service -p LockPersonality --value 2>/dev/null)" = yes ]; then
  line 'Hardening unit systemd' 'OK (MemoryMax, LockPersonality)'
else
  line 'Hardening unit systemd' 'ERRORE: unit non aggiornata (rilanciare install_tailscale_panel.sh)'; ok=0
fi
if [ -s /etc/tailscale-panel/auth.json ] && \
   [ "$(stat -c '%a' /etc/tailscale-panel/auth.json 2>/dev/null)" = 600 ]; then
  line 'Password Web UI' 'OK (hash salvato, permessi 600)'
else
  line 'Password Web UI' 'ERRORE: credenziali assenti o permessi da correggere'; ok=0
fi
if [ -x /usr/local/libexec/tailscale-panel-auth ] && [ -s /opt/tailscale-panel/panel_assets.py ] && \
   grep -Fq '/usr/local/libexec/tailscale-panel-auth ""' /etc/sudoers.d/tailscale-panel 2>/dev/null && \
   [ "$(printf '{"action":"nonsense"}' | timeout 12 runuser -u tspanel -- sudo -n /usr/local/libexec/tailscale-panel-auth 2>/dev/null | grep -c '"ok": false' || true)" = 1 ]; then
  line 'Accesso Tailscale dal pannello' 'OK (programma root autorizzato, risposta di prova corretta)'
else
  line 'Accesso Tailscale dal pannello' 'ERRORE: programma o regola sudoers mancanti (rilanciare install_tailscale_panel.sh)'; ok=0
fi
if langs=$(python3 -c 'import sys; sys.path.insert(0, "/opt/tailscale-panel"); import panel_i18n as m; c = m.Catalog("/opt/tailscale-panel/i18n"); assert not c.problems and "en" in c.codes() and len(c.langs["en"]["ui"]) > 100; print(" ".join(c.codes()))' 2>/dev/null); then
  line 'Lingue del pannello' "OK ($langs; la prima e' la predefinita)"
else
  line 'Lingue del pannello' 'ERRORE: file lingua mancanti o non validi (rilanciare install_tailscale_panel.sh)'; ok=0
fi
if [ -f /etc/tailscale-panel-lan.conf ] && [ ! -L /etc/tailscale-panel-lan.conf ] && \
   [ "$(stat -c '%U:%G' /etc/tailscale-panel-lan.conf 2>/dev/null)" = root:root ] && \
   grep -Fq "INTERFACE_FILE = '/etc/tailscale-panel-lan.conf'" /usr/local/libexec/tailscale-panel-discovery 2>/dev/null && \
   grep -Fq "INTERFACE_FILE = '/etc/tailscale-panel-lan.conf'" /usr/local/libexec/tailscale-panel-helper 2>/dev/null; then
  line 'Scanner LAN: interfaccia configurata' 'OK'
else
  line 'Scanner LAN: interfaccia configurata' 'ERRORE: configurazione non coerente'; ok=0
fi
if command -v arp-scan >/dev/null 2>&1 && [ -x /usr/local/libexec/tailscale-panel-discovery ]; then
  line 'Scanner LAN (arp-scan)' 'OK'
else
  line 'Scanner LAN (arp-scan)' 'ERRORE'; ok=0
fi
if /usr/sbin/iptables -t mangle -S FORWARD 2>/dev/null | grep -Eq -- '-i tailscale0 -o end0 -j TSPANEL_M_[AB]'; then
  line 'IPv4 mangle/forward pre-Tailscale' 'OK (regola presente)'
else
  line 'IPv4 mangle/forward pre-Tailscale' 'ERRORE (filtro assente)'; ok=0
fi
if /usr/sbin/ip6tables -t mangle -C FORWARD -i tailscale0 -o end0 -j DROP 2>/dev/null; then
  line 'Blocco IPv6 Tailscale -> LAN' 'OK'
else
  line 'Blocco IPv6 Tailscale -> LAN' 'ERRORE (filtro assente)'; ok=0
fi
if [ -r /var/lib/tailscale-panel-guard/policy.json ]; then
  if python3 -c 'import json; d=json.load(open("/var/lib/tailscale-panel-guard/policy.json")); assert d.get("mode") in ("off", "selected", "all", "alias", "translated")' 2>/dev/null; then
    line 'Policy persistente' 'OK'
  else
    line 'Policy persistente' 'ERRORE (policy non valida)'; ok=0
  fi
fi
if [ "$FRESH" = true ]; then
  if python3 - <<'CHECK_INITIAL'
import json
p='/var/lib/tailscale-panel-guard/policy.json'
d=json.load(open(p,encoding='utf8'))
assert d == {'mode':'off','subnets':'','selected_hosts':[]}, d
CHECK_INITIAL
  then
    line 'Policy Factory iniziale' 'OK (LAN OFF, zero host)'
  else
    line 'Policy Factory iniziale' 'ERRORE (non pulita)'; ok=0
  fi
  # The deny rule must be the default verdict in the active panel chain.
  ACTIVE=$(iptables -t mangle -S FORWARD 2>/dev/null | sed -n 's/.*-i tailscale0 -o end0 -j \(TSPANEL_M_[AB]\).*/\1/p' | head -1)
  if [ -n "$ACTIVE" ] && iptables -t mangle -S "$ACTIVE" 2>/dev/null | grep -Fqx -- "-A $ACTIVE -j DROP"; then
    line 'Mangle Factory fail-closed' 'OK (DROP di default)'
  else
    line 'Mangle Factory fail-closed' 'ERRORE'; ok=0
  fi
fi
if [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" = 1 ]; then
  line 'IP forwarding IPv4' 'OK'
else
  line 'IP forwarding IPv4' 'ERRORE: disabilitato'; ok=0
fi
line 'Spazio root libero (MiB)' "$(df -Pm / | awk 'NR==2 {print $4}')"
LAN_IP=$(ip -4 -o addr show dev end0 scope global 2>/dev/null | awk '{split($4,a,"/"); if (a[1] !~ /^169\.254\./) {print a[1]; exit}}')
line 'IP attuale end0' "${LAN_IP:-non assegnato}"
if [ -n "$LAN_IP" ]; then
  STATUS=$(curl --noproxy '*' -sk --connect-timeout 5 --max-time 8 -o /dev/null -w '%{http_code}' "https://$LAN_IP:$PANEL_PORT/login" 2>/dev/null || true)
  if [ "$STATUS" = 200 ]; then
    line 'HTTPS /login su Ethernet' 'OK (200)'
  else
    line 'HTTPS /login su Ethernet' "ERRORE (${STATUS:-senza risposta})"; ok=0
  fi
fi
if command -v runuser >/dev/null 2>&1 && [ -x /usr/local/libexec/tailscale-panel-net-helper ]; then
  NET=$(printf '{"action":"status"}' | timeout 12 runuser -u tspanel -- sudo -n /usr/local/libexec/tailscale-panel-net-helper 2>/dev/null || true)
  if printf '%s' "$NET" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not d.get("ok"))' 2>/dev/null; then
    line 'Netplan helper / sudo' 'OK'
    if printf '%s' "$NET" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not d["network"].get("supported"))' 2>/dev/null; then
      line 'DHCP/IP statico da GUI' 'Supportato'
    else
      line 'DHCP/IP statico da GUI' 'DA VERIFICARE: file Netplan diversi dal profilo previsto'
    fi
  else
    line 'Netplan helper / sudo' 'ERRORE'; ok=0
  fi
fi
# L'IP di recupero 169.254.X.Y e' una funzione rimossa: se ne resta traccia, la si segnala.
if [ -e /etc/raptor-recovery.conf ]; then
  line 'IP di recupero (rimosso)' 'DA VERIFICARE: configurazione residua, lanciare sh update.sh'
elif grep -qs '169\.254\.' /etc/netplan/90-tailscale-panel-end0.yaml; then
  line 'IP di recupero (rimosso)' 'DA VERIFICARE: indirizzo 169.254.x.x ancora nel Netplan del pannello (salvare la rete dal pannello lo toglie)'
fi
if [ -x /usr/local/libexec/raptor-eventlog ]; then
  if [ "$(systemctl is-enabled raptor-eventlog.service 2>/dev/null || true)" = enabled ] \
     && [ "$(systemctl is-enabled raptor-eventlog-heartbeat.timer 2>/dev/null || true)" = enabled ] \
     && [ -s /var/lib/raptor-events/events.jsonl ]; then
    line 'Registro eventi' 'OK (attivo, battito ogni 5 min)'
  else
    line 'Registro eventi' 'ERRORE: servizi non abilitati o registro vuoto (sh install_eventlog.sh)'; ok=0
  fi
else
  line 'Registro eventi' 'non installato (consigliato: sh install_eventlog.sh)'
fi
if [ -x /usr/local/libexec/raptor-ap ]; then
  if [ "$(systemctl is-enabled raptor-ap.service 2>/dev/null || true)" = enabled ]; then
    line 'Wi-Fi di servizio' 'OK (abilitato)'
    # Un Wi-Fi acceso ma incompleto non serve a niente: password, secondo socket e programmi.
    if [ ! -s /etc/raptor-ap.psk ]; then
      line 'Wi-Fi di servizio' 'DA VERIFICARE: nessuna password (sh install_access.sh --password)'
    fi
    if [ ! -e /etc/systemd/system/tailscale-panel-wifi.socket ] || ! systemctl is-active --quiet tailscale-panel-wifi.socket; then
      line 'Wi-Fi di servizio' 'DA VERIFICARE: pannello non in ascolto sul Wi-Fi (sh install_access.sh --ap on)'
    fi
    for tool in hostapd dnsmasq iptables; do
      command -v "$tool" >/dev/null 2>&1 || line 'Wi-Fi di servizio' "DA VERIFICARE: manca $tool (sh install_access.sh --ap on)"
    done
  else
    line 'Wi-Fi di servizio' 'installato ma disattivato'
  fi
else
  line 'Wi-Fi di servizio' 'non installato (facoltativo)'
fi
printf '\n'
if [ "$ok" = 1 ]; then
  echo 'VERIFICA FACTORY COMPLETATA (controlli essenziali OK).'
  exit 0
else
  echo 'VERIFICA FACTORY: presenti errori; esaminare prima di mettere in produzione.'
  exit 1
fi
