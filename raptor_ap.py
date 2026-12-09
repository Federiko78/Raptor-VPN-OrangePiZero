#!/usr/bin/env python3
"""Raptor VPN - Wi-Fi di servizio: punto di accesso collegabile per configurare la scheda dal telefono.

Dopo ogni avvio la scheda apre per 10 minuti (DURATION) una rete Wi-Fi chiamata
"Raptor VPN - <IP>" (l'IP e' quello della porta Ethernet, oppure "nessun IP"). Il telefono
si collega con la password scelta all'installazione e apre il pannello su
https://10.250.250.1:<porta>: cosi' si configura tutto anche senza conoscere la rete cablata.

Cosa puo' fare chi e' collegato al Wi-Fi: SOLO parlare con il pannello (login con la sua password).
  - rete a parte (10.250.250.0/24), DHCP dedicato senza gateway e senza DNS;
  - firewall proprio (catena RAPTOR_AP, IPv4 e IPv6): dal Wi-Fi entrano solo il DHCP e la porta del
    pannello; niente SSH, niente inoltro verso la LAN o verso Tailscale, in nessuna direzione.
    Senza firewall applicato il Wi-Fi non parte;
  - password WPA2 scelta dall'installatore, in /etc/raptor-ap.psk (solo root), mai scritta nei log.
Senza quel file il Wi-Fi non parte.

Passati i 10 minuti la rete si spegne. Se in quel momento c'e' ancora un telefono collegato resta
accesa a blocchi di 1 minuto, fino a 30 minuti in piu' (KEEP_WHILE_CONNECTED=0 per non farlo).
Per riaccenderla basta riavviare la scheda (togliere e ridare corrente).

Configurazione opzionale in /etc/raptor-ap.conf (ENABLED, DURATION, CHANNEL, IFACE, WAIT_IP,
KEEP_WHILE_CONNECTED). Il servizio e' raptor-ap.service; per rilanciarlo a mano:  systemctl restart raptor-ap

Uso da riga di comando (come root):
  raptor-ap                    avvia il servizio (lo fa systemd)
  raptor-ap --set-password     chiede e salva la password del Wi-Fi
  raptor-ap --refresh-firewall riallinea il firewall alla porta del pannello (lo usa il cambio porta)
"""
import getpass
import ipaddress
import json
import os
import pathlib
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

CONF = pathlib.Path('/etc/raptor-ap.conf')
PSK_FILE = pathlib.Path('/etc/raptor-ap.psk')
LAN_CONF = pathlib.Path('/etc/tailscale-panel-lan.conf')
WIFI_SOCKET = pathlib.Path('/etc/systemd/system/tailscale-panel-wifi.socket')
RUN_DIR = pathlib.Path('/run/raptor-ap')
PREFIX = 'Raptor VPN - '
NO_IP = 'nessun IP'
AP_ADDRESS = '10.250.250.1'                       # deve coincidere con l'unita' socket scritta dall'installer
AP_NET = ipaddress.ip_network('10.250.250.0/24')
DHCP_FIRST = '10.250.250.10'
DHCP_LAST = '10.250.250.40'
CHAIN = 'RAPTOR_AP'
CHAIN_FWD = 'RAPTOR_AP_FWD'
IFACE_WAIT = 60   # secondi di attesa massima del driver Wi-Fi dopo aver ottenuto l'IP
EXTEND_STEP = 60  # a fine tempo, se c'e' ancora un telefono collegato: proroga di un minuto...
EXTEND_MAX = 1800  # ...fino a questo massimo in piu' (secondi)
MAX_CLIENTS = 4
DEFAULTS = {'ENABLED': 1, 'DURATION': 600, 'CHANNEL': 6, 'IFACE': 'wlan0', 'WAIT_IP': 40,
            'KEEP_WHILE_CONNECTED': 1}
STOP = threading.Event()


def log(message):
    print('raptor-ap: ' + message, flush=True)


def parse_conf(text):
    """Legge KEY=VALUE; valori fuori range o strani tornano al predefinito."""
    conf = dict(DEFAULTS)
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = (x.strip() for x in line.split('=', 1))
        value = value.split('#', 1)[0].strip()   # commento sulla stessa riga: DURATION=600  # secondi
        if key in ('ENABLED', 'KEEP_WHILE_CONNECTED') and value in ('0', '1'):
            conf[key] = int(value)
        elif key == 'DURATION' and value.isdigit() and 60 <= int(value) <= 3600:
            conf[key] = int(value)
        elif key == 'WAIT_IP' and value.isdigit() and 5 <= int(value) <= 300:
            conf[key] = int(value)
        elif key == 'CHANNEL' and value.isdigit() and 1 <= int(value) <= 11:
            conf[key] = int(value)
        elif key == 'IFACE' and re.fullmatch(r'[a-z][a-z0-9]{0,14}', value):
            conf[key] = value
    return conf


def load_conf():
    try:
        return parse_conf(CONF.read_text())
    except OSError:
        return dict(DEFAULTS)


# --- password del Wi-Fi ----------------------------------------------------------------------------

def passphrase_error(text, minimum=12):
    """Messaggio di rifiuto (italiano) oppure None. WPA2 vuole 8-63 caratteri ASCII stampabili."""
    if not isinstance(text, str) or not (minimum <= len(text) <= 63):
        return 'La password del Wi-Fi deve avere da %d a 63 caratteri.' % minimum
    if not all(32 <= ord(c) <= 126 for c in text):
        return 'La password del Wi-Fi puo\' contenere solo caratteri ASCII normali (niente accenti ne\' emoji).'
    if text != text.strip():
        return 'La password del Wi-Fi non puo\' iniziare o finire con uno spazio.'
    return None


def read_passphrase(path=None):
    """Legge la password salvata. Rifiuta un file che non sia di root o sia leggibile da altri."""
    path = pathlib.Path(path or PSK_FILE)
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode)) or info.st_uid != 0 or info.st_mode & 0o077:
            log('%s non e\' un file di root con permessi 0600: lo ignoro' % path)
            return None
        text = os.read(fd, 256).decode('ascii', 'replace').rstrip('\n')
    finally:
        os.close(fd)
    if passphrase_error(text, minimum=8):
        log('la password nel file %s non e\' valida' % path)
        return None
    return text


def write_passphrase(text, path=None):
    path = pathlib.Path(path or PSK_FILE)
    error = passphrase_error(text)
    if error:
        raise ValueError(error)
    tmp = path.with_name(path.name + '.new')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(text + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(str(tmp), 0o600)
        os.replace(str(tmp), str(path))
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def set_password_interactive():
    if os.geteuid() != 0 or not os.isatty(0):
        print('ERRORE: la password del Wi-Fi si imposta da una sessione SSH interattiva, come root.', file=sys.stderr)
        return 1
    print('Password del Wi-Fi di servizio: da 12 a 63 caratteri, niente accenti. Non viene mostrata.')
    for _ in range(3):
        try:
            first = getpass.getpass('Nuova password del Wi-Fi: ')
            second = getpass.getpass('Ripeti la password: ')
        except (EOFError, KeyboardInterrupt):
            print('\nAnnullato: password del Wi-Fi non modificata.', file=sys.stderr)
            return 1
        if first != second:
            print('Le due password non coincidono. Riprova.')
            continue
        error = passphrase_error(first)
        if error:
            print(error)
            continue
        write_passphrase(first)
        print('Password del Wi-Fi salvata (non viene mai mostrata). Vale dal prossimo avvio del Wi-Fi.')
        return 0
    print('Troppi tentativi: password del Wi-Fi non modificata.', file=sys.stderr)
    return 1


# --- indirizzi e nome della rete ------------------------------------------------------------------

def lan_device():
    try:
        name = LAN_CONF.read_text().strip()
        if re.fullmatch(r'[A-Za-z0-9._-]{1,15}', name):
            return name
    except OSError:
        pass
    return 'end0'


def pick_ip(addr_json):
    """Primo IPv4 "vero" della porta: scarta loopback e 169.254.x.x (link-local)."""
    try:
        interfaces = json.loads(addr_json)
    except (TypeError, ValueError):
        return None
    for iface in interfaces if isinstance(interfaces, list) else []:
        infos = iface.get('addr_info') if isinstance(iface, dict) else None
        for addr in infos if isinstance(infos, list) else []:
            if not isinstance(addr, dict) or addr.get('family') != 'inet' or addr.get('scope') != 'global':
                continue
            try:
                ip = ipaddress.IPv4Address(addr.get('local', ''))
            except ValueError:
                continue
            if ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                continue
            return str(ip)
    return None


def current_ip(dev):
    try:
        done = subprocess.run(['ip', '-j', '-4', 'addr', 'show', 'dev', dev],
                              capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return pick_ip(done.stdout) if done.returncode == 0 else None


def make_ssid(ip):
    ssid = PREFIX + (str(ipaddress.IPv4Address(ip)) if ip else NO_IP)
    assert len(ssid.encode()) <= 32 and ssid.isascii()
    return ssid


def routes_overlapping_ap(route_json, iface):
    """Reti gia' presenti sulla scheda (non su wlan0) che si sovrappongono a quella del Wi-Fi."""
    try:
        routes = json.loads(route_json)
    except (TypeError, ValueError):
        return []
    found = []
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict) or route.get('dev') == iface:
            continue
        dst = route.get('dst')
        if not isinstance(dst, str) or dst == 'default':
            continue
        try:
            net = ipaddress.ip_network(dst, strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.overlaps(AP_NET):
            found.append(str(net))
    return found


def conflicting_networks(iface):
    try:
        done = subprocess.run(['ip', '-j', '-4', 'route', 'show'], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return routes_overlapping_ap(done.stdout, iface) if done.returncode == 0 else []


# --- configurazioni di hostapd e dnsmasq -----------------------------------------------------------

def hostapd_conf(iface, ssid, passphrase, channel):
    return '\n'.join([
        'interface=' + iface,
        'driver=nl80211',
        'ssid=' + ssid,
        'hw_mode=g',
        'channel=%d' % channel,
        'ieee80211n=0',
        'auth_algs=1',
        'wpa=2',
        'wpa_key_mgmt=WPA-PSK',
        'rsn_pairwise=CCMP',
        'wpa_passphrase=' + passphrase,
        'macaddr_acl=0',            # chiunque conosca la password puo' collegarsi
        'ap_isolate=1',             # i telefoni collegati non si vedono fra loro
        'max_num_sta=%d' % MAX_CLIENTS,
        'logger_syslog=-1',
        'logger_syslog_level=2',
        '',
    ])


def dnsmasq_conf(iface, lease_file, user):
    """Solo DHCP: niente DNS (port=0), niente gateway e niente DNS offerti ai client."""
    return '\n'.join([
        'port=0',
        'interface=' + iface,
        'listen-address=' + AP_ADDRESS,
        'bind-dynamic',
        'no-hosts',
        'no-resolv',
        'no-poll',
        'no-ping',
        'dhcp-authoritative',
        'dhcp-range=%s,%s,255.255.255.0,2h' % (DHCP_FIRST, DHCP_LAST),
        'dhcp-option=3',            # nessun gateway: il telefono non instrada nulla verso la scheda
        'dhcp-option=6',            # nessun DNS
        'dhcp-leasefile=' + str(lease_file),
        'pid-file=',
        'user=' + user,
        '',
    ])


def dhcp_user():
    for name in ('dnsmasq', 'nobody'):
        try:
            return pwd.getpwnam(name)
        except KeyError:
            continue
    return None


# --- porta del pannello e firewall -----------------------------------------------------------------

def wifi_port():
    """Porta del pannello sul Wi-Fi: la scrive l'installer nell'unita' socket (e la segue il cambio porta)."""
    try:
        text = WIFI_SOCKET.read_text()
    except OSError:
        return None
    found = re.findall(r'(?m)^ListenStream=%s:(\d{1,5})$' % re.escape(AP_ADDRESS), text)
    if len(found) != 1 or not 1024 <= int(found[0]) <= 65535:
        return None
    return int(found[0])


def firewall_rules(family, iface, port):
    """(catene, agganci) del firewall, solo argomenti senza il comando.

    catene:  (tabella, nome) -> regole in ordine. RAPTOR_AP filtra cio' che il Wi-Fi manda alla scheda;
             RAPTOR_AP_FWD scarta tutto cio' che dal Wi-Fi o verso il Wi-Fi vorrebbe essere inoltrato.
    agganci: (tabella, INPUT|FORWARD, condizione, catena), dal piu' alto al piu' basso.

    L'inoltro e' bloccato due volte: in `filter` e in `mangle` (IPv4). Tailscale mette in `filter`/FORWARD una
    sua catena IN CIMA ogni volta che parte e li' accetta cio' che va verso tailscale0: se partisse dopo di noi
    starebbe sopra le nostre regole. `mangle` viene prima di `filter` e Tailscale non ci scrive.
    """
    drop = [['-j', 'DROP']]
    chains = {('filter', CHAIN_FWD): drop}
    hooks = [('filter', 'INPUT', ['-i', iface], CHAIN),
             ('filter', 'FORWARD', ['-i', iface], CHAIN_FWD),
             ('filter', 'FORWARD', ['-o', iface], CHAIN_FWD)]
    if family == 4:
        chains[('filter', CHAIN)] = [
            ['-i', 'lo', '-j', 'RETURN'],                                         # la scheda parla con se stessa
            ['!', '-i', iface, '-j', 'DROP'],                                     # l'indirizzo del Wi-Fi non si usa da fuori
            ['-p', 'udp', '--sport', '68', '--dport', '67', '-j', 'ACCEPT'],      # DHCP
            ['-p', 'tcp', '-d', AP_ADDRESS, '--dport', str(port), '-j', 'ACCEPT'],  # il pannello
            ['-j', 'DROP'],
        ]
        chains[('mangle', CHAIN_FWD)] = drop
        hooks.insert(0, ('filter', 'INPUT', ['-d', AP_ADDRESS], CHAIN))
        hooks += [('mangle', 'FORWARD', ['-i', iface], CHAIN_FWD), ('mangle', 'FORWARD', ['-o', iface], CHAIN_FWD)]
    else:
        chains[('filter', CHAIN)] = drop                                          # su IPv6 dal Wi-Fi non entra niente
    return chains, hooks


def run_quiet(args, timeout=15):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def jump_rules(ipt, table, hook, chain):
    """Regole gia' presenti in table/hook che saltano a `chain`, pronte per -D."""
    done = run_quiet([ipt, '-w', '5', '-t', table, '-S', hook])
    found = []
    for line in done.stdout.splitlines() if done.returncode == 0 else []:
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if tokens[:2] == ['-A', hook] and tokens[-2:] == ['-j', chain]:
            found.append(tokens[2:])
    return found


def remove_firewall(binaries=('iptables', 'ip6tables')):
    for name in binaries:
        ipt = shutil.which(name)
        if not ipt:
            continue
        for table, hook in (('filter', 'INPUT'), ('filter', 'FORWARD'), ('mangle', 'FORWARD')):
            for chain in (CHAIN, CHAIN_FWD):
                for rule in jump_rules(ipt, table, hook, chain):
                    run_quiet([ipt, '-w', '5', '-t', table, '-D', hook] + rule)
        for table in ('filter', 'mangle'):
            for chain in (CHAIN, CHAIN_FWD):
                run_quiet([ipt, '-w', '5', '-t', table, '-F', chain])
                run_quiet([ipt, '-w', '5', '-t', table, '-X', chain])


def build_plan(ipt, family, iface, port):
    """Comandi, nell'ordine giusto: prima le catene complete, solo dopo gli agganci."""
    chains, hooks = firewall_rules(family, iface, port)
    plan = [[ipt, '-w', '5', '-t', table, '-N', name] for table, name in chains]
    plan += [[ipt, '-w', '5', '-t', table, '-A', name] + rule for (table, name), rules in chains.items() for rule in rules]
    # Inseriti in ordine inverso, ciascuno in posizione 1: alla fine il primo dell'elenco e' in cima.
    for table, hook, match, chain in reversed(hooks):
        plan.append([ipt, '-w', '5', '-t', table, '-I', hook, '1'] + match + ['-j', chain])
    return plan


def disable_ipv6(iface):
    """Spegne IPv6 sull'interfaccia (niente indirizzo link-local, quindi niente sshd raggiungibile da li')."""
    try:
        pathlib.Path('/proc/sys/net/ipv6/conf/%s/disable_ipv6' % iface).write_text('1')
        return True
    except OSError:
        return False


def apply_firewall(iface, port):
    """Costruisce le catene e le aggancia IN CIMA a INPUT e FORWARD. Errore = il Wi-Fi non parte."""
    ipt4 = shutil.which('iptables')
    if not ipt4:
        raise RuntimeError('iptables non disponibile')
    remove_firewall()
    for args in build_plan(ipt4, 4, iface, port):
        done = run_quiet(args)
        if done.returncode:
            remove_firewall()
            raise RuntimeError('firewall IPv4 non applicato (%s): %s' % (' '.join(args[3:]), done.stderr.strip()[-120:]))
    # IPv6: dal Wi-Fi non deve arrivare niente (sshd ascolta anche su IPv6 link-local).
    ipt6 = shutil.which('ip6tables')
    blocked_v6 = bool(ipt6) and all(run_quiet(args).returncode == 0 for args in build_plan(ipt6, 6, iface, port))
    blocked_v6 = disable_ipv6(iface) or blocked_v6
    if not blocked_v6:
        remove_firewall()
        raise RuntimeError('IPv6 sul Wi-Fi non bloccato (ne\' ip6tables ne\' sysctl disponibili)')


def refresh_firewall():
    """Dopo un cambio di porta: se il Wi-Fi e' acceso, sostituisce la regola della porta in un colpo solo.

    Si usa iptables-restore: svuota e riempie la catena in una sola transazione, cosi' non c'e' mai un
    istante senza filtro (le regole di aggancio restano dove sono)."""
    ipt4 = shutil.which('iptables')
    if not ipt4 or run_quiet([ipt4, '-w', '5', '-S', CHAIN]).returncode:
        return 0                      # catena assente: Wi-Fi spento, niente da fare
    port = wifi_port()
    if port is None:
        log('porta del pannello sul Wi-Fi non leggibile: firewall non aggiornato')
        return 1
    restore = shutil.which('iptables-restore')
    if not restore:
        raise RuntimeError('iptables-restore non disponibile')
    chains, _ = firewall_rules(4, load_conf()['IFACE'], port)
    text = '\n'.join(['*filter', '-F ' + CHAIN] + ['-A %s %s' % (CHAIN, ' '.join(rule)) for rule in chains[('filter', CHAIN)]]
                     + ['COMMIT', ''])
    done = subprocess.run([restore, '--noflush', '-w', '5'], input=text, capture_output=True, text=True, timeout=20)
    if done.returncode:
        raise RuntimeError('firewall del Wi-Fi non aggiornato: ' + done.stderr.strip()[-150:])
    log('firewall del Wi-Fi riallineato alla porta %d' % port)
    return 0


# --- il ciclo del servizio -----------------------------------------------------------------------

def wait_for_ip(dev, seconds):
    deadline = time.monotonic() + seconds
    while True:
        ip = current_ip(dev)
        if ip or STOP.is_set() or time.monotonic() >= deadline:
            return ip
        STOP.wait(2)


def wait_for_iface(iface, seconds):
    """All'avvio il driver Wi-Fi (xradio) puo' creare wlan0 dopo di noi: aspettiamo."""
    path = pathlib.Path('/sys/class/net/' + iface)
    deadline = time.monotonic() + seconds
    while not path.exists():
        if STOP.is_set() or time.monotonic() >= deadline:
            return False
        STOP.wait(1)
    return True


def free_wifi(iface):
    """Ferma wpa_supplicant (non serve: la scheda usa solo Ethernet) e sblocca la radio."""
    for unit in ('wpa_supplicant.service', 'wpa_supplicant@%s.service' % iface):
        subprocess.run(['systemctl', 'stop', unit], capture_output=True, timeout=20)
    if shutil.which('rfkill'):
        subprocess.run(['rfkill', 'unblock', 'wifi'], capture_output=True, timeout=10)


def has_station(iface):
    """True se almeno un telefono e' collegato (serve il comando iw; senza, si spegne a tempo)."""
    iw = shutil.which('iw')
    if not iw:
        return False
    try:
        done = subprocess.run([iw, 'dev', iface, 'station', 'dump'], capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and any(line.startswith('Station ') for line in done.stdout.splitlines())


def write_private(path, text, mode=0o600):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as stream:
        stream.write(text)


def stop_process(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def run_ap(conf):
    iface = conf['IFACE']
    passphrase = read_passphrase()
    if not passphrase:
        log('nessuna password del Wi-Fi impostata: niente AP (sh install_access.sh --password)')
        return 0
    hostapd = shutil.which('hostapd')
    dnsmasq = shutil.which('dnsmasq')
    if not hostapd or not dnsmasq:
        log('hostapd o dnsmasq non installati: niente AP (sh install_access.sh)')
        return 0
    port = wifi_port()
    if port is None:
        log('unita\' socket del pannello sul Wi-Fi mancante o illeggibile: niente AP (sh install_access.sh)')
        return 0
    ip = wait_for_ip(lan_device(), conf['WAIT_IP'])
    if STOP.is_set():
        return 0
    if not wait_for_iface(iface, IFACE_WAIT):
        log('interfaccia %s assente dopo %d s: niente AP (driver Wi-Fi non caricato?)' % (iface, IFACE_WAIT))
        return 0
    clash = conflicting_networks(iface)
    if clash:
        log('la rete %s e\' gia\' in uso (%s): niente AP, per non fare confusione di rotte' % (AP_NET, ', '.join(clash)))
        return 0
    user = dhcp_user()
    if user is None:
        log('nessun utente senza privilegi per il DHCP (nobody): niente AP')
        return 0
    ssid = make_ssid(ip)
    log('IP %s -> rete "%s" per %d s, pannello su %s:%d' % (ip or 'assente', ssid, conf['DURATION'], AP_ADDRESS, port))
    RUN_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    dhcp_dir = RUN_DIR / 'dhcp'
    dhcp_dir.mkdir(mode=0o700, exist_ok=True)
    os.chown(str(dhcp_dir), user.pw_uid, user.pw_gid)
    hostapd_file = RUN_DIR / 'hostapd.conf'
    dnsmasq_file = RUN_DIR / 'dnsmasq.conf'
    write_private(hostapd_file, hostapd_conf(iface, ssid, passphrase, conf['CHANNEL']))
    write_private(dnsmasq_file, dnsmasq_conf(iface, dhcp_dir / 'leases', user.pw_name))
    ap_proc = dhcp_proc = None
    code = 0
    try:
        free_wifi(iface)
        apply_firewall(iface, port)            # prima di tutto: senza firewall il Wi-Fi non esiste
        subprocess.run(['ip', 'addr', 'flush', 'dev', iface], capture_output=True, timeout=10)
        subprocess.run(['ip', 'addr', 'replace', AP_ADDRESS + '/24', 'brd', '+', 'dev', iface],
                       capture_output=True, timeout=10)
        ap_proc = subprocess.Popen([hostapd, str(hostapd_file)], stdin=subprocess.DEVNULL)
        STOP.wait(2)
        # hostapd puo' rimettere l'interfaccia su e giu': l'indirizzo si riafferma, e' innocuo se c'e' gia'.
        subprocess.run(['ip', 'addr', 'replace', AP_ADDRESS + '/24', 'brd', '+', 'dev', iface],
                       capture_output=True, timeout=10)
        if ap_proc.poll() is None:
            dhcp_proc = subprocess.Popen([dnsmasq, '--keep-in-foreground', '--conf-file=' + str(dnsmasq_file)],
                                         stdin=subprocess.DEVNULL)
        end = time.monotonic() + conf['DURATION']
        hard_end = end + EXTEND_MAX
        while not STOP.is_set():
            if ap_proc.poll() is not None:
                log('hostapd terminato in anticipo (codice %s)' % ap_proc.returncode)
                break
            if dhcp_proc is not None and dhcp_proc.poll() is not None:
                log('dnsmasq terminato in anticipo (codice %s)' % dhcp_proc.returncode)
                break
            now = time.monotonic()
            if now >= end:
                if conf['KEEP_WHILE_CONNECTED'] and now < hard_end and has_station(iface):
                    end = min(now + EXTEND_STEP, hard_end)
                    continue
                break
            STOP.wait(1)
    except RuntimeError as err:
        log('ERRORE: %s' % err)
        code = 1
    finally:
        stop_process(dhcp_proc)
        stop_process(ap_proc)
        subprocess.run(['ip', 'addr', 'flush', 'dev', iface], capture_output=True, timeout=10)
        subprocess.run(['ip', 'link', 'set', iface, 'down'], capture_output=True, timeout=10)
        remove_firewall()
        for leftover in (hostapd_file, dnsmasq_file, dhcp_dir / 'leases'):
            leftover.unlink(missing_ok=True)
    log('AP spento')
    return code


def main():
    if len(sys.argv) > 1:
        if len(sys.argv) == 2 and sys.argv[1] == '--set-password':
            return set_password_interactive()
        if len(sys.argv) == 2 and sys.argv[1] == '--refresh-firewall':
            if os.geteuid() != 0:
                print('serve root', file=sys.stderr)
                return 1
            try:
                return refresh_firewall()
            except RuntimeError as err:
                print('ERRORE: %s' % err, file=sys.stderr)
                return 1
        print('uso: raptor-ap [--set-password | --refresh-firewall]', file=sys.stderr)
        return 2
    conf = load_conf()
    if not conf['ENABLED']:
        log('disattivato in %s' % CONF)
        return 0
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    if os.geteuid() != 0:
        log('serve root')
        return 1
    return run_ap(conf)


if __name__ == '__main__':
    sys.exit(main())
