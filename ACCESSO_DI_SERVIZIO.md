# Accesso di servizio: Wi-Fi "Raptor VPN - <IP>"

Pensato per le schede consegnate ai clienti, quando **non conosci la rete a cui la scheda è attaccata**:
ti colleghi al Wi-Fi della scheda con il telefono, apri il pannello e configuri tutto da lì (IP, Tailscale,
rotte...), senza sapere né l'IP né la numerazione della rete del cliente.
**Da collaudare sulla scheda reale** prima di consegnare (vedi la lista in fondo).

Si installa con `sh install_access.sh` (lo lancia anche `install_factory.sh`).

## Come si usa

1. Alimenta la scheda con il cavo Ethernet attaccato, come sempre. Entro un paio di minuti compare sul telefono la rete
   Wi-Fi **`Raptor VPN - 192.168.1.57`** (l'IP che la rete del cliente ha dato alla scheda). Se il cavo non ha ricevuto
   nessun IP si chiama **`Raptor VPN - nessun IP`**: è già una diagnosi (cavo staccato o DHCP del cliente che non risponde).
2. Collega il telefono con la **password del Wi-Fi che hai scelto durante l'installazione**.
3. Apri **`https://10.250.250.1:60000`** (60000 è la porta del pannello: se l'hai cambiata, usa quella). Il browser avvisa che il
   certificato non è pubblico: è normale, prosegui. Entra con la password del pannello.

Da lì fai tutto come dal cavo: scheda **Ethernet** (DHCP o IP statico, con la conferma entro 150 secondi), account
Tailscale, rotte. Il cambio dell'IP del cavo si conferma dallo stesso Wi-Fi, che non si interrompe.

**Sul telefono**:
- *Android*: il Wi-Fi non ha Internet e il telefono lo dice. Se chiede *«Rimanere connessi?»* rispondi di sì; se la pagina
  non si apre, **spegni i dati mobili** finché configuri (Android può mandare il browser sulla rete mobile invece che sul Wi-Fi).
- *iPhone*: se chiede di usare comunque la rete senza Internet, conferma. Se la pagina non si apre disattiva per un momento i dati mobili.

## Quanto dura

- Si accende ad ogni avvio e resta acceso **10 minuti**, poi si spegne e `wlan0` viene messa giù.
- Se a quel punto c'è **ancora un telefono collegato** resta acceso a blocchi di 1 minuto, per **al massimo 30 minuti in più**
  (così non ti si spegne mentre cambi la rete). Per non farlo: `KEEP_WHILE_CONNECTED=0`.
- Per riaccenderlo: togli e ridai corrente, oppure da SSH `systemctl restart raptor-ap`.

## Cosa può fare chi è collegato al Wi-Fi

**Solo parlare con il pannello**, e anche lì serve la password del pannello (con il limite di tentativi di sempre).

| Protezione | Come |
|---|---|
| Rete a parte | `10.250.250.0/24`, solo per il Wi-Fi; DHCP dedicato (dnsmasq, solo DHCP) **senza gateway e senza DNS**: il telefono non instrada niente attraverso la scheda |
| Firewall proprio | catene `RAPTOR_AP` e `RAPTOR_AP_FWD` (IPv4 e IPv6) in cima a INPUT e FORWARD, **applicate prima che la radio si accenda**: dal Wi-Fi entrano solo il DHCP e la porta del pannello; niente SSH, niente altre porte |
| Niente inoltro | nessun pacchetto passa dal Wi-Fi alla LAN del cliente, a Tailscale, né il contrario. Il blocco c'è **due volte** (tabelle `filter` e `mangle`): Tailscale, quando parte, mette le sue regole in cima a `filter` e lì accetta tutto ciò che va verso `tailscale0`; `mangle` viene prima e non lo tocca |
| Indirizzo non usabile da fuori | `10.250.250.1` risponde solo dal Wi-Fi, mai da cavo o da Tailscale |
| IPv6 | spento su `wlan0` (e scartato dal firewall): niente SSH sull'indirizzo link-local |
| Telefoni isolati | massimo 4, non si vedono fra loro (`ap_isolate`) |
| Se il firewall non si applica | **il Wi-Fi non parte** (e il servizio risulta in errore) |

Il firewall è provato con iptables vero e pacchetti veri in un ambiente isolato (`python3 test_ap.py`): dal Wi-Fi risponde
solo il pannello, nessun inoltro in nessuna direzione, il resto della scheda non cambia.

## La password del Wi-Fi

- La **scegli tu durante l'installazione** (da 12 a 63 caratteri, solo caratteri normali, niente accenti), non viene mai mostrata.
- Sta in `/etc/raptor-ap.psk`, solo root (`0600`); non finisce nei log né nel pannello. Se il file ha permessi più larghi o non è di root,
  il Wi-Fi **non parte**.
- Per cambiarla: `sh install_access.sh --password` (da SSH, con il terminale). Vale dal prossimo avvio del Wi-Fi.
- Senza password il Wi-Fi non parte: se installi senza terminale, lo script lo dice e la imposti dopo con lo stesso comando.
- È l'unica difesa del Wi-Fi in sé (WPA2): usane una lunga e diversa per ogni cliente, e non scriverla sulla scheda.

## Installazione e aggiornamento

```sh
sh install_access.sh                # chiede se attivarlo e la password (SSH con terminale)
sh install_access.sh --ap on|off    # attiva / disattiva senza domande
sh install_access.sh --password     # cambia la password
```

- `sh update.sh` aggiorna il Wi-Fi solo se è attivo; **se l'avevi spento resta spento**. Su una scheda che aveva il vecchio Wi-Fi
  (quello che annunciava solo l'IP, 3 minuti, non collegabile) l'aggiornamento chiede la password del Wi-Fi e sostituisce la vecchia
  configurazione (copia in `/etc/raptor-ap.conf.vecchio`, tenendo canale e interfaccia).
- Installa `hostapd`, `dnsmasq-base` (solo il programma DHCP, senza servizio DNS in ascolto), `iw`, `rfkill` e `iptables` se mancano.
- Crea il secondo socket del pannello `tailscale-panel-wifi.socket` (`10.250.250.1:PORTA`, la porta segue quella del cavo anche
  quando la cambi dal pannello) e lo collega al servizio del pannello con un file in `tailscale-panel.service.d/wifi.conf`.
  `--ap off` toglie tutto questo: sul Wi-Fi non resta nessuna porta aperta.

## Configurazione

`/etc/raptor-ap.conf`; dopo una modifica: `systemctl restart raptor-ap`.

| Chiave | Predefinito | Significato |
|---|---|---|
| `ENABLED` | 1 | 0 = mai acceso |
| `DURATION` | 600 | secondi di vita dopo l'avvio (60-3600) |
| `CHANNEL` | 6 | canale 1-11 |
| `IFACE` | wlan0 | interfaccia Wi-Fi |
| `WAIT_IP` | 40 | secondi di attesa dell'IP del cavo, per scriverlo nel nome (poi *nessun IP*) |
| `KEEP_WHILE_CONNECTED` | 1 | a fine tempo resta acceso finché c'è un telefono collegato (max 30 minuti in più) |

## Limiti da conoscere

- **Chi è nel raggio Wi-Fi vede il nome della rete**, quindi l'IP del cavo, durante quei minuti. Non dà accesso a nulla;
  se un cliente lo ritiene un problema imposta `ENABLED=0`.
- **La rete `10.250.250.0/24` deve essere libera.** Se la rete cablata del cliente la usa (o usa una rete più grande che la contiene,
  come `10.0.0.0/8`), il Wi-Fi **non parte** e lo scrive nel registro (`journalctl -u raptor-ap -b`). Succede di rado.
- Il chip Wi-Fi dell'Orange Pi Zero (XR819, firmware del 2018) in modalità AP è noto per essere instabile, e un test in rete ha
  riportato anche blocchi del kernel. Per questo l'AP dura poco, il watchdog hardware (`hardening/harden_system.sh`) riavvia la
  scheda se si pianta e il driver non viene mai scaricato. **Con il DHCP e i telefoni collegati il chip lavora più di prima**:
  il collaudo di una ventina di riavvii, qui sotto, è ancora più importante. Se il chip fa i capricci: `ENABLED=0`, immagine
  Armbian stabile, oppure una chiavetta Wi-Fi USB.
- Se `systemd-networkd` gestisce anche `wlan0` (un file `.network` che la comprende) potrebbe togliere l'indirizzo `10.250.250.1`:
  il sintomo è un Wi-Fi che si vede ma non assegna indirizzi. Non ho potuto verificarlo sulla scheda vera: controllalo nel collaudo.
- Se applichi `hardening/input_firewall.sh`, il Wi-Fi continua a funzionare: le sue regole stanno sopra (vedi `hardening/README.md`).

## Collaudo sulla scheda reale (prima di consegnare)

1. Riavvia: entro un paio di minuti compare `Raptor VPN - <IP del cavo>` (e `nessun IP` con il cavo staccato).
2. Collega il telefono: prende un indirizzo `10.250.250.x` **senza gateway**. Apri `https://10.250.250.1:60000` ed entra.
3. Dal telefono collegato al Wi-Fi: `ssh` a `10.250.250.1` e le altre porte **non rispondono**; la rete del cavo non è raggiungibile.
4. Da un PC sul cavo: `https://10.250.250.1:60000` **non** risponde (solo `https://IP-DEL-CAVO:60000`).
5. Dal telefono, cambia l'IP del cavo in statico e conferma: il Wi-Fi non si interrompe.
6. Cambia la porta del pannello dal telefono e conferma dalla nuova: il Wi-Fi e il cavo usano la stessa porta nuova.
7. A 10 minuti il Wi-Fi si spegne; con un telefono collegato resta acceso (fino a 30 minuti in più).
8. Una ventina di riavvii senza blocchi (`journalctl -u raptor-ap -b`); dopo lo spegnimento `iptables -S INPUT | head` non mostra più `RAPTOR_AP`.

## IP di recupero: funzione rimossa

L'indirizzo di recupero `169.254.X.Y` (e lo script `recupero_windows.ps1`) non fa più parte del progetto.
`sh update.sh` lo toglie dalle schede che lo avevano: elimina l'indirizzo, la riga nel Netplan del pannello
e `/etc/raptor-recovery.conf`, senza toccare il DHCP né le sessioni SSH aperte. Per rientrare in una scheda
di cui non conosci l'IP usa il Wi-Fi qui sopra, la lista dei dispositivi del router o Tailscale.
