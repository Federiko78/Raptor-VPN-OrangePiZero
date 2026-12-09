# Hardening della Orange Pi (da collaudare sulla scheda)

Tre script indipendenti, da lanciare **come root sulla Orange Pi**. Tutti partono in modalità
"mostra cosa farei" e modificano il sistema solo con `--apply` (il firewall con `install`).
Ognuno scrive un solo file di configurazione e si può annullare.

| Script | Cosa fa | Come si annulla |
|---|---|---|
| `harden_ssh.sh` | SSH solo con chiave, niente login root, meno tentativi | `harden_ssh.sh --revert` |
| `harden_system.sh` | LLMNR/mDNS di resolved spenti, solo aggiornamenti di sicurezza Debian, watchdog hardware | cancellare i file indicati a video |
| `input_firewall.sh` | scarta il traffico in ingresso dalla LAN tranne pannello (60000, o la porta scelta dal pannello: segue il cambio da solo), DHCP, mDNS, ping (+ SSH se voluto) | `input_firewall.sh remove` |

## Ordine consigliato

1. **Chiave SSH**: genera la chiave con PuTTYgen, mettila in `~/.ssh/authorized_keys` dell'utente
   amministratore e verifica di entrare *senza* password. `harden_ssh.sh` si rifiuta di procedere
   se non trova nessuna chiave.
2. `sudo ./harden_ssh.sh` (anteprima), poi `sudo ./harden_ssh.sh --apply`. **Non chiudere la
   sessione aperta**: prova una nuova sessione PuTTY prima di uscire.
3. `sudo ./harden_system.sh`, poi `--apply`.
4. `sudo ./input_firewall.sh plan`, poi `sudo ./input_firewall.sh install`. Dopo aver applicato le
   regole ha 60 secondi per essere confermato: se non premi INVIO le toglie.
5. **Prima di consegnare la scheda**: `sudo ./input_firewall.sh install --ssh-lan off`, dopo aver
   verificato che SSH funzioni via Tailscale (`ssh utente@100.x.y.z`).

## Il Wi-Fi di servizio e questo firewall

Il Wi-Fi di servizio (`ACCESSO_DI_SERVIZIO.md`) ha un firewall suo, indipendente da `input_firewall.sh`: due catene
(`RAPTOR_AP`, `RAPTOR_AP_FWD`, IPv4 e IPv6) agganciate **in cima** a INPUT e FORWARD solo mentre il Wi-Fi è acceso.
Dal Wi-Fi entrano soltanto il DHCP e la porta del pannello, e niente viene inoltrato verso la LAN o Tailscale, con o
senza `input_firewall.sh`. Se applichi o rimuovi questo firewall mentre il Wi-Fi è acceso non succede nulla di
strano: le regole del Wi-Fi stanno sopra e non vengono toccate.

## Cosa NON fanno

- Non toccano le ACL di Tailscale. Per le schede dei clienti si consiglia di usare un tag
  (`tag:cliente`) con una chiave di autenticazione e ACL/grants che impediscano al dispositivo del
  cliente di raggiungere qualunque altro nodo della tua tailnet.
- Non sostituiscono la password del pannello (minimo 12 caratteri) né l'aggiornamento del kernel.
