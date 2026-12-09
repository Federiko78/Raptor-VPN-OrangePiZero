#!/usr/bin/env python3
"""Test del Wi-Fi di servizio (raptor_ap.py e install_access.sh). Nessun test tocca la radio vera.

Quattro livelli:
  - funzioni pure (configurazione, password, SSID, rotte, file di hostapd e dnsmasq);
  - il ciclo del servizio con hostapd, dnsmasq, ip e firewall finti e con un orologio finto;
  - il firewall con iptables VERO e pacchetti veri, in uno spazio di rete isolato (unshare -Urn);
  - l'installer lanciato davvero, con systemctl e apt-get finti e i percorsi di sistema spostati.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

DIR = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, DIR / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ap = load('ap', 'raptor_ap.py')
port_helper = load('porthelper', 'tailscale_panel_port.py')

PASSWORD = 'Corretto-Cavallo-9'


def addrs(*pairs):
    return json.dumps([{'addr_info': [
        {'family': 'inet', 'scope': scope, 'local': ip, 'prefixlen': 24} for ip, scope in pairs]}])


class ConfTests(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(ap.parse_conf(''), ap.DEFAULTS)
        self.assertEqual(ap.DEFAULTS['DURATION'], 600)           # 10 minuti dopo ogni avvio

    def test_valid_values(self):
        conf = ap.parse_conf('ENABLED=0\nDURATION=900\nCHANNEL=11\nIFACE=wlan1\nWAIT_IP=30\nKEEP_WHILE_CONNECTED=0\n# commento\n')
        self.assertEqual(conf, {'ENABLED': 0, 'DURATION': 900, 'CHANNEL': 11, 'IFACE': 'wlan1', 'WAIT_IP': 30,
                                'KEEP_WHILE_CONNECTED': 0})

    def test_bad_values_fall_back(self):
        text = 'ENABLED=si\nDURATION=5\nCHANNEL=14\nIFACE=wlan0; reboot\nWAIT_IP=-1\nKEEP_WHILE_CONNECTED=2\nSTRANO\n'
        self.assertEqual(ap.parse_conf(text), ap.DEFAULTS)
        self.assertEqual(ap.parse_conf('DURATION=100000')['DURATION'], 600)
        self.assertEqual(ap.parse_conf('DURATION=59')['DURATION'], 600)
        self.assertEqual(ap.parse_conf('IFACE=../etc')['IFACE'], 'wlan0')

    def test_duration_limits_are_inclusive(self):
        self.assertEqual(ap.parse_conf('DURATION=60')['DURATION'], 60)
        self.assertEqual(ap.parse_conf('DURATION=3600')['DURATION'], 3600)


class InstalledConfTests(unittest.TestCase):
    """Il file /etc/raptor-ap.conf scritto dall'installer, con i suoi commenti, deve funzionare."""
    @staticmethod
    def installed_text():
        script = (DIR / 'install_access.sh').read_text()
        match = re.search(r"cat > \"\$AP_CONF\" <<'EOF'\n(.*?)\nEOF\n", script, re.S)
        assert match, 'blocco di configurazione non trovato in install_access.sh'
        return match.group(1)

    def test_installed_file_parses_to_its_own_values(self):
        conf = ap.parse_conf(self.installed_text())
        self.assertEqual(conf, {'ENABLED': 1, 'DURATION': 600, 'CHANNEL': 6, 'IFACE': 'wlan0', 'WAIT_IP': 40,
                                'KEEP_WHILE_CONNECTED': 1})
        self.assertEqual(conf, ap.DEFAULTS)

    def test_editing_the_installed_file_takes_effect(self):
        text = self.installed_text().replace('ENABLED=1', 'ENABLED=0').replace('DURATION=600', 'DURATION=900')
        conf = ap.parse_conf(text)
        self.assertEqual((conf['ENABLED'], conf['DURATION']), (0, 900))

    def test_inline_comment_forms(self):
        self.assertEqual(ap.parse_conf('DURATION=900   # quindici minuti')['DURATION'], 900)
        self.assertEqual(ap.parse_conf('DURATION = 900#x')['DURATION'], 900)
        self.assertEqual(ap.parse_conf('IFACE=wlan1 # seconda')['IFACE'], 'wlan1')


class PassphraseTests(unittest.TestCase):
    def test_rules(self):
        for good in (PASSWORD, 'a' * 12, 'x' * 63, 'con spazi dentro 12', 'S1mboli!#"\'$%&'):
            with self.subTest(good=good):
                self.assertIsNone(ap.passphrase_error(good))
        for bad in ('', 'corta', 'a' * 11, 'a' * 64, ' iniziaConSpazio1', 'finisceConSpazio1 ', 'accentàta-12345',
                    'emoji-\U0001f600-12345', 'a\nb' + 'c' * 10, 'tab\there-12345', None, 12345678901234):
            with self.subTest(bad=bad):
                self.assertIsNotNone(ap.passphrase_error(bad))

    def test_reading_accepts_8_characters_already_on_the_board(self):
        self.assertIsNone(ap.passphrase_error('abcdefgh', minimum=8))
        self.assertIsNotNone(ap.passphrase_error('abcdefg', minimum=8))

    def make_file(self, text=PASSWORD + '\n', mode=0o600):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder / 'psk'
        path.write_text(text)
        path.chmod(mode)
        return path

    @unittest.skipUnless(os.geteuid() == 0, 'il file della password deve essere di root')
    def test_reads_a_root_file_with_private_permissions(self):
        self.assertEqual(ap.read_passphrase(self.make_file()), PASSWORD)

    @unittest.skipUnless(os.geteuid() == 0, 'il file della password deve essere di root')
    def test_refuses_a_file_other_users_could_read(self):
        for mode in (0o640, 0o604, 0o644, 0o660, 0o666, 0o601):
            with self.subTest(mode=oct(mode)):
                self.assertIsNone(ap.read_passphrase(self.make_file(mode=mode)))

    def test_refuses_a_file_that_is_not_owned_by_root(self):
        path = self.make_file()
        real = os.fstat
        with patch.object(ap.os, 'fstat', lambda fd: SimpleNamespace(st_mode=real(fd).st_mode, st_uid=1000)):
            self.assertIsNone(ap.read_passphrase(path))

    def test_refuses_a_symbolic_link_missing_or_invalid_files(self):
        path = self.make_file()
        link = path.with_name('link')
        link.symlink_to(path)
        self.assertIsNone(ap.read_passphrase(link))
        self.assertIsNone(ap.read_passphrase(path.with_name('assente')))
        for text in ('corta\n', '\n', 'con\x01controllo-12345\n'):
            with self.subTest(text=text):
                self.assertIsNone(ap.read_passphrase(self.make_file(text)))

    def test_writing_makes_a_private_file_and_never_leaves_a_temporary_one(self):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder / 'psk'
        ap.write_passphrase(PASSWORD, path)
        self.assertEqual(path.read_text(), PASSWORD + '\n')
        self.assertEqual(oct(path.stat().st_mode & 0o777), '0o600')
        self.assertEqual([x.name for x in folder.iterdir()], ['psk'])
        ap.write_passphrase('Altra-Password-77', path)             # sostituisce, non accumula
        self.assertEqual(path.read_text(), 'Altra-Password-77\n')
        with self.assertRaises(ValueError):
            ap.write_passphrase('corta', path)
        self.assertEqual(path.read_text(), 'Altra-Password-77\n')    # un rifiuto non tocca quella buona

    def test_a_failed_write_does_not_replace_the_good_password(self):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder / 'psk'
        ap.write_passphrase(PASSWORD, path)
        with patch.object(ap.os, 'fsync', side_effect=OSError('disco pieno')):
            with self.assertRaises(OSError):
                ap.write_passphrase('Altra-Password-77', path)
        self.assertEqual(path.read_text(), PASSWORD + '\n')
        self.assertEqual([x.name for x in folder.iterdir()], ['psk'])


class SetPasswordTests(unittest.TestCase):
    def run_it(self, answers, root=True, tty=True):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder / 'psk'
        replies = iter(answers)
        out = io.StringIO()
        with patch.object(ap, 'PSK_FILE', path), patch.object(ap.os, 'geteuid', return_value=0 if root else 1000), \
             patch.object(ap.os, 'isatty', return_value=tty), \
             patch.object(ap.getpass, 'getpass', side_effect=lambda prompt='': next(replies)), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = ap.set_password_interactive()
        return code, path, out.getvalue()

    def test_saves_a_good_password_without_showing_it(self):
        code, path, out = self.run_it([PASSWORD, PASSWORD])
        self.assertEqual(code, 0)
        self.assertEqual(path.read_text(), PASSWORD + '\n')
        self.assertNotIn(PASSWORD, out)

    def test_mismatch_then_weak_then_good(self):
        code, path, out = self.run_it(['Prima-Password-1', 'Seconda-Password-2', 'corta', 'corta', PASSWORD, PASSWORD])
        self.assertEqual(code, 0)
        self.assertEqual(path.read_text(), PASSWORD + '\n')
        self.assertIn('non coincidono', out)
        self.assertIn('da 12 a 63', out)

    def test_three_failures_leave_nothing(self):
        code, path, out = self.run_it(['corta', 'corta'] * 3)
        self.assertEqual(code, 1)
        self.assertFalse(path.exists())
        self.assertIn('non modificata', out)

    def test_needs_root_and_a_terminal(self):
        for kwargs in ({'root': False}, {'tty': False}):
            with self.subTest(kwargs=kwargs):
                code, path, out = self.run_it([PASSWORD, PASSWORD], **kwargs)
                self.assertEqual(code, 1)
                self.assertFalse(path.exists())

    def test_ctrl_c_changes_nothing(self):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        with patch.object(ap, 'PSK_FILE', folder / 'psk'), patch.object(ap.os, 'geteuid', return_value=0), \
             patch.object(ap.os, 'isatty', return_value=True), \
             patch.object(ap.getpass, 'getpass', side_effect=KeyboardInterrupt), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ap.set_password_interactive(), 1)
        self.assertFalse((folder / 'psk').exists())


class IpAndSsidTests(unittest.TestCase):
    def test_picks_lan_address_not_recovery(self):
        data = addrs(('169.254.77.12', 'global'), ('192.168.1.57', 'global'))
        self.assertEqual(ap.pick_ip(data), '192.168.1.57')

    def test_ignores_link_scope_and_loopback(self):
        self.assertIsNone(ap.pick_ip(addrs(('169.254.77.12', 'link'), ('127.0.0.1', 'host'))))
        self.assertIsNone(ap.pick_ip(addrs(('169.254.77.12', 'global'))))

    def test_garbage_input(self):
        for bad in ('', 'non json', '{}', '[1,2]', 'null', None):
            with self.subTest(bad=bad):
                self.assertIsNone(ap.pick_ip(bad))

    def test_ssid_format_and_length(self):
        self.assertEqual(ap.make_ssid('192.168.1.57'), 'Raptor VPN - 192.168.1.57')
        self.assertEqual(ap.make_ssid(None), 'Raptor VPN - nessun IP')
        longest = ap.make_ssid('255.255.255.255')
        self.assertLessEqual(len(longest.encode()), 32)

    def test_ssid_rejects_non_ip(self):
        with self.assertRaises(ValueError):
            ap.make_ssid('192.168.1.5\nchannel=1')

    def test_current_ip_handles_command_failure(self):
        with patch.object(ap.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertIsNone(ap.current_ip('end0'))
        with patch.object(ap.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, '', 'err')):
            self.assertIsNone(ap.current_ip('end0'))


class NetworkClashTests(unittest.TestCase):
    def routes(self, *items):
        return json.dumps([{'dst': dst, 'dev': dev} for dst, dev in items])

    def test_a_wired_network_that_overlaps_the_wifi_network_is_reported(self):
        for dst in ('10.250.250.0/24', '10.250.0.0/16', '10.0.0.0/8', '10.250.250.128/25', '10.250.250.7'):
            with self.subTest(dst=dst):
                self.assertTrue(ap.routes_overlapping_ap(self.routes((dst, 'end0')), 'wlan0'), dst)

    def test_ordinary_networks_do_not_clash(self):
        text = self.routes(('default', 'end0'), ('192.168.1.0/24', 'end0'), ('10.1.2.0/24', 'end0'),
                           ('172.16.0.0/12', 'end0'), ('100.64.0.0/10', 'tailscale0'), ('10.250.251.0/24', 'end0'))
        self.assertEqual(ap.routes_overlapping_ap(text, 'wlan0'), [])

    def test_the_wifi_own_route_is_not_a_clash(self):
        self.assertEqual(ap.routes_overlapping_ap(self.routes(('10.250.250.0/24', 'wlan0')), 'wlan0'), [])

    def test_garbage_is_not_a_clash(self):
        for bad in ('', 'non json', '{}', 'null', '[1, "x", {"dst": 5}, {"dst": "nonvalida"}]'):
            with self.subTest(bad=bad):
                self.assertEqual(ap.routes_overlapping_ap(bad, 'wlan0'), [])

    def test_failure_of_the_ip_command_is_tolerated(self):
        with patch.object(ap.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertEqual(ap.conflicting_networks('wlan0'), [])
        with patch.object(ap.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, '', 'err')):
            self.assertEqual(ap.conflicting_networks('wlan0'), [])


class HostapdConfTests(unittest.TestCase):
    def conf(self, **kw):
        args = dict(iface='wlan0', ssid='Raptor VPN - 10.0.0.5', passphrase=PASSWORD, channel=6)
        args.update(kw)
        return ap.hostapd_conf(**args)

    def test_wpa2_and_anybody_with_the_password_may_join(self):
        lines = self.conf().splitlines()
        for needle in ('wpa=2', 'wpa_key_mgmt=WPA-PSK', 'rsn_pairwise=CCMP', 'macaddr_acl=0',
                       'ssid=Raptor VPN - 10.0.0.5', 'wpa_passphrase=' + PASSWORD, 'channel=6', 'interface=wlan0'):
            self.assertIn(needle, lines)

    def test_no_empty_mac_list_any_more(self):
        text = self.conf()
        self.assertNotIn('macaddr_acl=1', text)
        self.assertNotIn('accept_mac_file', text)

    def test_phones_are_isolated_and_few(self):
        lines = self.conf().splitlines()
        self.assertIn('ap_isolate=1', lines)
        self.assertIn('max_num_sta=4', lines)

    def test_no_control_socket_no_open_network_no_hidden_ssid(self):
        text = self.conf()
        self.assertNotIn('ctrl_interface', text)
        self.assertNotIn('ignore_broadcast_ssid=1', text)         # l'XR819 non supporta AP nascosti
        self.assertNotIn('wpa=0', text)
        self.assertNotIn('wpa=1', text)


class DnsmasqConfTests(unittest.TestCase):
    def lines(self):
        return ap.dnsmasq_conf('wlan0', '/run/raptor-ap/dhcp/leases', 'nobody').splitlines()

    def test_dhcp_only_no_dns_server(self):
        lines = self.lines()
        self.assertIn('port=0', lines)
        self.assertFalse([x for x in lines if x.startswith(('server=', 'address=', 'cache-size=')) and x != 'port=0'])

    def test_clients_get_no_gateway_and_no_dns(self):
        lines = self.lines()
        self.assertIn('dhcp-option=3', lines)           # senza valore: dnsmasq non manda nessun gateway
        self.assertIn('dhcp-option=6', lines)           # senza valore: nessun DNS
        self.assertFalse([x for x in lines if re.match(r'dhcp-option=(3|6|option:router|option:dns-server),', x)])

    def test_listens_only_on_the_wifi(self):
        lines = self.lines()
        self.assertIn('interface=wlan0', lines)
        self.assertIn('listen-address=' + ap.AP_ADDRESS, lines)
        self.assertIn('bind-dynamic', lines)

    def test_range_is_inside_the_wifi_network_and_leaves_out_the_board(self):
        text = ' '.join(self.lines())
        match = re.search(r'dhcp-range=(\S+),(\S+),255\.255\.255\.0,2h', text)
        self.assertTrue(match)
        first, last = (ap.ipaddress.ip_address(x) for x in match.groups())
        self.assertIn(first, ap.AP_NET)
        self.assertIn(last, ap.AP_NET)
        self.assertLess(first, last)
        self.assertFalse(first <= ap.ipaddress.ip_address(ap.AP_ADDRESS) <= last)

    def test_runs_unprivileged_and_does_not_write_outside_its_folder(self):
        lines = self.lines()
        self.assertIn('user=nobody', lines)
        self.assertIn('dhcp-leasefile=/run/raptor-ap/dhcp/leases', lines)
        self.assertIn('pid-file=', lines)
        self.assertIn('no-ping', lines)                 # il controllo dell'indirizzo con ping ritarderebbe ogni telefono
        for needed in ('no-hosts', 'no-resolv', 'dhcp-authoritative'):
            self.assertIn(needed, lines)


class WifiPortTests(unittest.TestCase):
    def read(self, text):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder / 'wifi.socket'
        path.write_text(text)
        with patch.object(ap, 'WIFI_SOCKET', path):
            return ap.wifi_port()

    def test_reads_the_port(self):
        self.assertEqual(self.read('[Socket]\nListenStream=10.250.250.1:60000\nFreeBind=true\n'), 60000)
        self.assertEqual(self.read('[Socket]\nListenStream=10.250.250.1:1024\n'), 1024)
        self.assertEqual(self.read('[Socket]\nListenStream=10.250.250.1:65535\n'), 65535)

    def test_refuses_anything_unexpected(self):
        for text in ('', '[Socket]\n', '[Socket]\nListenStream=0.0.0.0:60000\n', '[Socket]\nListenStream=10.250.250.2:60000\n',
                     '[Socket]\nListenStream=10.250.250.1:60000\nListenStream=10.250.250.1:60001\n',
                     '[Socket]\nListenStream=10.250.250.1:80\n', '[Socket]\nListenStream=10.250.250.1:99999\n',
                     '[Socket]\nListenStream=10.250.250.1:60000 # x\n', '[Socket]\n#ListenStream=10.250.250.1:60000\n'):
            with self.subTest(text=text):
                self.assertIsNone(self.read(text))

    def test_missing_file(self):
        with patch.object(ap, 'WIFI_SOCKET', pathlib.Path('/non/esiste')):
            self.assertIsNone(ap.wifi_port())


class FirewallUnitTests(unittest.TestCase):
    """Logica di costruzione e di errore. Il comportamento vero e' provato con pacchetti veri piu' sotto."""

    def setUp(self):
        self.calls = []
        self.fail_on = None
        self.which = {'iptables': '/sbin/iptables', 'ip6tables': '/sbin/ip6tables', 'iptables-restore': '/sbin/iptables-restore'}
        self.sysctl_ok = True

        def run(args, timeout=15):
            self.calls.append(list(args))
            text = ' '.join(args)
            if self.fail_on and self.fail_on in text:
                return subprocess.CompletedProcess(args, 1, '', 'rifiutato')
            return subprocess.CompletedProcess(args, 0, '', '')
        for target, value in (('run_quiet', run), ('disable_ipv6', lambda iface: self.sysctl_ok)):
            patcher = patch.object(ap, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(ap.shutil, 'which', side_effect=lambda name: self.which.get(name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def adds(self, tool, table=None):
        return [c for c in self.calls if c[0] == tool and c[5] in ('-N', '-A', '-I') and (table is None or c[4] == table)]

    def test_chains_are_complete_before_anything_is_hooked_in(self):
        ap.apply_firewall('wlan0', 60000)
        v4 = self.adds('/sbin/iptables')
        kinds = [c[5] for c in v4]
        first_hook = kinds.index('-I')
        self.assertNotIn('-N', kinds[first_hook:])
        self.assertNotIn('-A', kinds[first_hook:])
        self.assertEqual(set(kinds[first_hook:]), {'-I'})

    def test_hooks_land_on_top_of_input_and_forward_in_both_directions_in_both_tables(self):
        ap.apply_firewall('wlan0', 60000)
        hooks = [(c[4], c[6], c[7:]) for c in self.adds('/sbin/iptables') if c[5] == '-I']
        self.assertEqual(sorted(hooks), sorted([
            ('filter', 'INPUT', ['1', '-i', 'wlan0', '-j', 'RAPTOR_AP']),
            ('filter', 'INPUT', ['1', '-d', ap.AP_ADDRESS, '-j', 'RAPTOR_AP']),
            ('filter', 'FORWARD', ['1', '-i', 'wlan0', '-j', 'RAPTOR_AP_FWD']),
            ('filter', 'FORWARD', ['1', '-o', 'wlan0', '-j', 'RAPTOR_AP_FWD']),
            ('mangle', 'FORWARD', ['1', '-i', 'wlan0', '-j', 'RAPTOR_AP_FWD']),
            ('mangle', 'FORWARD', ['1', '-o', 'wlan0', '-j', 'RAPTOR_AP_FWD'])]))      # sempre in posizione 1

    def test_the_panel_rule_carries_the_port_and_nothing_else_is_opened(self):
        ap.apply_firewall('wlan0', 61234)
        accepts = [c[7:] for c in self.adds('/sbin/iptables', 'filter') if c[5] == '-A' and c[6] == 'RAPTOR_AP' and 'ACCEPT' in c]
        self.assertEqual(accepts, [['-p', 'udp', '--sport', '68', '--dport', '67', '-j', 'ACCEPT'],
                                   ['-p', 'tcp', '-d', ap.AP_ADDRESS, '--dport', '61234', '-j', 'ACCEPT']])
        forward = [(c[4], c[7:]) for c in self.adds('/sbin/iptables') if c[5] == '-A' and c[6] == 'RAPTOR_AP_FWD']
        self.assertEqual(sorted(forward), [('filter', ['-j', 'DROP']), ('mangle', ['-j', 'DROP'])])

    def test_ipv6_gets_its_own_drop_chains_in_filter_only(self):
        ap.apply_firewall('wlan0', 60000)
        v6 = [c[4:] for c in self.adds('/sbin/ip6tables')]
        self.assertIn(['filter', '-A', 'RAPTOR_AP', '-j', 'DROP'], v6)
        self.assertIn(['filter', '-I', 'INPUT', '1', '-i', 'wlan0', '-j', 'RAPTOR_AP'], v6)
        self.assertFalse([x for x in v6 if 'ACCEPT' in x])
        self.assertFalse([x for x in v6 if x[0] == 'mangle'])

    def test_a_rejected_rule_cancels_everything(self):
        for needle in ('-N RAPTOR_AP', '--dport 60000', '-I INPUT 1 -i wlan0', '-I FORWARD 1 -o wlan0',
                       '-t mangle -N', '-t mangle -I FORWARD 1 -i wlan0'):
            with self.subTest(needle=needle):
                self.calls.clear()
                self.fail_on = needle
                with self.assertRaises(RuntimeError):
                    ap.apply_firewall('wlan0', 60000)
                tail = [c[5:7] for c in self.calls[-20:]]
                self.assertIn(['-X', 'RAPTOR_AP'], tail)          # e' stato ripulito subito dopo l'errore
                self.assertIn(['-X', 'RAPTOR_AP_FWD'], tail)

    def test_without_iptables_there_is_no_wifi(self):
        self.which.pop('iptables')
        with self.assertRaises(RuntimeError):
            ap.apply_firewall('wlan0', 60000)

    def test_ipv6_must_be_closed_one_way_or_the_other(self):
        self.which.pop('ip6tables')
        ap.apply_firewall('wlan0', 60000)                          # sysctl riesce: basta
        self.sysctl_ok = False
        with self.assertRaises(RuntimeError):
            ap.apply_firewall('wlan0', 60000)                      # ne' l'uno ne' l'altro: niente Wi-Fi
        self.which['ip6tables'] = '/sbin/ip6tables'
        ap.apply_firewall('wlan0', 60000)                          # ip6tables riesce: basta
        self.fail_on = '/sbin/ip6tables'
        with self.assertRaises(RuntimeError):
            ap.apply_firewall('wlan0', 60000)

    def test_removal_takes_out_every_hook_it_finds_whatever_the_interface(self):
        listing = {('filter', 'INPUT'): '-P INPUT ACCEPT\n-A INPUT -i wlan9 -j RAPTOR_AP\n-A INPUT -d 10.250.250.1/32 -j RAPTOR_AP\n-A INPUT -j ACCEPT\n',
                   ('filter', 'FORWARD'): '-P FORWARD ACCEPT\n-A FORWARD -o wlan9 -j RAPTOR_AP_FWD\n-A FORWARD -i tailscale0 -j ACCEPT\n',
                   ('mangle', 'FORWARD'): '-P FORWARD ACCEPT\n-A FORWARD -i wlan9 -j RAPTOR_AP_FWD\n-A FORWARD -j TSPANEL_GUARD_A\n'}

        def run(args, timeout=15):
            self.calls.append(list(args))
            if args[5] == '-S':
                return subprocess.CompletedProcess(args, 0, listing.get((args[4], args[6]), ''), '')
            return subprocess.CompletedProcess(args, 0, '', '')
        with patch.object(ap, 'run_quiet', run):
            ap.remove_firewall(('iptables',))
        deletes = [c[3:] for c in self.calls if c[5] == '-D']
        self.assertEqual(deletes, [['-t', 'filter', '-D', 'INPUT', '-i', 'wlan9', '-j', 'RAPTOR_AP'],
                                   ['-t', 'filter', '-D', 'INPUT', '-d', '10.250.250.1/32', '-j', 'RAPTOR_AP'],
                                   ['-t', 'filter', '-D', 'FORWARD', '-o', 'wlan9', '-j', 'RAPTOR_AP_FWD'],
                                   ['-t', 'mangle', '-D', 'FORWARD', '-i', 'wlan9', '-j', 'RAPTOR_AP_FWD']])   # le regole della guardia non si toccano
        for table in ('filter', 'mangle'):
            for chain in ('RAPTOR_AP', 'RAPTOR_AP_FWD'):
                self.assertTrue([c for c in self.calls if c[4] == table and c[5:7] == ['-X', chain]], (table, chain))


class RefreshTests(unittest.TestCase):
    def setUp(self):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        self.unit = folder / 'wifi.socket'
        self.unit.write_text('[Socket]\nListenStream=10.250.250.1:61234\n')
        self.chain_exists = True
        self.restore_calls = []
        self.restore_rc = 0

        def run_quiet(args, timeout=15):
            return subprocess.CompletedProcess(args, 0 if self.chain_exists else 1, '', '')

        def run(args, **kw):
            self.restore_calls.append((list(args), kw.get('input')))
            return subprocess.CompletedProcess(args, self.restore_rc, '', 'errore finto')
        for target, value in (('WIFI_SOCKET', self.unit), ('run_quiet', run_quiet),
                              ('load_conf', lambda: dict(ap.DEFAULTS))):
            patcher = patch.object(ap, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for patcher in (patch.object(ap.subprocess, 'run', run),
                        patch.object(ap.shutil, 'which', side_effect=lambda n: '/sbin/' + n)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_with_the_wifi_off_nothing_happens(self):
        self.chain_exists = False
        self.assertEqual(ap.refresh_firewall(), 0)
        self.assertEqual(self.restore_calls, [])

    def test_the_chain_is_replaced_in_one_transaction_with_the_new_port(self):
        self.assertEqual(ap.refresh_firewall(), 0)
        (args, text), = self.restore_calls
        self.assertEqual(args[:2], ['/sbin/iptables-restore', '--noflush'])
        lines = text.splitlines()
        self.assertEqual(lines[0], '*filter')
        self.assertEqual(lines[1], '-F RAPTOR_AP')
        self.assertEqual(lines[-1], 'COMMIT')
        self.assertIn('-A RAPTOR_AP -p tcp -d 10.250.250.1 --dport 61234 -j ACCEPT', lines)
        self.assertEqual(lines[-2], '-A RAPTOR_AP -j DROP')            # la regola finale resta il DROP
        self.assertFalse([x for x in lines if '60000' in x])
        self.assertFalse([x for x in lines if x.startswith('-I') or x.startswith('-D') or ' -j RAPTOR_AP' in x.replace('-A RAPTOR_AP ', '')])

    def test_an_unreadable_port_or_a_failing_restore_is_an_error_not_a_silent_skip(self):
        self.unit.write_text('[Socket]\n')
        self.assertEqual(ap.refresh_firewall(), 1)
        self.unit.write_text('[Socket]\nListenStream=10.250.250.1:61234\n')
        self.restore_rc = 2
        with self.assertRaises(RuntimeError):
            ap.refresh_firewall()


class RunTests(unittest.TestCase):
    """Flusso completo con hostapd, dnsmasq, ip e firewall finti, e un orologio finto."""

    def setUp(self):
        ap.STOP.clear()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = pathlib.Path(tmp.name) / 'raptor-ap'
        self.conf = dict(ap.DEFAULTS, DURATION=60)
        self.events = []
        self.now = 1000.0
        self.written = {}
        self.procs = {}
        self.stations = iter(())              # risposte successive di has_station
        self.timeline = []                    # (evento, secondi dell'orologio finto)
        self.ap_running = True

        def make_proc(name):
            proc = MagicMock()
            proc.poll.return_value = None
            proc.returncode = 0
            proc.terminate.side_effect = lambda: self.events.append('stop ' + name)
            return proc
        self.make_proc = make_proc

        def fake_run(args, **kw):
            self.events.append(' '.join(args[:5]) if args[0] == 'ip' else args[0] + ' ' + ' '.join(args[1:3]))
            self.timeline.append((self.events[-1], self.now))
            return subprocess.CompletedProcess(args, 0, '', '')

        def fake_popen(args, **kw):
            name = pathlib.Path(args[0]).name
            self.events.append('start ' + name)
            self.timeline.append((self.events[-1], self.now))
            for arg in args[1:]:
                path = pathlib.Path(arg.split('=', 1)[-1])
                if path.is_file():
                    self.written[name] = path.read_text()
                    self.written[name + '.mode'] = oct(path.stat().st_mode & 0o777)
            self.procs[name] = make_proc(name)
            return self.procs[name]

        def fake_wait(timeout=None):
            self.now += timeout if timeout else 1
            return False

        def fake_firewall(iface, port):
            self.events.append('firewall %s %s' % (iface, port))
        self.fake_firewall = fake_firewall
        values = [
            patch.object(ap, 'RUN_DIR', self.run_dir),
            patch.object(ap, 'read_passphrase', return_value=PASSWORD),
            patch.object(ap, 'wifi_port', return_value=60000),
            patch.object(ap, 'wait_for_ip', return_value='192.168.1.57'),
            patch.object(ap, 'wait_for_iface', return_value=True),
            patch.object(ap, 'conflicting_networks', return_value=[]),
            patch.object(ap, 'dhcp_user', return_value=SimpleNamespace(pw_name='nobody', pw_uid=65534, pw_gid=65534)),
            patch.object(ap.os, 'chown'),
            patch.object(ap, 'apply_firewall', side_effect=fake_firewall),
            patch.object(ap, 'remove_firewall', side_effect=lambda *a: self.events.append('remove firewall')),
            patch.object(ap, 'has_station', side_effect=lambda iface: next(self.stations, False)),
            patch.object(ap.subprocess, 'run', side_effect=fake_run),
            patch.object(ap.subprocess, 'Popen', side_effect=fake_popen),
            patch.object(ap.shutil, 'which', side_effect=lambda x: '/usr/sbin/' + x),
            patch.object(ap.time, 'monotonic', side_effect=lambda: self.now),
            patch.object(ap.STOP, 'wait', side_effect=fake_wait),
        ]
        for item in values:
            item.start()
            self.addCleanup(item.stop)

    def run_ap(self, conf=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ap.run_ap(conf or self.conf)
        self.output = out.getvalue()
        return code

    def lifetime(self):
        """Secondi (dell'orologio finto) fra l'avvio di dnsmasq e il suo spegnimento."""
        return self.now - self.started_at

    def test_full_cycle_in_the_right_order(self):
        started = []
        real_popen = ap.subprocess.Popen

        def watch(args, **kw):
            started.append(self.now)
            return real_popen(args, **kw)
        with patch.object(ap.subprocess, 'Popen', side_effect=watch):
            self.assertEqual(self.run_ap(), 0)
        wanted = ['systemctl stop wpa_supplicant.service', 'systemctl stop wpa_supplicant@wlan0.service',
                  'firewall wlan0 60000', 'ip addr flush dev wlan0', 'ip addr replace 10.250.250.1/24 brd',
                  'start hostapd', 'ip addr replace 10.250.250.1/24 brd', 'start dnsmasq',
                  'stop dnsmasq', 'stop hostapd', 'ip addr flush dev wlan0', 'ip link set wlan0 down', 'remove firewall']
        filtered = [e for e in self.events if not e.startswith('rfkill')]
        self.assertEqual(filtered, wanted)

    def test_the_firewall_is_up_before_the_radio_exists(self):
        self.run_ap()
        self.assertLess(self.events.index('firewall wlan0 60000'), self.events.index('start hostapd'))
        self.assertLess(self.events.index('firewall wlan0 60000'), self.events.index('start dnsmasq'))

    def test_the_address_is_set_again_once_hostapd_had_time_to_start(self):
        # hostapd porta l'interfaccia su e giu' mentre parte: l'indirizzo va riaffermato DOPO, non subito.
        self.run_ap()
        started = next(t for e, t in self.timeline if e == 'start hostapd')
        again = [t for e, t in self.timeline if e.startswith('ip addr replace')][-1]
        self.assertGreaterEqual(again - started, 2)

    def test_the_network_is_named_after_the_cable_ip_and_uses_the_chosen_password(self):
        self.run_ap()
        self.assertIn('ssid=Raptor VPN - 192.168.1.57', self.written['hostapd'])
        self.assertIn('wpa_passphrase=' + PASSWORD, self.written['hostapd'])
        self.assertIn('macaddr_acl=0', self.written['hostapd'])

    def test_no_cable_ip_still_gives_a_working_wifi(self):
        with patch.object(ap, 'wait_for_ip', return_value=None):
            self.run_ap()
        self.assertIn('ssid=Raptor VPN - nessun IP', self.written['hostapd'])
        self.assertIn('start dnsmasq', self.events)

    def test_private_files_exist_only_while_the_wifi_runs(self):
        self.run_ap()
        self.assertEqual(self.written['hostapd.mode'], '0o600')
        self.assertEqual(self.written['dnsmasq.mode'], '0o600')
        self.assertEqual(sorted(x.name for x in self.run_dir.rglob('*') if x.is_file()), [])

    def test_dhcp_folder_belongs_to_the_unprivileged_user(self):
        with patch.object(ap.os, 'chown') as chown:
            self.run_ap()
        chown.assert_called_once_with(str(self.run_dir / 'dhcp'), 65534, 65534)
        self.assertIn('user=nobody', self.written['dnsmasq'])

    def test_the_password_is_never_printed(self):
        self.run_ap()
        self.assertNotIn(PASSWORD, self.output)
        self.assertIn('Raptor VPN - 192.168.1.57', self.output)

    def test_lives_exactly_the_configured_time(self):
        marks = {}
        real_popen = ap.subprocess.Popen

        def watch(args, **kw):
            if 'dnsmasq' in args[0]:
                marks['start'] = self.now
            return real_popen(args, **kw)
        with patch.object(ap.subprocess, 'Popen', side_effect=watch):
            self.run_ap(dict(self.conf, DURATION=600))
        self.assertEqual(self.now - marks['start'], 600)

    def test_a_phone_still_connected_extends_the_life_a_minute_at_a_time(self):
        marks = {}
        real_popen = ap.subprocess.Popen

        def watch(args, **kw):
            if 'dnsmasq' in args[0]:
                marks['start'] = self.now
            return real_popen(args, **kw)
        self.stations = iter([True, True, True])                    # tre controlli con telefono, poi nessuno
        with patch.object(ap.subprocess, 'Popen', side_effect=watch):
            self.run_ap(dict(self.conf, DURATION=600))
        self.assertEqual(self.now - marks['start'], 600 + 3 * 60)

    def test_the_extension_has_a_ceiling(self):
        marks = {}
        real_popen = ap.subprocess.Popen

        def watch(args, **kw):
            if 'dnsmasq' in args[0]:
                marks['start'] = self.now
            return real_popen(args, **kw)
        self.stations = iter(lambda: True, False)                   # un telefono che non se ne va mai
        with patch.object(ap.subprocess, 'Popen', side_effect=watch):
            self.run_ap(dict(self.conf, DURATION=600))
        self.assertEqual(self.now - marks['start'], 600 + ap.EXTEND_MAX)
        self.assertEqual(ap.EXTEND_MAX, 1800)

    def test_the_extension_can_be_switched_off(self):
        marks = {}
        real_popen = ap.subprocess.Popen

        def watch(args, **kw):
            if 'dnsmasq' in args[0]:
                marks['start'] = self.now
            return real_popen(args, **kw)
        self.stations = iter(lambda: True, False)
        with patch.object(ap.subprocess, 'Popen', side_effect=watch):
            self.run_ap(dict(self.conf, DURATION=600, KEEP_WHILE_CONNECTED=0))
        self.assertEqual(self.now - marks['start'], 600)

    def test_stations_are_not_checked_before_the_time_is_up(self):
        checked = []
        with patch.object(ap, 'has_station', side_effect=lambda iface: checked.append(self.now) or False):
            self.run_ap(dict(self.conf, DURATION=600))
        self.assertEqual(len(checked), 1)

    def test_no_password_means_nothing_starts(self):
        with patch.object(ap, 'read_passphrase', return_value=None):
            self.assertEqual(self.run_ap(), 0)
        self.assertEqual(self.events, [])
        self.assertIn('password', self.output)

    def test_missing_programs_or_panel_socket_mean_nothing_starts(self):
        for what, patcher in (('hostapd', patch.object(ap.shutil, 'which', side_effect=lambda x: None if x == 'hostapd' else '/usr/sbin/' + x)),
                              ('dnsmasq', patch.object(ap.shutil, 'which', side_effect=lambda x: None if x == 'dnsmasq' else '/usr/sbin/' + x)),
                              ('socket', patch.object(ap, 'wifi_port', return_value=None)),
                              ('utente', patch.object(ap, 'dhcp_user', return_value=None))):
            with self.subTest(what=what), patcher:
                self.events.clear()
                self.assertEqual(self.run_ap(), 0)
                self.assertEqual(self.events, [])

    def test_a_wired_network_on_the_same_addresses_means_no_wifi(self):
        with patch.object(ap, 'conflicting_networks', return_value=['10.250.250.0/24']):
            self.assertEqual(self.run_ap(), 0)
        self.assertEqual(self.events, [])
        self.assertIn('10.250.250.0/24', self.output)

    def test_missing_interface_means_no_wifi(self):
        with patch.object(ap, 'wait_for_iface', return_value=False):
            self.assertEqual(self.run_ap(), 0)
        self.assertEqual(self.events, [])

    def test_a_firewall_failure_means_no_radio_and_a_visible_failure(self):
        with patch.object(ap, 'apply_firewall', side_effect=RuntimeError('iptables rifiutato')):
            self.assertEqual(self.run_ap(), 1)
        self.assertNotIn('start hostapd', self.events)
        self.assertNotIn('start dnsmasq', self.events)
        self.assertEqual(self.events[-1], 'remove firewall')          # e quello che e' rimasto viene tolto
        self.assertIn('iptables rifiutato', self.output)

    def test_hostapd_dying_early_stops_everything_cleanly(self):
        real_popen = ap.subprocess.Popen

        def dying(args, **kw):
            proc = real_popen(args, **kw)
            if 'hostapd' in args[0]:
                proc.poll.return_value = 1
                proc.returncode = 1
            return proc
        with patch.object(ap.subprocess, 'Popen', side_effect=dying):
            self.assertEqual(self.run_ap(), 0)
        self.assertNotIn('start dnsmasq', self.events)              # senza radio non serve il DHCP
        self.assertEqual(self.events[-3:], ['ip addr flush dev wlan0', 'ip link set wlan0 down', 'remove firewall'])

    def test_dnsmasq_dying_stops_the_wifi_too(self):
        real_popen = ap.subprocess.Popen

        def dying(args, **kw):
            proc = real_popen(args, **kw)
            if 'dnsmasq' in args[0]:
                proc.poll.return_value = 2
                proc.returncode = 2
            return proc
        with patch.object(ap.subprocess, 'Popen', side_effect=dying):
            self.run_ap()
        self.assertIn('stop hostapd', self.events)
        self.assertEqual(self.events[-1], 'remove firewall')
        self.assertIn('dnsmasq terminato', self.output)

    def test_a_stop_request_ends_everything_and_cleans_up(self):
        calls = {'n': 0}

        def wait(timeout=None):
            calls['n'] += 1
            if calls['n'] > 5:
                ap.STOP.set()
            self.now += 1
            return False
        with patch.object(ap.STOP, 'wait', side_effect=wait):
            self.assertEqual(self.run_ap(dict(self.conf, DURATION=3600)), 0)
        self.assertEqual(self.events[-5:], ['stop dnsmasq', 'stop hostapd', 'ip addr flush dev wlan0',
                                            'ip link set wlan0 down', 'remove firewall'])

    def test_stop_before_start_means_no_wifi(self):
        ap.STOP.set()
        self.assertEqual(self.run_ap(), 0)
        self.assertEqual(self.events, [])

    def test_a_process_that_ignores_terminate_is_killed(self):
        real_popen = ap.subprocess.Popen

        def stubborn(args, **kw):
            proc = real_popen(args, **kw)
            if 'hostapd' in args[0]:
                proc.wait.side_effect = [subprocess.TimeoutExpired('hostapd', 8), None]
            return proc
        with patch.object(ap.subprocess, 'Popen', side_effect=stubborn):
            self.run_ap()
        self.procs['hostapd'].kill.assert_called_once()
        self.assertEqual(self.events[-1], 'remove firewall')


class StationTests(unittest.TestCase):
    def run_iw(self, stdout, rc=0, which='/usr/sbin/iw'):
        with patch.object(ap.shutil, 'which', return_value=which), \
             patch.object(ap.subprocess, 'run', return_value=subprocess.CompletedProcess([], rc, stdout, '')):
            return ap.has_station('wlan0')

    def test_a_listed_station_counts(self):
        self.assertTrue(self.run_iw('Station aa:bb:cc:dd:ee:ff (on wlan0)\n\tinactive time:\t100 ms\n'))

    def test_nobody_connected(self):
        self.assertFalse(self.run_iw(''))
        self.assertFalse(self.run_iw('Station aa:bb:cc:dd:ee:ff (on wlan0)\n', rc=1))

    def test_without_iw_or_with_a_broken_iw_it_is_just_a_timer(self):
        self.assertFalse(self.run_iw('Station x', which=None))
        with patch.object(ap.shutil, 'which', return_value='/usr/sbin/iw'), \
             patch.object(ap.subprocess, 'run', side_effect=subprocess.TimeoutExpired('iw', 8)):
            self.assertFalse(ap.has_station('wlan0'))
        with patch.object(ap.shutil, 'which', return_value='/usr/sbin/iw'), \
             patch.object(ap.subprocess, 'run', side_effect=OSError):
            self.assertFalse(ap.has_station('wlan0'))


class MainTests(unittest.TestCase):
    def test_disabled_by_config(self):
        with patch.object(ap, 'load_conf', return_value=dict(ap.DEFAULTS, ENABLED=0)), \
             patch.object(ap, 'run_ap') as run_ap, patch.object(ap.sys, 'argv', ['raptor-ap']), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ap.main(), 0)
        run_ap.assert_not_called()

    def test_needs_root(self):
        with patch.object(ap.os, 'geteuid', return_value=1000), patch.object(ap, 'run_ap') as run_ap, \
             patch.object(ap.sys, 'argv', ['raptor-ap']), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ap.main(), 1)
        run_ap.assert_not_called()

    def test_unknown_arguments_are_refused(self):
        for argv in (['raptor-ap', '--boh'], ['raptor-ap', '--set-password', 'x'], ['raptor-ap', 'a', 'b']):
            with self.subTest(argv=argv), patch.object(ap.sys, 'argv', argv), patch.object(ap, 'run_ap') as run_ap, \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ap.main(), 2)
                run_ap.assert_not_called()

    def test_refresh_needs_root_and_reports_failure(self):
        with patch.object(ap.sys, 'argv', ['raptor-ap', '--refresh-firewall']), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(ap.os, 'geteuid', return_value=1000):
                self.assertEqual(ap.main(), 1)
            with patch.object(ap.os, 'geteuid', return_value=0), patch.object(ap, 'refresh_firewall', return_value=0):
                self.assertEqual(ap.main(), 0)
            with patch.object(ap.os, 'geteuid', return_value=0), \
                 patch.object(ap, 'refresh_firewall', side_effect=RuntimeError('no')):
                self.assertEqual(ap.main(), 1)


class SharedAddressTests(unittest.TestCase):
    """Lo stesso indirizzo e la stessa porta vivono in quattro posti: devono restare d'accordo."""
    SCRIPT = (DIR / 'install_access.sh').read_text()

    def socket_unit(self, port):
        match = re.search(r"write_if_changed \"\$WIFI_SOCKET\" <<EOF\n(.*?)\nEOF\n", self.SCRIPT, re.S)
        self.assertTrue(match)
        return match.group(1).replace('$AP_ADDRESS', ap.AP_ADDRESS).replace('$PORT', str(port))

    def test_the_installer_and_the_program_use_the_same_address(self):
        self.assertIn('AP_ADDRESS=%s ' % ap.AP_ADDRESS, self.SCRIPT)
        self.assertEqual(str(ap.AP_NET), '10.250.250.0/24')
        self.assertIn(ap.ipaddress.ip_address(ap.AP_ADDRESS), ap.AP_NET)

    def test_the_unit_written_by_the_installer_is_read_by_the_program_and_by_the_port_helper(self):
        text = self.socket_unit(60000)
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        unit = folder / 'wifi.socket'
        unit.write_text(text)
        with patch.object(ap, 'WIFI_SOCKET', unit):
            self.assertEqual(ap.wifi_port(), 60000)
        self.assertEqual(port_helper.WIFI_SOCKET_RE.findall(text), ['60000'])
        moved = port_helper.rewrite('wifi', text, 5000)
        self.assertEqual(moved, text.replace(':60000', ':5000'))
        unit.write_text(moved)
        with patch.object(ap, 'WIFI_SOCKET', unit):
            self.assertEqual(ap.wifi_port(), 5000)

    def test_the_socket_cannot_make_boot_fail_or_leak_to_the_cable(self):
        text = self.socket_unit(60000)
        self.assertIn('FreeBind=true', text.splitlines())            # esiste anche prima che wlan0 ci sia
        self.assertIn('Service=tailscale-panel.service', text.splitlines())
        self.assertNotIn('BindToDevice', text)
        self.assertEqual(re.findall(r'(?m)^ListenStream=(.*)$', text), ['10.250.250.1:60000'])

    def test_both_sockets_declare_reuseport_or_linux_refuses_the_second_one(self):
        # Errore visto sulla scheda vera: "Failed to create listening socket (10.250.250.1:60000)".
        self.assertIn('ReusePort=true', self.socket_unit(60000).splitlines())
        installer = (DIR / 'install_tailscale_panel.sh').read_text()
        main = re.search(r"cat > /etc/systemd/system/tailscale-panel.socket <<EOF\n(.*?)\nEOF\n", installer, re.S).group(1)
        self.assertIn('ReusePort=true', main.splitlines())
        self.assertIn('BindToDevice=$LAN_DEV', main.splitlines())

    def test_the_service_takes_both_sockets(self):
        match = re.search(r"write_if_changed \"\$WIFI_DROPIN\" <<'EOF'\n(.*?)\nEOF\n", self.SCRIPT, re.S)
        self.assertTrue(match)
        self.assertIn('Sockets=tailscale-panel.socket tailscale-panel-wifi.socket', match.group(1).splitlines())

    def test_the_panel_installer_keeps_the_wifi_socket_on_the_same_port(self):
        text = (DIR / 'install_tailscale_panel.sh').read_text()
        self.assertIn('tailscale-panel-wifi.socket', text)
        script = pathlib.Path(tempfile.mkdtemp()) / 'unit'
        self.addCleanup(shutil.rmtree, script.parent, True)
        script.write_text(self.socket_unit(60000))
        fragment = text[text.index('WIFI_SOCKET_UNIT=/etc'):text.index('cat > /etc/systemd/system/tailscale-panel.service')]
        fragment = fragment.replace('/etc/systemd/system/tailscale-panel-wifi.socket', str(script))
        done = subprocess.run(['sh', '-c', 'set -eu\nPORT=7777\n' + fragment], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(re.findall(r'(?m)^ListenStream=(.*)$', script.read_text()), ['10.250.250.1:7777'])


AP_PACKET_PATH_SCRIPT = r'''import fcntl, importlib.util, os, pathlib, select, socket, struct, subprocess, sys, tempfile

spec = importlib.util.spec_from_file_location('ap', sys.argv[1]); ap = importlib.util.module_from_spec(spec); spec.loader.exec_module(ap)
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454ca, 0x0001, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFFLAGS, SIOCGIFFLAGS = 0x8916, 0x891c, 0x8914, 0x8913
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def sockaddr(ip): return struct.pack('HH4s8x', socket.AF_INET, 0, socket.inet_aton(ip))
def tun(name, ip, mask):
    fd = os.open('/dev/net/tun', os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH', name.encode(), IFF_TUN | IFF_NO_PI))
    fcntl.ioctl(s, SIOCSIFADDR, struct.pack('16s', name.encode()) + sockaddr(ip))
    fcntl.ioctl(s, SIOCSIFNETMASK, struct.pack('16s', name.encode()) + sockaddr(mask))
    flags = struct.unpack('16sH', fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack('16sH', name.encode(), 0)))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sH', name.encode(), flags | 1))
    os.set_blocking(fd, False)
    return fd

def checksum(data):
    if len(data) % 2: data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff
def ip_header(proto, src, dst, length):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, length, 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
def udp(src, dst, sport, dport):
    body = struct.pack('!HHHH', sport, dport, 9, 0) + b'x'
    return ip_header(17, src, dst, 20 + len(body)) + body
def syn(src, dst, sport, dport):
    tcp = struct.pack('!HHIIBBHHH', sport, dport, 1000, 0, 5 << 4, 0x02, 8192, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
    return ip_header(6, src, dst, 20 + len(tcp)) + tcp
def parse(pkt):
    if pkt[0] >> 4 != 4: return None
    proto = pkt[9]
    src, dst = socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20])
    sport, dport = struct.unpack('!HH', pkt[20:24])
    flags = pkt[33] if proto == 6 else 0
    return (proto, src, sport, dst, dport, flags)
def drain(fd):
    out = []
    while select.select([fd], [], [], 0.25)[0]:
        try: item = parse(os.read(fd, 2048))
        except BlockingIOError: break
        if item: out.append(item)
    return out

wlan = tun('wlan0', '10.250.250.1', '255.255.255.0')
lan = tun('end0', '192.168.1.200', '255.255.255.0')
ts = tun('tailscale0', '100.64.0.1', '255.192.0.0')
open('/proc/sys/net/ipv4/ip_forward', 'w').write('1')
panel = socket.socket(); panel.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); panel.bind(('0.0.0.0', 60000)); panel.listen(5)
ssh = socket.socket(); ssh.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ssh.bind(('0.0.0.0', 2222)); ssh.listen(5)
dhcp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dhcp.bind(('0.0.0.0', 67)); dhcp.setblocking(False)
other_port = socket.socket(); other_port.bind(('0.0.0.0', 61234)); other_port.listen(5)

PHONE, AP, LANHOST = '10.250.250.20', '10.250.250.1', '192.168.1.64'
ports = iter(range(40000, 42000))
def answered(fd, src, dst, dport, via):
    sport = next(ports)
    for f in (wlan, lan, ts): drain(f)
    os.write(via, syn(src, dst, sport, dport))
    return any(p[0] == 6 and p[5] == 0x12 and p[2] == dport and p[4] == sport for p in drain(fd))
def forwarded(via, out, src, dst):
    sport = next(ports)
    for f in (wlan, lan, ts): drain(f)
    os.write(via, udp(src, dst, sport, 4000))
    return any(p[1] == src and p[3] == dst for p in drain(out))
def dhcp_arrives():
    try: dhcp.recvfrom(100); return True
    except BlockingIOError: return False

# --- before the firewall the bench must see EVERYTHING pass (otherwise it measures nothing) ---
assert answered(wlan, PHONE, AP, 60000, wlan), 'control: the panel answers from the Wi-Fi'
assert answered(wlan, PHONE, AP, 2222, wlan), 'control: without firewall the "ssh" port answers too'
assert forwarded(wlan, lan, PHONE, LANHOST), 'control: without firewall the Wi-Fi forwards to the LAN'
assert forwarded(lan, wlan, LANHOST, PHONE), 'control: without firewall the LAN reaches the phone'
assert answered(lan, LANHOST, AP, 60000, lan), 'control: without firewall the Wi-Fi address answers from the LAN'

ap.apply_firewall('wlan0', 60000)

# --- from the Wi-Fi: only the panel and DHCP ---
assert answered(wlan, PHONE, AP, 60000, wlan), 'the panel must stay reachable from the Wi-Fi'
assert not answered(wlan, PHONE, AP, 2222, wlan), 'ssh from the Wi-Fi must be closed'
assert not answered(wlan, PHONE, AP, 61234, wlan), 'any other port from the Wi-Fi must be closed'
dhcp_arrives()
os.write(wlan, udp(PHONE, AP, 68, 67)); drain(wlan)
assert dhcp_arrives(), 'DHCP must arrive from the Wi-Fi'
sport = next(ports); os.write(wlan, udp(PHONE, AP, sport, 60000)); drain(wlan)
assert not dhcp_arrives(), 'control: UDP to the panel port is not DHCP'
# --- no forwarding, in any direction ---
assert not forwarded(wlan, lan, PHONE, LANHOST), 'the Wi-Fi must not forward to the LAN'
assert not forwarded(wlan, ts, PHONE, '100.64.0.2'), 'the Wi-Fi must not forward to Tailscale'
assert not forwarded(lan, wlan, LANHOST, PHONE), 'the LAN must not forward to the Wi-Fi'
assert not forwarded(ts, wlan, '100.64.0.2', PHONE), 'Tailscale must not forward to the Wi-Fi'
sport = next(ports); drain(lan); os.write(wlan, udp(PHONE, LANHOST, 68, 67))
assert not any(p[3] == LANHOST for p in drain(lan)), 'not even DHCP may leave towards the LAN'
# --- the Wi-Fi address cannot be used from outside ---
assert not answered(lan, LANHOST, AP, 60000, lan), 'from the LAN the Wi-Fi address must not answer'
assert not answered(ts, '100.64.0.2', AP, 60000, ts), 'from Tailscale the Wi-Fi address must not answer'
# --- the rest of the board is unchanged ---
assert answered(lan, LANHOST, '192.168.1.200', 2222, lan), 'ssh from the LAN stays as it was'
assert answered(ts, '100.64.0.2', '100.64.0.1', 2222, ts), 'Tailscale stays as it was'
assert forwarded(ts, lan, '100.64.0.2', LANHOST), 'Tailscale -> LAN forwarding stays as it was'

# --- Tailscale (re)starting later puts its own accepting rules ABOVE ours in filter/FORWARD: forwarding must stay closed ---
ipt = '/usr/sbin/iptables'
subprocess.run([ipt, '-I', 'FORWARD', '1', '-o', 'tailscale0', '-j', 'ACCEPT'], check=True)
subprocess.run([ipt, '-I', 'FORWARD', '1', '-i', 'tailscale0', '-j', 'ACCEPT'], check=True)
subprocess.run([ipt, '-I', 'FORWARD', '1', '-i', 'wlan0', '-j', 'ACCEPT'], check=True)       # il caso peggiore: accetta tutto dal Wi-Fi
assert not forwarded(wlan, ts, PHONE, '100.64.0.2'), 'even with an ACCEPT above ours the Wi-Fi must not reach Tailscale'
assert not forwarded(wlan, lan, PHONE, LANHOST), 'even with an ACCEPT above ours the Wi-Fi must not reach the LAN'
assert not forwarded(lan, wlan, LANHOST, PHONE), 'even with an ACCEPT above ours the LAN must not reach the Wi-Fi'
assert forwarded(ts, lan, '100.64.0.2', LANHOST), 'the same rules keep forwarding the rest'
for _ in range(3): subprocess.run([ipt, '-D', 'FORWARD', '1'], check=True)

# --- port change with the Wi-Fi on: the rule follows, no gap ---
unit = pathlib.Path(tempfile.mkdtemp()) / 'wifi.socket'
unit.write_text('[Socket]\nListenStream=%s:61234\n' % AP)
ap.WIFI_SOCKET = unit
assert ap.refresh_firewall() == 0
assert answered(wlan, PHONE, AP, 61234, wlan), 'after the port change the new port answers'
assert not answered(wlan, PHONE, AP, 60000, wlan), 'after the port change the old one is closed'
assert not forwarded(wlan, lan, PHONE, LANHOST), 'the port change does not open forwarding'

# --- full rebuild = no duplicates, switching off = everything as it was ---
ap.apply_firewall('wlan0', 60000); ap.apply_firewall('wlan0', 60000)
rules = subprocess.run(['/usr/sbin/iptables', '-S', 'INPUT'], capture_output=True, text=True).stdout.splitlines()
assert sum('RAPTOR_AP' in r for r in rules) == 2, rules
ap.remove_firewall()
for table in ('iptables', 'ip6tables'):
    assert 'RAPTOR_AP' not in subprocess.run([table, '-S'], capture_output=True, text=True).stdout, table
assert answered(wlan, PHONE, AP, 2222, wlan), 'with the Wi-Fi off the rules do not stay'
print('AP-PACKETS-OK')
'''


class RealPacketTests(unittest.TestCase):
    """iptables vero, interfacce vere (TUN) e pacchetti veri in uno spazio di rete isolato."""

    def test_wifi_clients_reach_only_the_panel(self):
        if not (shutil.which('unshare') and shutil.which('iptables') and shutil.which('ip6tables')):
            self.skipTest('servono unshare, iptables e ip6tables')
        probe = subprocess.run(['unshare', '-Urn', 'iptables', '-w', '5', '-S'], capture_output=True, text=True)
        if probe.returncode:
            self.skipTest('uno spazio di rete isolato non e\' disponibile qui: ' + probe.stderr.strip()[:100])
        if not os.path.exists('/dev/net/tun'):
            self.skipTest('/dev/net/tun non disponibile')
        done = subprocess.run(['unshare', '-Urn', 'python3', '-c', AP_PACKET_PATH_SCRIPT, str(DIR / 'raptor_ap.py')],
                              capture_output=True, text=True, timeout=180)
        self.assertEqual(done.returncode, 0, done.stdout[-1500:] + done.stderr[-2500:])
        self.assertIn('AP-PACKETS-OK', done.stdout)


SOCKETS_SCRIPT = r'''import errno, fcntl, json, os, select, socket, struct, sys

wanted = json.loads(sys.argv[1])
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454ca, 0x0001, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFFLAGS, SIOCGIFFLAGS = 0x8916, 0x891c, 0x8914, 0x8913
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def sockaddr(ip): return struct.pack('HH4s8x', socket.AF_INET, 0, socket.inet_aton(ip))
def tun(name, ip, mask):
    fd = os.open('/dev/net/tun', os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH', name.encode(), IFF_TUN | IFF_NO_PI))
    fcntl.ioctl(s, SIOCSIFADDR, struct.pack('16s', name.encode()) + sockaddr(ip))
    fcntl.ioctl(s, SIOCSIFNETMASK, struct.pack('16s', name.encode()) + sockaddr(mask))
    flags = struct.unpack('16sH', fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack('16sH', name.encode(), 0)))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sH', name.encode(), flags | 1))
    os.set_blocking(fd, False)
    return fd
def checksum(d):
    if len(d) % 2: d += b'\0'
    t = sum(struct.unpack('!%dH' % (len(d) // 2), d))
    while t >> 16: t = (t & 0xffff) + (t >> 16)
    return ~t & 0xffff
def tcp(src, dst, sport, dport, seq, ack, flags):
    t = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0)
    t = t[:16] + struct.pack('!H', checksum(socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(t)) + t)) + t[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(t), 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:] + t
def read(fd):
    out = []
    while select.select([fd], [], [], 0.3)[0]:
        try: p = os.read(fd, 2048)
        except BlockingIOError: break
        if p[0] >> 4 == 4 and p[9] == 6: out.append(p)
    return out
def connect(fd, src, dst, port, sport):
    os.write(fd, tcp(src, dst, sport, port, 1000, 0, 0x02))
    for p in read(fd):
        if p[33] == 0x12:
            os.write(fd, tcp(src, dst, sport, port, 1001, struct.unpack('!I', p[24:28])[0] + 1, 0x10))
            return True
    return False

wlan = tun('wlan0', '10.250.250.1', '255.255.255.0')
lan = tun('end0', '192.168.1.200', '255.255.255.0')

def listener(opts):
    k = socket.socket()
    k.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)        # systemd lo imposta sempre sui socket in ascolto
    if opts['reuseport']: k.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    if opts['freebind']: k.setsockopt(socket.SOL_IP, 15, 1)         # IP_FREEBIND
    if opts['bind_device']: k.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, opts['bind_device'].encode())
    k.bind((opts['address'], opts['port']))
    k.listen(5)
    return k

# control: WITHOUT ReusePort the second socket must be refused, otherwise this bench measures nothing
for case in ('main', 'wifi'):
    first = listener(dict(wanted['main'], reuseport=case != 'main'))
    try:
        listener(dict(wanted['wifi'], reuseport=case != 'wifi'))
        raise SystemExit('control failed: no clash when %s lacks ReusePort' % case)
    except OSError as e:
        assert e.errno == errno.EADDRINUSE, e
    first.close()

main = listener(wanted['main'])
wifi = listener(wanted['wifi'])                                      # <- il punto: con i file veri deve riuscire
assert connect(wlan, '10.250.250.20', '10.250.250.1', wanted['wifi']['port'], 40001), 'no answer from the Wi-Fi'
ready = select.select([main, wifi], [], [], 1)[0]
assert ready == [wifi], 'the Wi-Fi connection must reach the Wi-Fi socket'
wifi.accept()
assert connect(lan, '192.168.1.64', '192.168.1.200', wanted['main']['port'], 40002), 'no answer from the cable'
ready = select.select([main, wifi], [], [], 1)[0]
assert ready == [main], 'the cable connection must reach the cable socket'
print('SOCKETS-OK')
'''


class RealSocketTests(unittest.TestCase):
    """I due socket, scritti dagli installer, devono poter stare insieme sulla stessa porta: socket veri in uno spazio di rete isolato."""

    @staticmethod
    def options(text, address=None):
        lines = text.splitlines()
        listen = re.search(r'(?m)^ListenStream=(.*):(\d+)$', text)
        device = re.search(r'(?m)^BindToDevice=(.*)$', text)
        return {'address': listen.group(1), 'port': int(listen.group(2)), 'reuseport': 'ReusePort=true' in lines,
                'freebind': 'FreeBind=true' in lines, 'bind_device': device.group(1) if device else None}

    def units(self):
        installer = (DIR / 'install_tailscale_panel.sh').read_text()
        main = re.search(r"cat > /etc/systemd/system/tailscale-panel.socket <<EOF\n(.*?)\nEOF\n", installer, re.S).group(1)
        main = main.replace('$LAN_DEV', 'end0').replace('$PORT', '60000')
        wifi = SharedAddressTests().socket_unit(60000)
        return main, wifi

    def run_script(self, main, wifi):
        wanted = json.dumps({'main': self.options(main), 'wifi': self.options(wifi)})
        return subprocess.run(['unshare', '-Urn', 'python3', '-c', SOCKETS_SCRIPT, wanted], capture_output=True, text=True, timeout=120)

    def setUp(self):
        if not (shutil.which('unshare') and os.path.exists('/dev/net/tun')):
            self.skipTest('servono unshare e /dev/net/tun')
        if subprocess.run(['unshare', '-Urn', 'true'], capture_output=True).returncode:
            self.skipTest('uno spazio di rete isolato non e\' disponibile qui')

    def test_the_units_the_installers_write_can_listen_on_the_same_port(self):
        main, wifi = self.units()
        done = self.run_script(main, wifi)
        self.assertEqual(done.returncode, 0, done.stdout[-800:] + done.stderr[-1500:])
        self.assertIn('SOCKETS-OK', done.stdout)

    def test_without_reuseport_on_the_cable_socket_it_would_fail_as_on_the_real_board(self):
        main, wifi = self.units()
        broken = main.replace('ReusePort=true\n', '')
        done = self.run_script(broken, wifi)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('Address already in use', done.stderr)

    def test_without_reuseport_on_the_wifi_socket_it_would_fail_too(self):
        main, wifi = self.units()
        done = self.run_script(main, wifi.replace('ReusePort=true\n', ''))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('Address already in use', done.stderr)


@unittest.skipUnless(os.geteuid() == 0, 'l\'installer richiede root')
class InstallerRunTests(unittest.TestCase):
    """install_access.sh lanciato davvero: percorsi di sistema spostati, systemctl e apt-get finti."""

    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        for name in ('etc', 'system', 'libexec', 'bin', 'pkg'):
            (self.root / name).mkdir()
        self.log = self.root / 'calls.log'
        self.log.write_text('')
        self.active = self.root / 'socket-active'            # se esiste, il socket Wi-Fi risulta attivo
        self.fail_flag = self.root / 'fail-wifi-restart'     # se esiste, il riavvio dei due socket fallisce (come sulla scheda vera)
        self.stub('systemctl', 'echo "systemctl $*" >> %s\n'
                               'case "$1" in is-enabled) echo enabled;; is-active) [ -e %s ] || exit 3;; esac\n'
                               'if [ -e %s ] && [ "$*" = "restart tailscale-panel.socket tailscale-panel-wifi.socket" ]; then exit 1; fi\n'
                               'exit 0\n' % (self.log, self.active, self.fail_flag))
        self.stub('journalctl', 'echo "journalctl: Failed to create listening socket" \nexit 0\n')
        self.stub('apt-get', 'echo "apt-get $*" >> %s\nexit 0\n' % self.log)
        for tool in ('hostapd', 'dnsmasq', 'iw', 'rfkill', 'iptables'):
            self.stub(tool, 'exit 0\n')
        self.stub('sync', 'exit 0\n')
        (self.root / 'libexec' / 'tailscale-panel-net-helper').write_text('#!/bin/sh\n')
        os.chmod(self.root / 'libexec' / 'tailscale-panel-net-helper', 0o755)
        (self.root / 'system' / 'tailscale-panel.socket').write_text('[Socket]\nListenStream=0.0.0.0:60000\nBindToDevice=end0\n')
        text = (DIR / 'install_access.sh').read_text()
        text = (text.replace('/usr/local/libexec', str(self.root / 'libexec'))
                    .replace('/etc/systemd/system', str(self.root / 'system'))
                    .replace('/etc/raptor-ap', str(self.root / 'etc' / 'raptor-ap')))
        self.pkg = self.root / 'pkg'
        (self.pkg / 'install_access.sh').write_text(text)
        shutil.copy(DIR / 'raptor_ap.py', self.pkg / 'raptor_ap.py')

    def stub(self, name, body):
        path = self.root / 'bin' / name
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)

    def install(self, *args):
        env = dict(os.environ, PATH='%s:%s' % (self.root / 'bin', os.environ['PATH']))
        return subprocess.run(['sh', str(self.pkg / 'install_access.sh')] + list(args), env=env,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)

    def calls(self):
        return self.log.read_text().splitlines()

    def path(self, *parts):
        return self.root.joinpath(*parts)

    def test_first_install_without_a_terminal_sets_everything_up_but_warns_about_the_password(self):
        done = self.install('--ap', 'on')
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        self.assertIn('nessuna password del Wi-Fi', done.stderr)
        self.assertFalse(self.path('etc', 'raptor-ap.psk').exists())                  # niente password inventata
        self.assertEqual(re.findall(r'(?m)^ListenStream=(.*)$', self.path('system', 'tailscale-panel-wifi.socket').read_text()),
                         ['10.250.250.1:60000'])
        self.assertIn('Sockets=tailscale-panel.socket tailscale-panel-wifi.socket',
                      self.path('system', 'tailscale-panel.service.d', 'wifi.conf').read_text())
        service = self.path('system', 'raptor-ap.service').read_text()
        self.assertIn('RuntimeDirectoryMode=0755', service)       # dnsmasq (senza privilegi) deve poter attraversare la cartella
        self.assertIn('ProtectSystem=full', service)              # /run scrivibile: il lock di iptables
        self.assertEqual(ap.parse_conf(self.path('etc', 'raptor-ap.conf').read_text()), ap.DEFAULTS)
        calls = self.calls()
        for needed in ('systemctl mask hostapd.service', 'systemctl enable tailscale-panel-wifi.socket',
                       'systemctl enable raptor-ap.service',
                       'systemctl restart tailscale-panel.socket tailscale-panel-wifi.socket'):
            self.assertIn(needed, calls)
        self.assertFalse([c for c in calls if c.startswith('apt-get install')])            # tutto gia' presente
        self.assertTrue(os.access(self.path('libexec', 'raptor-ap'), os.X_OK))

    def test_the_cable_socket_gets_reuseport_when_an_older_install_lacks_it(self):
        unit = self.path('system', 'tailscale-panel.socket')
        self.assertNotIn('ReusePort', unit.read_text())
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.assertEqual(unit.read_text().splitlines().count('ReusePort=true'), 1)
        self.assertIn('ListenStream=0.0.0.0:60000', unit.read_text())                 # il resto del file non cambia
        self.assertIn('BindToDevice=end0', unit.read_text())
        self.assertIn('ReusePort=true', self.path('system', 'tailscale-panel-wifi.socket').read_text().splitlines())
        self.assertEqual(self.install('--ap', 'on').returncode, 0)                    # rilanciato: non si accumula
        self.assertEqual(unit.read_text().splitlines().count('ReusePort=true'), 1)

    def test_if_the_wifi_socket_cannot_start_the_panel_goes_back_to_the_cable_only(self):
        self.fail_flag.write_text('')
        done = self.install('--ap', 'on')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('pannello rimesso solo sul cavo', done.stderr)
        self.assertIn('Failed to create listening socket', done.stderr)                # il motivo e' mostrato
        self.assertFalse(self.path('system', 'tailscale-panel-wifi.socket').exists())
        self.assertFalse(self.path('system', 'tailscale-panel.service.d').exists())
        calls = self.calls()
        self.assertEqual(calls[-1], 'systemctl restart tailscale-panel.socket')        # l'ultima cosa: il pannello sul cavo riparte
        self.assertFalse(self.path('system', 'raptor-ap.service').exists())           # e il Wi-Fi non e' stato abilitato a meta'

    def test_the_wifi_follows_the_panel_port(self):
        self.path('system', 'tailscale-panel.socket').write_text('[Socket]\nListenStream=0.0.0.0:61234\n')
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.assertIn('ListenStream=10.250.250.1:61234', self.path('system', 'tailscale-panel-wifi.socket').read_text())

    def test_a_second_run_changes_nothing_and_does_not_restart_the_panel(self):
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.active.write_text('')
        self.log.write_text('')
        before = {p.name: p.read_text() for p in self.path('system').rglob('*') if p.is_file()}
        done = self.install('--ap', 'on')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({p.name: p.read_text() for p in self.path('system').rglob('*') if p.is_file()}, before)
        self.assertNotIn('systemctl restart tailscale-panel.socket tailscale-panel-wifi.socket', self.calls())
        self.assertFalse([c for c in self.calls() if c.startswith('systemctl restart tailscale-panel')])

    def test_an_inactive_wifi_socket_is_started_even_if_the_files_did_not_change(self):
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.log.write_text('')                                  # il socket NON risulta attivo
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.assertIn('systemctl restart tailscale-panel.socket tailscale-panel-wifi.socket', self.calls())

    def test_the_old_announcing_wifi_configuration_is_replaced_keeping_channel_and_interface(self):
        self.path('etc', 'raptor-ap.conf').write_text(
            "# Raptor VPN - Wi-Fi che annuncia l'IP. Modifica e poi: systemctl restart raptor-ap\n"
            'ENABLED=1      # 0 = mai\nDURATION=180   # secondi di vita della rete (20-300)\nCHANNEL=11      # canale 1-11\n'
            'IFACE=wlan1\nWAIT_IP=90     # secondi massimi\n')
        done = self.install('--ap', 'on')
        self.assertEqual(done.returncode, 0, done.stderr)
        conf = ap.parse_conf(self.path('etc', 'raptor-ap.conf').read_text())
        self.assertEqual((conf['DURATION'], conf['WAIT_IP'], conf['CHANNEL'], conf['IFACE']), (600, 40, 11, 'wlan1'))
        self.assertTrue(self.path('etc', 'raptor-ap.conf.vecchio').exists())

    def test_a_configuration_already_in_the_new_format_is_left_alone(self):
        text = (InstalledConfTests.installed_text() + '\n').replace('DURATION=600', 'DURATION=900')
        self.path('etc', 'raptor-ap.conf').write_text(text)
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.assertEqual(self.path('etc', 'raptor-ap.conf').read_text(), text)
        self.assertFalse(self.path('etc', 'raptor-ap.conf.vecchio').exists())

    def test_missing_programs_are_installed_from_the_distribution(self):
        for tool in ('dnsmasq', 'iw'):
            self.path('bin', tool).unlink()
        done = subprocess.run(['sh', str(self.pkg / 'install_access.sh'), '--ap', 'on'], stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PATH='%s:%s' % (self.root / 'bin', os.environ['PATH'])),
                              capture_output=True, text=True, timeout=60)
        if shutil.which('dnsmasq') or shutil.which('iw'):
            self.skipTest('dnsmasq o iw sono davvero installati su questa macchina')
        self.assertEqual(done.returncode, 0, done.stderr)
        install = [c for c in self.calls() if c.startswith('apt-get install')]
        self.assertEqual(len(install), 1)
        self.assertIn('dnsmasq-base', install[0])               # il programma, senza il servizio DNS in ascolto
        self.assertIn(' iw', install[0])
        self.assertNotIn('hostapd', install[0])

    def test_switching_off_removes_the_wifi_socket_but_keeps_the_password(self):
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        self.path('etc', 'raptor-ap.psk').write_text(PASSWORD + '\n')
        self.log.write_text('')
        done = self.install('--ap', 'off')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(self.path('system', 'tailscale-panel-wifi.socket').exists())
        self.assertFalse(self.path('system', 'tailscale-panel.service.d').exists())
        self.assertEqual(self.path('etc', 'raptor-ap.psk').read_text(), PASSWORD + '\n')
        self.assertIn('systemctl disable --now raptor-ap.service', self.calls())
        self.assertIn('systemctl restart tailscale-panel.socket', self.calls())           # il pannello torna a un solo socket
        self.assertNotIn('systemctl restart tailscale-panel.socket tailscale-panel-wifi.socket', self.calls())

    def test_the_password_command_needs_a_terminal_and_an_installed_wifi(self):
        done = self.install('--password')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('non installato', done.stderr)
        self.assertEqual(self.install('--ap', 'on').returncode, 0)
        done = self.install('--password')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('terminale', done.stderr)
        done = self.install('--ap', 'on', '--password')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('terminale', done.stderr)

    def test_an_unreadable_panel_port_stops_the_install_before_changing_anything(self):
        self.path('system', 'tailscale-panel.socket').write_text('[Socket]\nListenStream=127.0.0.1:60000\n')
        done = self.install('--ap', 'on')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('non leggibile', done.stderr)
        self.assertFalse(self.path('system', 'tailscale-panel-wifi.socket').exists())
        self.assertFalse(self.path('system', 'raptor-ap.service').exists())
        self.path('system', 'tailscale-panel.socket').write_text('[Socket]\nListenStream=0.0.0.0:80\n')
        done = self.install('--ap', 'on')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('fuori intervallo', done.stderr)

    def test_the_panel_must_be_installed_first(self):
        self.path('libexec', 'tailscale-panel-net-helper').unlink()
        done = self.install('--ap', 'on')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('Pannello non installato', done.stderr)

    def test_unknown_arguments_and_values_are_refused(self):
        for args in (['--boh'], ['--ap', 'forse'], ['--ap'], ['--recovery-ip', 'x']):
            with self.subTest(args=args):
                self.assertNotEqual(self.install(*args).returncode, 0)


class UpdateKeepsAChoiceTests(unittest.TestCase):
    def test_update_does_not_turn_a_switched_off_wifi_back_on(self):
        text = (DIR / 'update.sh').read_text()
        block = text[text.index('if [ -x /usr/local/libexec/raptor-ap ]'):]
        block = block[:block.index('\nfi\n') + 4]
        self.assertIn('is-enabled raptor-ap.service', block)
        self.assertLess(block.index('is-enabled'), block.index('install_access.sh --ap on'))
        self.assertIn('lo lascio spento', block)


if __name__ == '__main__':
    unittest.main()
