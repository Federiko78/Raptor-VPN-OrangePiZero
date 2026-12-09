#!/usr/bin/env python3
"""Test del pannello che ascolta su due socket systemd: quello sul cavo e quello del Wi-Fi di servizio.

Il pannello parte sempre da systemd, che gli passa i socket ai descrittori 3, 4, ...: qui un piccolo
programma di prova fa la stessa cosa (apre i socket, li mette al 3 e al 4, imposta LISTEN_FDS e LISTEN_PID)
e poi esegue il main() vero del pannello.
"""
import importlib.util
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

DIR = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location('panel', DIR / 'tailscale_panel.py')
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)

DRIVER = r'''
import importlib.util, os, socket, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('panel', sys.argv[1]); p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
p.CERT_PATH, p.KEY_PATH = sys.argv[2], sys.argv[3]
kinds = sys.argv[4:]
socks = []
for n, kind in enumerate(kinds):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM)
    s.bind(('127.0.0.%d' % (1 + n), 0))
    if kind == 'tcp': s.listen(5)
    os.dup2(s.fileno(), 100 + n)          # prima in alto, poi al 3, 4...: nessuno calpesta l'altro
    socks.append(s)
for n in range(len(kinds)):
    os.dup2(100 + n, 3 + n)
os.environ['LISTEN_FDS'] = os.environ.get('FAKE_FDS', str(len(kinds)))
os.environ['LISTEN_PID'] = os.environ.get('FAKE_PID', str(os.getpid()))
print(' '.join(str(s.getsockname()[1]) for s in socks), flush=True)
sys.argv = ['panel']
p.main()
'''


def make_cert(folder):
    cert, key = folder / 'c.pem', folder / 'k.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert),
                    '-days', '1', '-subj', '/CN=t'], check=True, capture_output=True)
    return cert, key


@unittest.skipUnless(shutil.which('openssl'), 'serve openssl per il certificato di prova')
class Base(unittest.TestCase):
    def setUp(self):
        self.folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.cert, self.key = make_cert(self.folder)

    def start(self, *kinds, env=None):
        proc = subprocess.Popen([sys.executable, '-c', DRIVER, str(DIR / 'tailscale_panel.py'), str(self.cert), str(self.key)] + list(kinds),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=dict(os.environ, PANEL_PORT='60000', **(env or {})))
        self.addCleanup(self.stop, proc)
        return proc

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()

    def ports(self, proc):
        line = proc.stdout.readline().split()
        self.assertTrue(line, 'il programma di prova non ha scritto le porte')
        return [int(x) for x in line]

    @staticmethod
    def get(host, port, path='/login'):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=10) as raw:
            with context.wrap_socket(raw) as tls:
                tls.sendall(('GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' % path).encode())
                data = b''
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        return data.decode('latin-1')


class TwoSocketTests(Base):
    def test_both_sockets_serve_the_same_panel(self):
        proc = self.start('tcp', 'tcp')
        cable, wifi = self.ports(proc)
        for host, port in (('127.0.0.1', cable), ('127.0.0.2', wifi)):
            with self.subTest(host=host):
                answer = self.get(host, port)
                self.assertIn(' 200 ', answer.split('\r\n')[0])
                self.assertIn('<form', answer)                      # la pagina di accesso, con la sua password

    def test_a_slow_connection_on_one_socket_does_not_block_the_other(self):
        proc = self.start('tcp', 'tcp')
        cable, wifi = self.ports(proc)
        mute = socket.create_connection(('127.0.0.2', wifi), timeout=10)        # si collega e non dice niente
        self.addCleanup(mute.close)
        self.assertIn(' 200 ', self.get('127.0.0.1', cable).split('\r\n')[0])
        self.assertIn(' 200 ', self.get('127.0.0.2', wifi).split('\r\n')[0])

    def test_a_single_socket_still_works(self):
        proc = self.start('tcp')
        port, = self.ports(proc)
        self.assertIn(' 200 ', self.get('127.0.0.1', port).split('\r\n')[0])

    def test_the_log_names_every_address(self):
        proc = self.start('tcp', 'tcp')
        cable, wifi = self.ports(proc)
        self.get('127.0.0.1', cable)
        proc.terminate()
        out, err = proc.communicate(timeout=10)
        self.assertIn('127.0.0.1:%d' % cable, out)
        self.assertIn('127.0.0.2:%d' % wifi, out)


class RefusalTests(Base):
    def test_only_one_or_two_sockets_are_accepted(self):
        for fds in ('0', '3', '', 'x'):
            with self.subTest(fds=fds):
                proc = self.start('tcp', 'tcp', env={'FAKE_FDS': fds})
                self.ports(proc)
                out, err = proc.communicate(timeout=15)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn('socket systemd', err)

    def test_sockets_meant_for_another_process_are_refused(self):
        proc = self.start('tcp', env={'FAKE_PID': '1'})
        self.ports(proc)
        out, err = proc.communicate(timeout=15)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('socket systemd', err)

    def test_a_non_stream_socket_is_refused_wherever_it_is(self):
        for kinds in (('udp',), ('tcp', 'udp'), ('udp', 'tcp')):
            with self.subTest(kinds=kinds):
                proc = self.start(*kinds)
                self.ports(proc)
                out, err = proc.communicate(timeout=15)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn('Incompatible systemd socket', err)


class MakeServerTests(unittest.TestCase):
    def setUp(self):
        folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        if not shutil.which('openssl'):
            self.skipTest('serve openssl')
        cert, key = make_cert(folder)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))

    def listener(self, host):
        s = socket.socket()
        s.bind((host, 0))
        s.listen(5)
        self.addCleanup(s.close)
        return s

    def test_the_server_uses_the_socket_it_was_given_and_does_the_handshake_late(self):
        sock = self.listener('127.0.0.1')
        address = sock.getsockname()                                # il wrapping TLS prende in carico il descrittore
        server = panel.make_server(sock, self.context)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address, address)
        self.assertEqual(server.server_port, address[1])
        self.assertIsInstance(server.socket, ssl.SSLSocket)
        self.assertFalse(server.socket.do_handshake_on_connect)    # lo fa finish_request, con un timeout

    def test_all_sockets_share_one_pool_of_connection_slots(self):
        first = panel.make_server(self.listener('127.0.0.1'), self.context)
        second = panel.make_server(self.listener('127.0.0.2'), self.context)
        self.addCleanup(first.server_close)
        self.addCleanup(second.server_close)
        self.assertIs(first._slots, second._slots)


class SourceTests(unittest.TestCase):
    def test_the_panel_still_never_binds_a_socket_of_its_own(self):
        text = (DIR / 'tailscale_panel.py').read_text()
        main = text[text.index('def main():'):]
        self.assertNotIn('.bind(', main)
        self.assertNotIn('.listen(', main)
        self.assertIn("count not in ('1', '2')", main)


if __name__ == '__main__':
    unittest.main()
