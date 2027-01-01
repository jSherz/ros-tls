"""Tests for ros-tls.py. Nothing here touches the network: lego, SSH and HTTPS are all faked."""
import base64
import contextlib
import datetime
import importlib.util
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

spec = importlib.util.spec_from_file_location('ros_tls', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                      'ros-tls.py'))
ros_tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ros_tls)

HOST = 'a.example.com'
OTHER = 'b.example.com'


def pem(content):
    return '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' % base64.b64encode(content.encode()).decode()


def fingerprint(content):
    return ros_tls.fingerprint(content.encode())


def real_pem(days_left):
    """A self-signed certificate that expires in this many days, or expired that long ago."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)])
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days_left)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(expires - datetime.timedelta(days=90)).not_valid_after(expires)
                   .sign(key, hashes.SHA256()))
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


class FakeRouter:
    """Just enough RouterOS to answer the commands ros-tls sends, used in place of paramiko.SSHClient."""

    def __init__(self, certificate='none', version='7.25.3 (stable)'):
        self.version = version
        self.store = {}  # name: {'fingerprint', 'key'}
        self.files = {}
        self.service = certificate
        self.enabled = True
        self.broken = ()  # kinds of file the router fails to import: 'crt', 'key'
        self.stuck = False  # whether www-ssl ignores changes
        self.keeps_certificates = False  # whether the router refuses to delete certificates
        self.login_error = None
        self.commands = []
        if certificate != 'none':
            self.store[certificate] = {'fingerprint': 'old', 'key': True}

    def served(self):
        return self.store[self.service]['fingerprint'] if self.enabled and self.service in self.store else None

    # paramiko.SSHClient

    def load_system_host_keys(self):
        pass

    def connect(self, host, **_):
        if self.login_error:
            raise self.login_error

    def close(self):
        pass

    def exec_command(self, command, timeout):
        self.commands.append(command)
        return None, io.BytesIO(self.execute(command).encode()), io.BytesIO(b'')

    @contextlib.contextmanager
    def open_sftp(self):
        yield self

    def get_channel(self):
        return mock.Mock()

    def putfo(self, source, name, confirm):
        self.files[name] = source.read().decode()

    def remove(self, name):
        if name not in self.files:
            raise FileNotFoundError(name)
        del self.files[name]

    # RouterOS

    def execute(self, command):
        def put(values):
            return ''.join('ros-tls-value:%s\r\n' % value for value in values)

        if '/system/resource' in command:
            return put([self.version])
        if '/ip/service/get' in command:
            return put([self.service])
        if '/ip/service/set' in command:
            name = re.search(r' certificate="(.+?)"', command).group(1)
            if name != 'none' and name not in self.store:
                return 'input does not match any value of certificate\r\n'
            if not self.stuck:
                self.service = name
            return ''
        if 'find where fingerprint=' in command:
            wanted = re.search(r'fingerprint="(.+?)"', command).group(1)
            return put(name for name, entry in self.store.items() if entry['fingerprint'] == wanted)
        if '/certificate/get $c private-key' in command:
            wanted = re.search(r'find where name="(.+?)"', command).group(1)
            return put(str(entry['key']).lower() for name, entry in self.store.items() if name == wanted)
        if '/certificate/get $c name' in command:
            wanted = re.search(r'find where name="(.+?)"', command).group(1)
            return put(name for name in self.store if name == wanted)
        if '/certificate/remove' in command:
            if self.keeps_certificates:
                return 'failure: certificate is in use\r\n'
            del self.store[re.search(r'name="(.+?)"', command).group(1)]
            return ''
        if '/certificate/import' in command:
            return self.import_file(command)
        raise AssertionError('unexpected command: ' + command)

    def import_file(self, command):
        file_name = re.search(r'file-name="(.+?)"', command).group(1)
        if file_name.rsplit('.', 1)[1] in self.broken:
            return 'failure: import failed\r\n'
        content = self.files.pop(file_name)
        if file_name.endswith('.key'):
            self.store[file_name[:-len('.key')]]['key'] = True
        else:
            name = re.search(r' name="(.+?)"', command).group(1)
            der = base64.b64decode(''.join(content.splitlines()[1:-1]))
            self.store[name] = {'fingerprint': ros_tls.fingerprint(der), 'key': False}
        return 'certificates-imported: 1\r\n'


class RosTlsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        self.addCleanup(os.umask, os.umask(0o077))
        os.chdir(directory.name)

        self.write_config([HOST])
        self.routers = {HOST: FakeRouter(HOST + '.crt_0'), OTHER: FakeRouter(OTHER + '.crt_0')}
        self.lego_exit_codes = {}
        self.lego_version = 'lego version 5.10.3 linux/amd64'
        self.issued = []
        self.lego_commands = []
        self.untrusted = set()

        self.patch(ros_tls.shutil, 'which', lambda _: '/fake/lego')
        self.patch(ros_tls.subprocess, 'run', self.run_lego)
        self.patch(ros_tls.socket, 'create_connection', mock.Mock(side_effect=AssertionError('real network')))
        self.patch(ros_tls.time, 'sleep', lambda _: None)
        self.patch(ros_tls, 'served_fingerprint', lambda host: self.routers[host].served())
        self.patch(ros_tls, 'validate_served', self.validate)
        self.patch(ros_tls, 'Router', self.router)

    def patch(self, target, name, value):
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    real_router = ros_tls.Router

    def router(self, host, user, key_path):
        with mock.patch.object(ros_tls.paramiko, 'SSHClient', lambda: self.routers[host]):
            return self.real_router(host, user, key_path)

    def validate(self, host):
        if host in self.untrusted:
            raise ros_tls.RosTlsError('does not validate')
        return 'Mar 1 00:00:00 2027 GMT'

    def write_config(self, hosts):
        with open('config.json', 'w') as f:
            json.dump({'hosts': hosts, 'adminEmail': 'me@example.com', 'sshUser': 'user', 'sshKeyPath': '~/key'}, f)

    def run_lego(self, command, **_):
        if command[1] == '--version':
            return subprocess.CompletedProcess(command, 0, self.lego_version)
        self.lego_commands.append(command)
        host = command[command.index('--domains') + 1]
        code = self.lego_exit_codes.get(host, 0)
        if code == 0:
            self.issued.append(host)
            self.hold(host)
        return subprocess.CompletedProcess(command, code)

    def hold(self, host):
        os.makedirs('.lego/certificates', exist_ok=True)
        with open('.lego/certificates/%s.crt' % host, 'w') as f:
            f.write(pem('leaf ' + host) + '\n' + pem('intermediate'))
        with open('.lego/certificates/%s.key' % host, 'w') as f:
            f.write('key')

    def run_main(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = ros_tls.main(list(arguments))
        self.output = output.getvalue()
        return code

    def assert_installed(self, host):
        router = self.routers[host]
        self.assertEqual(router.served(), fingerprint('leaf ' + host))
        self.assertTrue(router.store[router.service]['key'])
        self.assertIn(fingerprint('intermediate'), [entry['fingerprint'] for entry in router.store.values()])
        self.assertEqual(router.files, {})

    def assert_untouched(self, host):
        self.assertEqual(self.routers[host].service, host + '.crt_0')
        self.assertEqual(self.routers[host].served(), 'old')
        self.assertEqual(self.routers[host].files, {})

    def test_installs_and_deletes_the_previous_certificate(self):
        self.assertEqual(self.run_main(), 0)
        self.assert_installed(HOST)
        self.assertNotIn(HOST + '.crt_0', self.routers[HOST].store)

    def test_installs_when_there_was_no_certificate(self):
        self.routers[HOST] = FakeRouter()
        self.assertEqual(self.run_main(), 0)
        self.assert_installed(HOST)

    def test_does_not_log_in_when_our_certificate_is_served(self):
        self.run_main()
        self.routers[HOST].login_error = AssertionError('logged in')
        self.assertEqual(self.run_main(), 0)

    def test_keeps_a_previous_certificate_it_did_not_create(self):
        self.routers[HOST] = FakeRouter('my-own')
        self.assertEqual(self.run_main(), 0)
        self.assert_installed(HOST)
        self.assertIn('my-own', self.routers[HOST].store)

    def test_failed_certificate_import_changes_nothing(self):
        self.routers[HOST].broken = ('crt',)
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)

    def test_failed_key_import_changes_nothing_and_is_resumed(self):
        self.routers[HOST].broken = ('key',)
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)

        self.routers[HOST].broken = ()
        self.assertEqual(self.run_main(), 0)
        self.assert_installed(HOST)

    def test_switches_back_when_the_new_certificate_is_not_served(self):
        self.patch(ros_tls, 'served_fingerprint', lambda _: None)
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)
        self.assertIn('switched back', self.output)

    def test_reports_a_switch_the_router_ignored(self):
        self.routers[HOST].stuck = True
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)

    def test_switches_back_when_the_new_certificate_does_not_validate(self):
        self.untrusted.add(HOST)
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)
        self.assertIn('switched back', self.output)

        self.untrusted.clear()
        self.assertEqual(self.run_main(), 0, 'the next run tries again')
        self.assert_installed(HOST)
        self.assertNotIn(HOST + '.crt_0', self.routers[HOST].store)

    def test_reports_a_previous_certificate_the_router_did_not_delete(self):
        self.routers[HOST].keeps_certificates = True
        self.assertEqual(self.run_main(), 1)
        self.assert_installed(HOST)
        self.assertIn('remove "%s.crt_0" by hand' % HOST, self.output)

    def test_one_failed_host_does_not_stop_the_others(self):
        self.write_config([HOST, OTHER])
        self.routers[HOST].login_error = TimeoutError('timed out')
        self.assertEqual(self.run_main(), 1)
        self.assert_installed(OTHER)
        self.assertIn('FAILED %s: TimeoutError' % HOST, self.output)

    def test_failed_renewal_is_reported(self):
        self.lego_exit_codes[HOST] = 1
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)

    def test_failed_renewal_still_installs_the_certificate_we_hold(self):
        self.hold(HOST)
        self.lego_exit_codes[HOST] = 1
        self.assertEqual(self.run_main(), 1)
        self.assert_installed(HOST)

    def test_failed_renewal_is_reported_when_the_certificate_we_hold_does_not_validate(self):
        self.hold(HOST)
        self.lego_exit_codes[HOST] = 1
        self.untrusted.add(HOST)
        self.assertEqual(self.run_main(), 1)
        self.assertRegex(self.output, 'FAILED %s: lego failed .*does not validate' % HOST)

    def test_ari_is_disabled_only_for_an_expired_certificate(self):
        for days_left, disabled in ((-200, True), (10, False)):
            with self.subTest(days_left=days_left):
                self.hold(HOST)
                with open('.lego/certificates/%s.crt' % HOST, 'w') as f:
                    f.write(real_pem(days_left))
                self.assertEqual(self.run_main(), 0)
                self.assertEqual('--ari-disable' in self.lego_commands[-1], disabled)

    def test_ari_is_used_when_we_hold_no_certificate(self):
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn('--ari-disable', self.lego_commands[-1])

    def test_old_routeros_is_refused(self):
        self.routers[HOST].version = '7.21.4 (stable)'
        self.assertEqual(self.run_main(), 1)
        self.assert_untouched(HOST)

    def test_dry_run_changes_nothing(self):
        self.assertEqual(self.run_main('--dry-run'), 0)
        self.assertEqual(self.issued, [])
        self.assert_untouched(HOST)
        self.assertFalse([c for c in self.routers[HOST].commands if re.search('/(set|import|remove) ', c)])

    def test_lego_4_is_refused(self):
        self.lego_version = 'lego version 4.35.2 linux/amd64'
        self.assertEqual(self.run_main(), 2)

    def test_lego_4_state_is_refused(self):
        os.makedirs('.lego/accounts/server/me@example.com/keys')
        self.assertEqual(self.run_main(), 2)
        self.assertIn('lego migrate', self.output)
        self.assertEqual(self.issued, [])

    def test_bad_configuration_is_refused(self):
        for hosts in ([], 'a.example.com', ['a.example.com"; /system/reset'], ['../a']):
            with self.subTest(hosts=hosts):
                self.write_config(hosts)
                self.assertEqual(self.run_main(), 2)

    def test_router_errors_are_not_mistaken_for_values(self):
        self.routers[HOST].execute = lambda _: 'not enough permissions (9)\r\n'
        self.assertEqual(self.run_main(), 1)
        self.assertIn('not enough permissions', self.output)


if __name__ == '__main__':
    unittest.main()
