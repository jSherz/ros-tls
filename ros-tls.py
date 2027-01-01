#!/usr/bin/env python3
"""Renew Let's Encrypt certificates and install them on RouterOS devices.

For each host, lego renews the certificate if it is due. The certificate we hold is then compared with the one the
router serves, and installed if they differ, so an install that failed is retried without requesting another one.
"""
import argparse
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

import certifi
import paramiko
from cryptography import x509

__VERSION__ = '1.0.0'

NETWORK_TIMEOUT = 20  # seconds
LEGO_TIMEOUT = 15 * 60  # seconds: DNS changes can be slow to propagate
SERVE_ATTEMPTS = 10
SERVE_DELAY = 2  # seconds between attempts

MINIMUM_ROUTEROS = (7, 22)
MINIMUM_LEGO = 5

LEGO_PATH = '.lego'
HOST_PATTERN = re.compile(r'[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?')
PEM_CERTIFICATE = re.compile(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', re.DOTALL)

# Put before every value we ask a router for, to tell it apart from an error message.
MARKER = 'ros-tls-value:'


class RosTlsError(Exception):
    """Something that stops one host (or, before any host is checked, the run)."""


def log(message):
    print(message, flush=True)


#
# Configuration
#


def read_config(path):
    try:
        with open(path) as f:
            config = json.load(f)
    except OSError as e:
        raise RosTlsError('could not read %s (see config.json.example): %s' % (path, e))
    except ValueError as e:
        raise RosTlsError('%s is not valid JSON: %s' % (path, e))

    for setting in ('hosts', 'adminEmail', 'sshUser', 'sshKeyPath'):
        if not isinstance(config, dict) or not config.get(setting):
            raise RosTlsError('%s has no "%s"' % (path, setting))

    if not isinstance(config['hosts'], list):
        raise RosTlsError('"hosts" must be a list')

    for host in config['hosts']:
        # Hosts end up in file names and RouterOS commands.
        if not isinstance(host, str) or not HOST_PATTERN.fullmatch(host):
            raise RosTlsError('"%s" is not a host name' % host)

    config['hosts'] = [host.lower() for host in config['hosts']]

    return config


#
# Certificates we hold
#


def find_lego():
    lego = shutil.which('lego')
    if lego is None:
        raise RosTlsError('lego command not found - is it installed?')

    result = subprocess.run([lego, '--version'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, timeout=NETWORK_TIMEOUT)
    version = re.search(r'version v?(\d+)\.', result.stdout)
    if version is None or int(version.group(1)) < MINIMUM_LEGO:
        raise RosTlsError('lego %d or newer is required, found: %s' % (MINIMUM_LEGO, result.stdout.strip()))

    return lego


def check_lego_state():
    """lego 4 kept account keys in a "keys" directory, which lego 5 doesn't read."""
    accounts = os.path.join(LEGO_PATH, 'accounts')
    for _, directories, _ in os.walk(accounts):
        if 'keys' in directories:
            raise RosTlsError('%s was written by lego 4 - back it up, then run "lego migrate"' % LEGO_PATH)


def renew_certificate(host, lego, email):
    """Have lego request a certificate if we have none, or renew it if it is due."""
    # The local DNS server may answer for the hosts' domain itself and never see the challenge record, so lego only
    # looks for it on the domain's authoritative servers.
    command = [lego, 'run', '--path', LEGO_PATH, '--domains', host, '--email', email, '--accept-tos', '--dns',
               'route53', '--dns.propagation.disable-rns', '--no-random-sleep']

    held = load_certificate(host)
    if held is not None and held.has_expired():
        # With ARI, lego names the certificate being replaced, and Let's Encrypt refuses the order if it has since
        # forgotten that certificate. An expired one is due anyway, so there is nothing to ask ARI.
        command.append('--ari-disable')

    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, timeout=LEGO_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RosTlsError('lego did not finish within %d minutes' % (LEGO_TIMEOUT // 60))

    if result.returncode != 0:
        raise RosTlsError('lego failed (exit code %d)' % result.returncode)


def fingerprint(der):
    return hashlib.sha256(der).hexdigest()


class Certificate:
    """A certificate, its private key and its chain, as lego stores them."""

    def __init__(self, host, certificate_pem, key_pem):
        certificates = PEM_CERTIFICATE.findall(certificate_pem)
        if not certificates:
            raise RosTlsError('the certificate lego stored for %s is not in PEM format' % host)

        self.leaf = certificates[0]
        self.chain = certificates[1:]
        self.key = key_pem
        self.fingerprint = fingerprint(ssl.PEM_cert_to_DER_cert(self.leaf))
        self.name = 'ros-tls-%s-%s-%s' % (host, datetime.date.today().strftime('%Y%m%d'), self.fingerprint[:8])

    def has_expired(self):
        try:
            expires = x509.load_pem_x509_certificate(self.leaf.encode('ascii')).not_valid_after_utc
        except ValueError:
            return False  # not readable: leave it to lego
        return expires <= datetime.datetime.now(datetime.timezone.utc)


def load_certificate(host):
    """The certificate we hold for a host, or None."""
    base = os.path.join(LEGO_PATH, 'certificates', host)
    try:
        with open(base + '.crt') as certificate, open(base + '.key') as key:
            return Certificate(host, certificate.read(), key.read())
    except FileNotFoundError:
        return None


#
# The certificate a router serves
#


def served_fingerprint(host):
    """The fingerprint of the certificate a host serves, valid or not, or None if it serves none."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, 443), timeout=NETWORK_TIMEOUT) as connection:
            with context.wrap_socket(connection, server_hostname=host) as tls:
                return fingerprint(tls.getpeercert(binary_form=True))
    except OSError as e:
        log('--> No certificate served: %s' % e)
        return None


def validate_served(host):
    """Connect as a browser would. Raises if the certificate isn't trusted; returns when it expires."""
    context = ssl.create_default_context(cafile=certifi.where())

    try:
        with socket.create_connection((host, 443), timeout=NETWORK_TIMEOUT) as connection:
            with context.wrap_socket(connection, server_hostname=host) as tls:
                return tls.getpeercert()['notAfter']
    except OSError as e:
        raise RosTlsError('the router serves our certificate, but it does not validate: %s' % e)


def wait_until_served(host, expected):
    for attempt in range(SERVE_ATTEMPTS):
        if attempt:
            time.sleep(SERVE_DELAY)
        if served_fingerprint(host) == expected:
            return True

    return False


#
# RouterOS
#


def quote(value):
    """Quote a string for the RouterOS command line."""
    return '"%s"' % re.sub(r'(["\\$])', r'\\\1', value)


class Router:
    """A router's command line.

    RouterOS reports errors as ordinary output, so nothing here trusts a command that changes something: ask the router
    afterwards whether it worked.
    """

    def __init__(self, host, user, key_path):
        self.client = paramiko.SSHClient()
        self.client.load_system_host_keys()
        try:
            self.client.connect(host, username=user, key_filename=os.path.expanduser(key_path), allow_agent=False,
                                look_for_keys=False, timeout=NETWORK_TIMEOUT, banner_timeout=NETWORK_TIMEOUT,
                                auth_timeout=NETWORK_TIMEOUT)
        except BaseException:
            self.client.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.close()

    def run(self, command):
        _, stdout, stderr = self.client.exec_command(command, timeout=NETWORK_TIMEOUT)
        output = stdout.read() + stderr.read()
        return output.decode('utf-8', 'replace').strip()

    def change(self, command):
        output = self.run(command)
        if output:
            log(output)

    def values(self, expression, loop=''):
        """Evaluate an expression, once or for each item of a loop, and return the results."""
        put = ':put ("%s" . %s)' % (MARKER, expression)
        output = self.run('%s do={%s}' % (loop, put) if loop else put)
        lines = [line.strip() for line in output.splitlines() if line.strip()]

        if any(not line.startswith(MARKER) for line in lines):
            raise RosTlsError('unexpected answer from the router: %s' % output)

        return [line[len(MARKER):] for line in lines]

    def check_version(self):
        version = ''.join(self.values('[/system/resource/get version]'))
        number = re.match(r'(\d+)\.(\d+)', version)
        if number is None or tuple(int(part) for part in number.groups()) < MINIMUM_ROUTEROS:
            raise RosTlsError('RouterOS %d.%d or newer is required, found "%s"' % (MINIMUM_ROUTEROS + (version,)))

    def https_certificate(self):
        """The name of the certificate www-ssl uses, or "none"."""
        # Established connections are listed as dynamic entries with the same name.
        names = self.values('[/ip/service/get $s certificate]',
                            ':foreach s in=[/ip/service/find where name="www-ssl" and !dynamic]')
        if len(names) != 1:
            raise RosTlsError('expected one www-ssl service, found %d' % len(names))

        # An ID such as *1 is left behind when the certificate in use has been deleted.
        return 'none' if not names[0] or names[0].startswith('*') else names[0]

    def set_https_certificate(self, name):
        self.change('/ip/service/set [find where name="www-ssl" and !dynamic] certificate=%s' % quote(name))
        current = self.https_certificate()
        if current != name:
            raise RosTlsError('www-ssl still uses the certificate "%s"' % current)

    def find_certificate(self, wanted):
        """The name of the certificate with this fingerprint, or None."""
        names = self.values('[/certificate/get $c name]',
                            ':foreach c in=[/certificate/find where fingerprint=%s]' % quote(wanted))
        return names[0] if names else None

    def has_key(self, name):
        return self.values('[/certificate/get $c private-key]',
                           ':foreach c in=[/certificate/find where name=%s]' % quote(name)) == ['true']

    def import_pem(self, name, pem, options=''):
        """Upload a PEM file and import it, leaving no copy behind."""
        with self.client.open_sftp() as sftp:
            sftp.get_channel().settimeout(NETWORK_TIMEOUT)
            try:
                sftp.putfo(io.BytesIO(pem.encode('ascii')), name, confirm=False)
                self.change('/certificate/import file-name=%s passphrase="" %s' % (quote(name), options))
            finally:
                # A successful import deletes the file itself.
                try:
                    sftp.remove(name)
                except FileNotFoundError:
                    pass
                except (OSError, EOFError, paramiko.SSHException) as e:
                    log('--> Check that the file %s is gone from the router: %s' % (name, e))

    def add_certificate(self, certificate):
        """Import a certificate, its chain and its key, unless they are there already. Returns its name."""
        for pem in certificate.chain:
            chain_fingerprint = fingerprint(ssl.PEM_cert_to_DER_cert(pem))
            if self.find_certificate(chain_fingerprint) is None:
                chain_name = 'ros-tls-chain-' + chain_fingerprint[:8]
                self.import_pem(chain_name + '.crt', pem, 'name=' + quote(chain_name))
                if self.find_certificate(chain_fingerprint) is None:
                    raise RosTlsError('the router did not import the intermediate certificate')

        name = self.find_certificate(certificate.fingerprint)
        if name is None:
            self.import_pem(certificate.name + '.crt', certificate.leaf, 'trusted=no name=' + quote(certificate.name))
            name = self.find_certificate(certificate.fingerprint)
            if name is None:
                raise RosTlsError('the router did not import the certificate')

        if not self.has_key(name):
            self.import_pem(certificate.name + '.key', certificate.key)
            if not self.has_key(name):
                raise RosTlsError('the router did not import the private key')

        return name

    def remove_certificate(self, name):
        self.change('/certificate/remove [find where name=%s]' % quote(name))
        if self.values('[/certificate/get $c name]',
                       ':foreach c in=[/certificate/find where name=%s]' % quote(name)):
            # Later runs won't come back to it: by then the router serves the certificate we hold.
            raise RosTlsError('the new certificate is installed, but the router did not delete the previous one: '
                              'remove "%s" by hand' % name)


def is_ours(name, host):
    """Whether this script, or its earlier version, imported a certificate for this host."""
    return re.fullmatch(r'ros-tls-%s-\d{8}-[0-9a-f]{8}|%s\.crt_\d+' % (re.escape(host), re.escape(host)),
                        name) is not None


def install_certificate(host, certificate, router):
    """Switch a router to a certificate, and back again unless the router then serves it and it validates."""
    router.check_version()
    previous = router.https_certificate()

    log('--> Importing certificate')
    name = router.add_certificate(certificate)

    log('--> Switching www-ssl from "%s" to "%s"' % (previous, name))
    try:
        router.set_https_certificate(name)
        if not wait_until_served(host, certificate.fingerprint):
            raise RosTlsError('the router does not serve the new certificate (is www-ssl enabled, on port 443?)')
        validate_served(host)
    except Exception as e:
        if previous == name:
            raise
        try:
            router.set_https_certificate(previous)
        except Exception as rollback_error:
            raise RosTlsError('%s; switching back to "%s" failed too: %s' % (e, previous, rollback_error))
        raise RosTlsError('%s; switched back to "%s"' % (e, previous))

    log('--> New certificate installed')

    if previous in ('none', name):
        return
    if is_ours(previous, host):
        log('--> Deleting the previous certificate')
        router.remove_certificate(previous)
    else:
        log('--> Keeping the previous certificate "%s", which ros-tls did not create' % previous)


#
# Hosts
#


def check_host(host, config, lego):
    renewal_error = None
    try:
        renew_certificate(host, lego, config['adminEmail'])
    except RosTlsError as e:
        # The certificate we already hold may still need installing.
        renewal_error = e

    certificate = load_certificate(host)
    if certificate is None:
        raise renewal_error or RosTlsError('lego succeeded but stored no certificate')

    try:
        if served_fingerprint(host) != certificate.fingerprint:
            with Router(host, config['sshUser'], config['sshKeyPath']) as router:
                install_certificate(host, certificate, router)

        log('--> Serving our certificate, valid until %s' % validate_served(host))
    except Exception as e:
        if renewal_error is None:
            raise
        # Often only a consequence, such as the certificate we hold having expired.
        raise RosTlsError('%s; and then: %s' % (renewal_error, e))

    if renewal_error:
        raise renewal_error


def dry_run_host(host, config):
    """Say what a run would do. Logs in to the router, but only to read."""
    certificate = load_certificate(host)
    if certificate is None:
        log('--> We hold no certificate: would request one and install it')
    elif served_fingerprint(host) != certificate.fingerprint:
        log('--> The router does not serve the certificate we hold: would install it')
    else:
        log('--> Serving our certificate, valid until %s: would renew it if due' % validate_served(host))

    with Router(host, config['sshUser'], config['sshKeyPath']) as router:
        router.check_version()
        log('--> SSH works; www-ssl uses the certificate "%s"' % router.https_certificate())


def main(arguments=None):
    parser = argparse.ArgumentParser(description="Renew Let's Encrypt certificates for RouterOS devices.")
    parser.add_argument('--config', default='config.json', help='settings file (default: %(default)s)')
    parser.add_argument('--dry-run', action='store_true',
                        help='check every router and say what would happen, without changing anything')
    parser.add_argument('--version', action='version', version='ros-tls v' + __VERSION__)
    options = parser.parse_args(arguments)

    # lego's files and ours include private keys.
    os.umask(0o077)

    try:
        config = read_config(options.config)
        lego = find_lego()
        check_lego_state()
    except (RosTlsError, OSError, subprocess.SubprocessError) as e:
        log('ros-tls: %s' % e)
        return 2

    failures = {}
    for host in config['hosts']:
        log('-> %s' % host)
        try:
            if options.dry_run:
                dry_run_host(host, config)
            else:
                check_host(host, config, lego)
        except Exception as e:  # whatever went wrong, the other hosts still need checking
            failures[host] = '%s: %s' % (type(e).__name__, e) if not isinstance(e, RosTlsError) else str(e)
            log('--> FAILED: %s' % failures[host])

    log('%d of %d hosts OK' % (len(config['hosts']) - len(failures), len(config['hosts'])))
    for host, reason in failures.items():
        log('FAILED %s: %s' % (host, reason))

    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
