# ros-tls

Gets Let's Encrypt certificates for RouterOS devices and installs them, from a Mac. It uses the `lego` client, and
Route53 to answer the DNS challenge, so the routers don't need to be reachable from the internet.

For each host, every run:

1. has `lego` request a certificate, or renew the one we hold if it is due;
2. compares it with the one the router serves over HTTPS, and stops there if they match;
3. otherwise imports it over SSH, switches `www-ssl` to it and checks that the router serves it and that it
   validates. If not, `www-ssl` is switched back. The previous certificate is deleted only after all of that, and only if ros-tls created it.

One host failing doesn't stop the others. The exit code is 0 if every host is fine, 1 if any failed and 2 if the run
could not start.

If a router's own [IP Cloud](https://manual.mikrotik.com/docs/authentication-authorization-accounting/certificates.md)
name will do instead of your own domain, RouterOS can get and renew that certificate by itself, without this script.

## Prerequisites

* RouterOS 7.22 or newer, with `www-ssl` enabled on port 443.
* Python 3.9 or newer.
* [lego](https://go-acme.github.io/lego/) 5 or newer: `brew install lego`.
* A Route53 hosted zone for your domain, and AWS credentials that `lego` can use. Limit them to the
  `_acme-challenge` TXT records with
  [lego's least-privilege policy](https://go-acme.github.io/lego/dns/route53/#least-privilege-policy-for-production-purposes).
* A RouterOS user with an SSH key. Its group needs at least the `ssh`, `ftp` (for SFTP), `read` and `write` policies.
* Each router's SSH host key in `~/.ssh/known_hosts`: connect once with `ssh` and check the key.

## Setting up

```bash
python3 -m venv venv
venv/bin/pip install -r requirements.txt
cp config.json.example config.json
```

Edit `config.json`, then check it. This logs in to every router, but changes nothing:

```bash
venv/bin/python ros-tls.py --dry-run
```

And run it:

```bash
venv/bin/python ros-tls.py
```

### Upgrading from lego 4

`lego` 5 stores its files differently. Back up `.lego`, then run this once, in this directory:

```bash
lego migrate
```

### AWS credentials

`lego` reads the usual AWS settings, such as `AWS_PROFILE`. To keep the secret key in the macOS Keychain rather than in a
file, store the credentials there as JSON:

```bash
security add-generic-password -a "$USER" -s ros-tls-aws -w
# At the prompt: {"Version": 1, "AccessKeyId": "AKIA...", "SecretAccessKey": "..."}
```

and add a profile to `~/.aws/config`:

```ini
[profile ros-tls]
region = us-east-1
credential_process = /usr/bin/security find-generic-password -s ros-tls-aws -w
```

## Running it every day

Run it daily, so that there is time to fix a failed renewal. `com.jsherz.ros-tls.plist.example` is a launchd agent that
does, and shows a notification if a run fails:

```bash
cp com.jsherz.ros-tls.plist.example ~/Library/LaunchAgents/com.jsherz.ros-tls.plist
# Edit the copy: replace /Users/me/ros-tls, and AWS_PROFILE if you named yours differently.
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.jsherz.ros-tls.plist
launchctl kickstart gui/$(id -u)/com.jsherz.ros-tls
```

The last command runs it straight away. The output goes to `ros-tls.log`.

* macOS may ask whether to allow access to the local network. Without it, an agent can't reach a router on your LAN,
  even if the same command works in Terminal.
* If the Mac is asleep at the set time, the job runs when it wakes.
* A run away from the routers' network fails, and says so. The next one catches up.

## Files

`.lego/` holds the account key, the certificates and their private keys. Keep it private. It is safe to lose: the next
run requests new certificates, though Let's Encrypt allows only 5 a week for the same name.

## Tests

```bash
venv/bin/python -m unittest
```

They use fakes for `lego`, SSH and HTTPS, and never touch the network.
