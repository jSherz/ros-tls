# ros-tls

A Python 3 script that renews Let's Encrypt certificates for RouterOS devices. For each configured host it checks the
HTTPS certificate; if that is invalid or expires within 15 days, it runs `lego` (DNS challenge through Route53), then
uploads and installs the new certificate over SSH.

## Where things are

- `ros-tls.py`: the whole program. `check_hosts()` is the entry point, called at the bottom of the file.
- `config.json.example`: the settings the script reads from `config.json`.
- `requirements.txt`: pinned top-level Python packages only.
- `README.md`: prerequisites and how to run it.
- Not committed (see `.gitignore`): `config.json`, `.lego/` (certificates and private keys), `ssh.log`, `venv/`.

## Before opening a pull request

These must pass, from the repository root:

```bash
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/pip check
venv/bin/python -c "import ast; ast.parse(open('ros-tls.py').read())"
venv/bin/python -c "import OpenSSL, colorama, paramiko, requests"
venv/bin/python -m json.tool config.json.example
```

The first command needs `ensurepip` (on Debian, the `python3-venv` package).

There are no automated tests, and no CI: say in the pull request what you checked by hand.

## Never connect to a real router

Don't run or import `ros-tls.py` with a real `config.json`: there is no main guard or dry-run mode, so either one
contacts every configured host, and can request certificates and replace the one on the device. To exercise a function,
use fakes for the SSH client, `lego` and the network.
