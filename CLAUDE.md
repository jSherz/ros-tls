# ros-tls

A Python 3 script, run from a Mac laptop, that renews Let's Encrypt certificates for RouterOS devices (7.22 or newer). For
each configured host it runs `lego` 5 (DNS challenge through Route53), which renews only when due, then compares the
certificate it holds with the one the router serves, and installs it over SSH if they differ.

## Where things are

- `ros-tls.py`: the whole program. `main()` is the entry point; `check_host()` is what happens for each host.
- `test_ros_tls.py`: the tests, with a fake router that answers the commands the script sends.
- `config.json.example`: the settings the script reads from `config.json`.
- `com.jsherz.ros-tls.plist.example`: a launchd agent that runs it daily.
- `requirements.txt`: pinned top-level Python packages only.
- `.github/workflows/test.yml`: CI, which runs the tests on macOS, and on Linux with Python 3.9.
- `.github/dependabot.yml`: opens monthly pull requests updating `requirements.txt` and the actions CI uses.
- `README.md`: prerequisites and how to run it.
- Not committed (see `.gitignore`): `config.json`, `.lego/` (certificates and private keys), `ros-tls.log`, `venv/`.

## Rules for changing it

- RouterOS reports errors as ordinary output. After a command that changes something, ask the router whether it worked.
- Never delete the certificate in use before the router is seen serving the new one.
- Keep it working on Python 3.9, the version in Apple's command line tools.

## Before opening a pull request

These must pass, from the repository root:

```bash
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/pip check
venv/bin/python -m unittest
venv/bin/python -m json.tool config.json.example
```

The first command needs `ensurepip` (on Debian, the `python3-venv` package).

CI runs the same checks on every pull request, and lints the launchd agent on macOS. Its router is fake, so say in the
pull request what you checked by hand.

## Never connect to a real router

Don't run `ros-tls.py` with a real `config.json`, not even with `--dry-run`, which still logs in to every router. Without
it, a run can request certificates and replace the one on the device. To exercise a function, use fakes for the SSH
client, `lego` and the network, as the tests do.
