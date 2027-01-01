<img src="assets/icon.svg" width="64" height="64" alt="">

# rotapass

Post-quantum password verification with a **rotatable server key**.
`rotapass` is a small HTTP+JSON service that stores each password as an
Argon2id hash wrapped in a ModuleRCV record (a Module-LWE construction). You
can rotate the secret key behind all stored records **without the passwords,
without the users, and without exposing the hashes**, and a stolen old key
does not reveal the new one. Any language can call it over HTTP.

> **Unaudited cryptography.** ModuleRCV is a new construction, designed and
> reviewed by AI agents, not by independent human cryptographers. Its
> security level has been measured with the standard lattice estimator
> (full classical ≈177 bits for the record/token cases, ≈140 for Kyber512; see
> [docs/keyholder.md](docs/keyholder.md)), and the Python code makes no
> constant-time guarantees. Underneath the
> ModuleRCV layer every record is an ordinary Argon2id hash, so the fallback
> if the new layer fails is the usual salted Argon2id protection. Read
> [docs/keyholder.md](docs/keyholder.md) for what is and is not protected.

## Why we made it

Password databases leak through backups, SQL injection and lost laptops. A
leaked table of ordinary password hashes can be attacked offline, at GPU
speed, for as long as the attacker likes. The standard defence is a
*pepper*: a server secret mixed into every hash, so the stolen table is
useless without it. But a pepper is a key, and keys need changing after a
suspected leak, when staff leave, or on a schedule. Changing a pepper is
the hard part:

- **A plain pepper can't be changed without the passwords.** OWASP's advice
  is to force every user to reset.
- **Encrypting the hashes under a key and re-encrypting them** (the approach
  Dropbox described in 2016) works and is already post-quantum. But the
  service that re-encrypts sees every hash, and it must touch every record
  with the secret key. If you already run an HSM, this is a sound, proven
  choice.
- **Password-hardening services** (Pythia, Phoenix, PHE) rotate without the
  passwords and without seeing the hashes. They are built on elliptic
  curves, which a large quantum computer would break, and stolen data can be
  kept until then.
- **The lattice-based schemes meant to fix that** have no integrity check.
  Used for passwords, one of them (LWEUE) gives up its key from login
  yes/no answers alone: about 30,700 logins at full size, in the
  [research project](https://github.com/itsdanielyc/pq-rotatable-password-verifiers)
  this came from.

rotapass is our answer. It is post-quantum and rotates with **one public
update for every record**. No passwords are needed, no users are involved,
and whoever applies the update learns no password or key. Updates are one-way: an old
key plus the update does not give the new key. Logins recompute the record
exactly and compare bytes, so a tampered record can't be used to probe the
key. And because it is a small HTTP service, any app in any language can use
it without doing cryptography itself.

![How rotapass fits in: your database stores one opaque string per user, your app sends passwords to rotapass, and the secret key stays inside rotapass](assets/how-it-works.svg)

## What happens if something goes wrong

![What happens if something goes wrong: seven failures, what an attacker can do, and what you do](assets/what-if.svg)

The full threat model, including what is *not* protected, is in
[docs/keyholder.md](docs/keyholder.md#what-is-and-is-not-protected).

## What it gives you

- **Records:** a 1,993-byte record inside a 2,025-byte envelope, 2,705
  characters as stored, per user.
- **Rotation:** one 11.5 KB public update moves every record to the new key.
  The procedure is rotate → rekey all records → retire the old epochs, and none
  of it needs a password.
- **One-way updates:** the old key plus the update does not give the new key.
- **Login:** verification recomputes the expected record and compares bytes,
  so a tampered record reveals nothing.
- **API:** `register`, `verify`, `rotate`, `apply`, `rekey`, `retire`,
  `tokens`, `health`. There are separate app and admin bearer tokens, an
  encrypted state file, and size and concurrency limits.
- **Replicas:** one primary plus any number of read-only replicas (`uv run rotapass serve --replica`) can share one state file; replicas pick up rotations/retires automatically and refuse key changes with `409`.

- **Login throttling:** failed logins are limited per user by default
  (10 failures, then `429` with `Retry-After`, refilling one token per
  minute), and per client when your app passes a `client` id — without
  running Argon2 for refused attempts. A client that has previously
  logged the user in can still get in while the bucket is empty, but
  inventing new client ids cannot bypass the limit (see
  [docs/keyholder.md](docs/keyholder.md), "Login attempt limits"). Your
  app may still throttle further.

## Quick start

Requires Python 3.10 or newer and [uv](https://docs.astral.sh/uv/).

Commands are for a POSIX shell (Linux/macOS, or Git Bash/WSL on Windows).
After `uv sync` on the host, prefix host rotapass commands with `uv run`
(as below); bare `rotapass` is used only inside the Docker image.

```sh
uv sync
uv run pytest -q    # test suite
uv run ruff check src tests scripts && uv run mypy   # lint and types

# Placeholder tokens: replace both with distinct random secrets
# (at least 32 printable, non-space ASCII characters each).
export ROTAPASS_MASTER_KEY="$(uv run rotapass gen-master-key)"
export ROTAPASS_API_TOKEN="replace-with-at-least-32-random-characters"
export ROTAPASS_ADMIN_TOKEN="replace-with-a-different-32-plus-char-secret"
uv run rotapass init  --state ./state.bin
uv run rotapass serve --state ./state.bin --host 127.0.0.1 --port 8000
```

PowerShell equivalent of the block above:

```powershell
uv sync
uv run pytest -q    # test suite
uv run ruff check src tests scripts; if ($?) { uv run mypy }   # lint and types

# Placeholder tokens: replace both with distinct random secrets
# (at least 32 printable, non-space ASCII characters each).
$env:ROTAPASS_MASTER_KEY = uv run rotapass gen-master-key
$env:ROTAPASS_API_TOKEN = "replace-with-at-least-32-random-characters"
$env:ROTAPASS_ADMIN_TOKEN = "replace-with-a-different-32-plus-char-secret"
uv run rotapass init  --state ./state.bin
uv run rotapass serve --state ./state.bin --host 127.0.0.1 --port 8000
```

Then see [docs/api.md](docs/api.md) for curl, Node, PHP and Go examples, and
[docs/keyholder.md](docs/keyholder.md) for rotation, backups and the threat
model. A `Dockerfile` and `docker-compose.yml` are included; CI builds the image
and runs `scripts/smoke_test.py` against it.

**Back up the state file and the master key.** Losing either means every user
must reset their password. The master key can be swapped offline with `uv run rotapass change-master-key` and fetched from a secret manager via `ROTAPASS_MASTER_KEY_COMMAND` (see [docs/keyholder.md](docs/keyholder.md)).

## Where this came from

rotapass is the usable part of the research project
[pq-rotatable-password-verifiers](https://github.com/itsdanielyc/pq-rotatable-password-verifiers).
That repository holds the attack on lattice updatable encryption that
motivated it, the alternative schemes (including EpochSlots, built only from
NIST primitives), the post-quantum oblivious hardening service (OnionPHE), the
benchmarks and the write-ups. Stored records carry the format prefix `rpv2.`
from that project.

## Licence

MIT, see [LICENSE](LICENSE).
