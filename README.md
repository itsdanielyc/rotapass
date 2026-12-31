<img src="assets/icon.svg" width="64" height="64" alt="">

# Post-quantum rotatable password verifiers (`rpv`)

Research and prototypes for rotating the secret key ("pepper") that protects
stored password hashes, **without the passwords, without the users, and
without exposing the hashes**, in a way meant to stay secure against quantum
computers.

> **Unaudited research cryptography.** Everything here was designed and
> reviewed by AI agents, not by independent human cryptographers. The
> lattice constructions are new, their security levels are estimates by
> analogy (not lattice-estimator runs), and the Python code makes no
> constant-time guarantees. Read [research/README.md](research/README.md)
> for what is and is not established before relying on any of it.

![Overview](research/figures/what-we-built.png)

## What is here

| Part | What it is | Status |
|---|---|---|
| **Login-oracle attack** (`rpv.attacks.login_oracle`) | Recovers the server key of lattice updatable encryption (LWEUE, Jiang 2020) used for password storage, from login yes/no answers only (~30,700 logins at full size) | Reproduced by independent checkers |
| **ModuleRCV** (`rpv.candidates.mrcv`) | Module-LWE verifier with exact-recomputation checks: 4.6 KB records, one 11.5 KB public token per rotation for all users, one-way key updates, keyed rekey without passwords | Prototype, reviewed; see limits in `research/03` |
| **rpv-keyholder** (`rpv.service`) | Language-neutral HTTP+JSON service wrapping Argon2id + ModuleRCV: register, verify, rotate → rekey → retire | Production-style engineering around unaudited crypto: [docs/keyholder.md](docs/keyholder.md), [docs/api.md](docs/api.md) |
| **EpochSlots** (`rpv.candidates.epoch_slots`) | Alternative built only from NIST primitives (ML-KEM-768, AES-GCM): 14 KB records, 8-byte rotation token, records expire after 12 rotations | Prototype, reviewed |
| **OnionPHE** (`rpv.hardening`) | Rate-limited password hardening with a post-quantum partially-oblivious PRF (half-gates garbled AES-256 + ML-KEM-1024 oblivious transfer); the rate limiter never sees the password hash | Prototype, reviewed; ~0.36 s and ~1.4 MB per evaluation |
| Baselines | HMAC pepper, AES pepper re-encrypted in an HSM, nested symmetric UE, plain LWEUE, the first RCV | For comparison and benchmarks |

The research write-ups are in [research/](research/): prior art, threat model,
the attack and candidates, and the oblivious hardening service.

## Quick start

Requires Python 3.14 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest -q                                   # full test suite (~2.5 min)
uv run python -m rpv.attacks.login_oracle --n 256  # the attack, quarter size (~5 s)
uv run python bench/run.py --help                  # benchmarks
```

Run the key-holder service locally (any language can then call it over HTTP):

```sh
export RPV_MASTER_KEY="$(uv run rpv-keyholder gen-master-key)"
export RPV_API_TOKEN="replace-with-at-least-32-random-characters"
export RPV_ADMIN_TOKEN="replace-with-a-different-32-plus-char-secret"
uv run rpv-keyholder init  --state ./state.bin
uv run rpv-keyholder serve --state ./state.bin --host 127.0.0.1 --port 8000
```

Then see [docs/api.md](docs/api.md) for curl, Node, PHP and Go examples, and
[docs/keyholder.md](docs/keyholder.md) for rotation, backups and what is and
is not protected. A `Dockerfile` and `docker-compose.yml` are included
(not built or tested in CI).

## Licence

MIT, see [LICENSE](LICENSE). The vendored Bristol Fashion AES-256 circuit in
`src/rpv/hardening/circuits/` is under its own BSD-2-clause licence (see the
README and License.txt there).
