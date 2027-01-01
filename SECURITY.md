# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
use **"Report a vulnerability"** on the repository's
[Security tab](https://github.com/itsdanielyc/rotapass/security/advisories/new).

Include what you found, how to reproduce it, and what an attacker gains.
You should get an acknowledgement within 7 days. Please allow up to 90 days
for a fix before publishing details; we will credit you in the advisory
unless you prefer otherwise.

In scope: the rotapass service and library in this repository, including
the ModuleRCV construction, the record and token formats, the state-file
encryption, authentication, limits, and the Docker image. Out of scope:
attacks that need the master key or admin token (those are documented
as the trust boundary in [docs/keyholder.md](docs/keyholder.md)), and
denial of service by volume alone.

## Supported versions

rotapass is pre-1.0. Only the latest release receives fixes; record
formats may change between minor versions until 1.0 (see
[CHANGELOG.md](CHANGELOG.md)).

## Status of the cryptography

ModuleRCV is a new construction. It was designed and reviewed by AI agents
and has **not** been reviewed by independent human cryptographers. Its
security level is measured with the standard lattice estimator (about 177
bits classical; see `scripts/lattice_estimate.py` and
[docs/keyholder.md](docs/keyholder.md)), and the Python code makes no
constant-time guarantees. Underneath, every record is an ordinary salted
Argon2id hash, so the fallback if the new layer fails is the usual Argon2id
protection. Independent review is welcome: reports of weaknesses in the
construction itself are in scope.
