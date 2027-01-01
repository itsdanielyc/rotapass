# Changelog

All notable changes are listed here. The project follows
[semantic versioning](https://semver.org/); before 1.0, a minor version may
change the stored record format.

## Unreleased

### Changed
- Docs: the README explains why rotapass exists and what happens when
  something goes wrong, and the README, API guide, operator guide and
  proofs page gain diagrams (`assets/*.svg`).
- Docs: apps must save a refreshed record with a compare-and-swap
  (`UPDATE ... WHERE id = ? AND record = <record sent>`), and the rekey
  pass must retry a write that a login got to first. Password changes
  save the same way, new users are verified once right after insert,
  and the rekey pass repeats until a pass changes nothing before
  retiring. An unconditional save delayed past rotate →
  rekey → retire could lock a user out.
- **Record format v2** (`rpv2.`): stored records are compressed from 6,204
  to 2,705 characters (4,617 to 1,993 record bytes — a 1,993-byte record
  inside a 2,025-byte envelope, 2,705 characters as stored). `rpv1.`
  records are no longer accepted. Rekey is reliable for records carried
  through at most 16 rotations since they were created, rekeyed or
  refreshed.
- ModuleRCV is about 20x faster for rotation and for logins with old
  records (checked FFT products and cached public token data); output is
  byte-identical to the previous implementation for the same randomness.
- Pure cryptography moved to `rotapass.crypto` (`hashing`, `scheme`,
  `mrcv`); the old `rotapass.hashing`, `rotapass.interface` and
  `rotapass.mrcv` import paths are gone.
- Python 3.10 or newer is supported (was 3.14 only).

### Added
- Read-only replicas (`uv run rotapass serve --replica`): any number of replica
  processes can share the primary's state file (no state lock, no
  writes). Each request stats the file and reloads it when the primary
  changed it, re-reading and hashing it at least once per
  `--replica-check-seconds` (default 1.0) so same-size changes whose
  stat does not move are still noticed; rotations and retires are
  picked up automatically;
  rotate/retire on a replica answer `409 {"error": "read-only replica"}`.
  A replica that cannot reload (corrupt file, wrong master key) or that
  would move epoch/floor backwards keeps its last good snapshot and
  reports `"state": "stale"` (with `"error"`) on `/v1/health`, which also
  gains a `"role"` field. See docs/keyholder.md, "Running more than one
  copy".
- Tamper-evident key-change log (`<state>.log`): every `init`, `rotate`
  and (effective) `retire` (HTTP or CLI) appends one HMAC-chained
  event recording the resulting epoch/floor and path — a no-op retire
  writes no line, and gap-filling for lost slots can append several
  lines for one operation — with the head recorded in the encrypted
  state file so truncation is detected. Torn final lines are repaired
  on the next append (with `gap` events for lost slots), and
  `change-master-key` verifies the old chain before re-MACing it,
  rewrites the whole log under the new key before replacing the state
  file (see docs/keyholder.md, "Master key", for the crash window),
  and keeps a `<state>.log.bak-<timestamp>` backup next to the state
  backup only when a log file exists. Read it with
  `uv run rotapass log [--verify]`, the one-line `log:` summary in
  `uv run rotapass status`, or admin-only `GET /v1/events`.
- `uv run rotapass change-master-key`: re-encrypts the state file under
  a new master key (backup kept under the old key); records are
  unaffected.
- `ROTAPASS_MASTER_KEY_COMMAND`: fetch the master key from a secret
  manager (Vault, AWS, Google, Azure, 1Password) at start-up. Only one
  master-key source may be set.
- Built-in login-attempt limits: per user (10 failed logins, one back per
  minute), optional per client (`client` field), `429` with
  `Retry-After`, and a lockout bypass only for clients the user has
  logged in from before. In memory, per process. See docs/keyholder.md.
- `/v1/apply` returns a `failed` list, like `/v1/rekey`.
- Unknown paths and wrong methods return JSON errors.
- Security level measured with the lattice estimator, rerun in CI
  (`scripts/lattice_estimate.py`).
- CI on Linux, macOS and Windows, oldest dependency versions, lint, types,
  and a Docker build with an end-to-end smoke test.
- `scripts/bench.py` (speed and size) and `scripts/noise_budget.py`
  (record-compression noise measurement).
- `SECURITY.md` and this changelog.

### Fixed
- A key rotation or retire landing mid-request could return a record made
  under the old key, locking that user out after the next retire. The
  service now redoes the work or answers `503` with `Retry-After`.
- A corrupt or inconsistent state file (invalid UTF-8, wrong types, huge
  numbers, deep nesting, tokens from another key chain) is refused with a
  one-line error instead of a traceback or, for foreign tokens, loading.

## 0.1.0

First release, split from the research repository
pq-rotatable-password-verifiers.
