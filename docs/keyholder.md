# rotapass: language-neutral password verification service

`rotapass` is a small HTTP+JSON service that performs all password
cryptography (Argon2id, then the ModuleRCV post-quantum rotatable
verifier) on behalf of an application written in any language. The
application never sees a password hash it can compute itself: it stores
**one opaque string per user** (the *record*, see `docs/api.md`) and
calls the service to register and to log in.

> **Plain statement:** ModuleRCV is unaudited research cryptography. The
> Argon2id around it is standard and well reviewed; the rotatable-verifier
> core is a research prototype and has **not** been audited or formally
> verified. Its parameters have been measured with the standard lattice
> estimator (see "Lattice-estimator security level" below); that measurement
> is not an audit. Do not deploy this for real user accounts without an
> independent security review. This document describes what the code does,
> not a security guarantee.

## How it fits together

- Your app calls `POST /v1/register {user, password}` and stores the
  returned `record` string in its database.
- At login it calls `POST /v1/verify {user, password, record}` (plus an
  optional `client` string identifying the end user's origin — see
  "Login attempt limits"). The
  service runs Argon2id with the salt and parameters stored in the
  envelope, then checks the result against the ModuleRCV record. On
  success it may also return a replacement `record` (after a key
  rotation, or if the configured Argon2 parameters changed) — store it
  in place of the old one.
- Rotating the key holder's secret does not invalidate stored records:
  `POST /v1/rotate` (admin token) issues a public token, and any record
  can be brought forward to the new epoch with `POST /v1/apply` (or
  recreated at the new epoch with `POST /v1/rekey`), or simply left
  alone and handled transparently at next login. See "Rotating keys"
  for the full rotate → rekey → retire sequence.

The user id is bound into the record. **Use a stable, never-reused user
id** (for example an immutable numeric account id). Do not use an email
address or username that can change or be recycled: the same person
under a different id will not verify.

## Setup

You need three secrets, all distinct:

| Secret | Where | Notes |
| --- | --- | --- |
| Master key | Exactly one of `ROTAPASS_MASTER_KEY` (base64, 32 bytes), `ROTAPASS_MASTER_KEY_FILE` (path to a file containing it, e.g. a Docker secret), or `ROTAPASS_MASTER_KEY_COMMAND` (a command that prints it; see "Master key" below) | Encrypts the key-holder state file. Generate with `uv run rotapass gen-master-key`. |
| API token | `ROTAPASS_API_TOKEN` (≥ 32 characters) | For register/verify/apply/rekey/tokens. Held by your app server. |
| Admin token | `ROTAPASS_ADMIN_TOKEN` (≥ 32 characters, different from the API token) | For rotate, retire and `GET /v1/events` only. Keep it offline / in a secrets manager; the API token cannot rotate, retire or read events. |

Host commands below use `uv run rotapass …` (after `uv sync`; bare
`rotapass` is used only inside the Docker image).

```sh
# Placeholder tokens: replace both with distinct random secrets
# (at least 32 printable, non-space ASCII characters each).
export ROTAPASS_MASTER_KEY="$(uv run rotapass gen-master-key)"
export ROTAPASS_API_TOKEN="replace-with-at-least-32-random-characters"
export ROTAPASS_ADMIN_TOKEN="replace-with-a-different-32-plus-char-secret"

uv run rotapass init --state /var/lib/rotapass/state.bin
uv run rotapass serve --state /var/lib/rotapass/state.bin --host 127.0.0.1 --port 8000
```

`serve` refuses to start if a token is missing or shorter than 32
characters, contains whitespace or non-printable/non-ASCII characters,
if the two tokens are equal, if the master key is missing, or if the
state file cannot be decrypted with it (wrong master key or corrupt
file). Before `serve`, check state with `uv run rotapass status --state …`
(it prints four lines: epoch, token count, `min_creation_epoch`, and a
`log:` summary). Only one
primary process may write a state file at a time: `serve` and the offline
`init`/`rotate`/`retire`/`change-master-key` commands hold an interprocess lock
(`<state>.lock`) and a second holder refuses to start. The exception is
read-only replicas (`serve --replica`), which take no lock and never
write — see "Running more than one copy" below.

The service speaks plain HTTP. Run it on loopback or a private network,
or behind a TLS-terminating proxy you control — the bearer tokens (and
passwords in transit between your app and the service) are only as
confidential as that channel.

### Docker

```sh
# Placeholder tokens: replace both with distinct random secrets
# (at least 32 printable, non-space ASCII characters each).
export ROTAPASS_API_TOKEN="replace-with-at-least-32-random-characters"
export ROTAPASS_ADMIN_TOKEN="replace-with-a-different-32-plus-char-secret"
# Put the master key (generate on the host with
# `uv run rotapass gen-master-key`) in ./rotapass_master_key.txt
# and keep that file out of version control.
docker compose run --rm keyholder rotapass init --state /data/state.bin
docker compose up --build
```

(Bare `rotapass` in the `docker compose run` line is right — it runs
inside the image, where the command is on `PATH`; on the host use
`uv run rotapass …`.)

The image runs as a non-root user, keeps state in the `keyholder-state`
volume at `/data/state.bin`, and takes the master key from
`ROTAPASS_MASTER_KEY_FILE=/run/secrets/rotapass_master_key` (a bind-mounted secret
file) plus `ROTAPASS_API_TOKEN` / `ROTAPASS_ADMIN_TOKEN` from the environment. The
compose example binds port 8000 to host loopback only; put a TLS proxy
in front if it must be reachable from elsewhere. **Initialize the
state file once** — the `docker compose run … rotapass init` step
above, against the same volume and master-key secret, before
`docker compose up` and before first use. The service refuses to
start against a missing state file rather than inventing one.

## Login attempt limits

![Login attempt limits: each user has 10 tries that refill one a minute; a device that logged the user in before can still get in after an attacker empties the bucket](../assets/login-limits.svg)

Online password guessing through `/v1/verify` is throttled by default:

- **Per user:** each verify attempt reserves one token from the user's
  bucket up front — capacity 10 by default, refilling one token per
  60 s — so concurrent attempts cannot all pass against the same
  tokens. A failed verify (`200 {"ok": false}`, including unknown users
  submitted with `record: null`) keeps the token spent; a successful
  verify refills the bucket to full minus the tokens held by attempts
  still in flight (those attempts settle normally afterwards, so their
  failures are not forgiven by the success); a request that ends without
  an answer (e.g. `503`) refunds the reserved token. When the bucket is
  empty, verify answers `429 {"error": "too many attempts"}` with
  `Retry-After` set to the seconds until the next token (rounded up),
  without running Argon2 or touching the record.
- **Per client (optional):** if your app passes a `client` string
  (1–64 UTF-8 bytes; the end user's IP or a device id — rotapass's TCP
  peer is your app server, so it cannot see the end user itself), each
  verify and register attempt spends one token from that client's
  bucket — capacity 100 by default, refilling one per second. An empty
  client bucket gets the same `429`. A request that ends without an
  answer refunds its client token too. No `client` field means no
  per-client limit.

**Lockout trade-off, plainly:** the per-user bucket alone would let an
attacker who sprays guesses at one account lock the real user out. So
when the user bucket is empty, an attempt is still let through to
Argon2 if it carries a `client` whose own bucket is not empty *and*
that (user, client) pair is trusted: it has had a successful login
before, in this process's memory, and no failure since that success (a
failure from a trusted pair removes its trust until its next success).
The bypass is single-flight: using it marks the pair in flight, so a
concurrent attempt from the same pair gets `429` instead of a second
bypass (a success restores the trust, a failure removes it, a refund —
no answer — restores it). A bypass spends the pair's trust, never a
token from the user's bucket. An attacker therefore **cannot bypass the
per-user limit** by inventing
fresh client strings — a client that has never succeeded for the
account gets `429` like any other attempt, so the limit means what it
says. The exact bound on wrong guesses while the bucket is empty is one
per trusted client, and each such guess removes that client's trust
until the real user logs in from it again: so within one refill budget
an attacker gets at most *F* wrong guesses plus one per client the user
has logged in from (and only if the attacker can present those exact
client strings, e.g. from behind the same NAT address). The user whose
account is being attacked can still log in from a
client they have logged in from before (and their success refills the
bucket); from a new client they must wait for the bucket to refill
(`429` — show a "wait and try again" message). Trust is remembered
only in memory: it is lost on restart and when its bounded-LRU entry
is evicted.

Limits are **in memory, per process**: they reset on restart, and with
several instances behind a load balancer the effective limit is
multiplied by the number of instances (a shared backend can come
later). Buckets are keyed by HMAC-SHA256 under a random per-process
key (raw user ids and client strings are not kept) in bounded tables
of 100,000 entries each per table (user, client, and (user, client)
pairs). Full buckets are dropped lazily — when next touched or
evicted — rather than by a background sweep, so a bucket that has
refilled to full may keep its entry until then; entries otherwise
exist only while tokens are spent or attempts are in flight. So
spraying attempts that end in a refund (e.g. `503`) creates no
lasting entries.
Past the bound, eviction scans the 16 oldest entries and evicts the
least spent bucket (the most tokens left, after refill). Pairs evict
untrusted before trusted among the 16 oldest pairs with no attempt in
flight; a pair with an attempt in flight is never evicted, so the pair
table can exceed 100,000 only by the number of pairs with an attempt in
flight (the user and client tables never exceed their bound). The remaining bound, honestly: eviction is
not impossible, just made expensive. To force out a victim bucket that
has spent *k* tokens, an attacker must fill the table with entries at
least as spent (no more tokens left than the victim's) — at the
defaults, roughly 100,000 invented users each failing *k* verifies
(about 1,000,000 Argon2 verifies to evict a fully spent bucket with
*k* = 10, gaining one fresh bucket of 10 guesses), while the sprayed
entries also refill toward full and become the preferred evictions.
That is about 100,000 failed verifies per extra guess, rather than a
cheap reset. Trusted pairs are cheaper to push out: at the defaults,
about 100,000 *successful* logins for other (user, client) pairs evict a
trusted pair, which only removes the real user's bypass (they then wait
like a new client); it gives the attacker no extra guesses.

Configure with `serve` flags or env vars (flag wins): `--login-failures`
/ `ROTAPASS_LOGIN_FAILURES` (default 10; 0 disables the per-user limit),
`--login-refill-seconds` / `ROTAPASS_LOGIN_REFILL_SECONDS` (default 60),
`--client-attempts` / `ROTAPASS_CLIENT_ATTEMPTS` (default 100; 0
disables), `--client-refill-seconds` / `ROTAPASS_CLIENT_REFILL_SECONDS`
(default 1). Capacities must be non-negative integers and refill
periods positive; invalid values refuse to start.

## Master key

The master key encrypts the state file. Set **exactly one** source: setting
more than one of `ROTAPASS_MASTER_KEY`, `ROTAPASS_MASTER_KEY_FILE`, or
`ROTAPASS_MASTER_KEY_COMMAND` is refused at start-up. Empty or
whitespace-only values for these variables count as unset. The key
text itself may be standard or URL-safe base64, with or without
padding, and whitespace in it is ignored.

To fetch the key from a secret manager instead of a file or environment
variable, set `ROTAPASS_MASTER_KEY_COMMAND` to a command that prints the
base64 key to stdout. The command is split POSIX-style and run **without a
shell**, with a 30-second timeout and stdin closed; its stderr goes to
rotapass's stderr, and its stdout, stripped of surrounding whitespace, must
be the base64 key. Pick one (the secret itself must be the base64 32-byte
key, as from `uv run rotapass gen-master-key`):

```sh
# HashiCorp Vault:
export ROTAPASS_MASTER_KEY_COMMAND='vault kv get -field=key secret/rotapass'
# AWS Secrets Manager:
export ROTAPASS_MASTER_KEY_COMMAND='aws secretsmanager get-secret-value --secret-id rotapass-master-key --query SecretString --output text'
# Google Secret Manager:
export ROTAPASS_MASTER_KEY_COMMAND='gcloud secrets versions access latest --secret=rotapass-master-key'
# Azure Key Vault (replace NAME with your vault name):
export ROTAPASS_MASTER_KEY_COMMAND='az keyvault secret show --vault-name NAME --name rotapass-master-key --query value -o tsv'
# 1Password:
export ROTAPASS_MASTER_KEY_COMMAND='op read op://vault/rotapass/master-key'
```

On Windows the program is resolved by bare name against `PATH` with
`PATHEXT` honoured (so `gcloud` and `az` find their `.cmd` shims). Because
the value is split POSIX-style on every platform, a Windows path containing
backslashes or spaces must be double-quoted inside the variable — e.g.
`ROTAPASS_MASTER_KEY_COMMAND='"C:\Program Files\Vault\vault.exe" kv get
-field=key secret/rotapass'`. Unquoted, `C:\tools\vault.exe` becomes
`C:toolsvault.exe` and is not found.

One Windows-only restriction: batch files (`.bat`/`.cmd`) are launched
through `cmd.exe` even though no shell is requested, and `cmd.exe` parses
both the program path and the arguments. So for `.bat`/`.cmd` programs:
the resolved path may contain only letters, digits and combining marks
(any script), ASCII
spaces and `\ / : . _ - ~ @ # $ + ' [ ] { }`, plus `( ) , ; =` when the
path also contains a space (it is then quoted, as in
`C:\Program Files (x86)\...`); and an argument containing any of
`& | < > ^ % " !`, or any Unicode control, format, private-use,
unassigned or surrogate character (category `C*`) or separator
character (category `Z*`) other than the ASCII space and tab, is
refused. Commas,
semicolons and `=` in arguments are passed through, but `cmd.exe` treats
them as separators, so a batch file that reads `%1`, `%2` rather than
forwarding `%*` may see them split. Use the `.exe` when one is available;
`.exe` programs and POSIX programs are unaffected.

The command runs at start-up only (and once per offline command), so a
running server keeps the key it loaded in memory: putting a new value in
the secret manager does not affect a running server — restart it to pick
up a new key, and make sure the manager is reachable and authenticated
from the host at start-up or the server refuses to start.

Swapping the master key itself (after staff leave or a suspected leak) is
a separate, offline operation from epoch rotation below — it changes only
which key encrypts the state file, not epochs, secrets, tokens, or user
records, so no rekey pass is needed for it:

1. Stop the primary service (`change-master-key` takes the state lock and
   refuses to run while a primary `serve` holds it. Replicas take no
   lock, so they do not block the command — but they must be restarted
   with the new key afterwards, see step 4).
2. Configure the *current* key exactly as usual, plus the *new* key under
   the `ROTAPASS_NEW_` prefix — `ROTAPASS_NEW_MASTER_KEY`,
   `ROTAPASS_NEW_MASTER_KEY_FILE`, or `ROTAPASS_NEW_MASTER_KEY_COMMAND`
   (exactly one; the same rules as above, e.g. the new key fetched with a
   secret-manager command).
3. Run `uv run rotapass change-master-key --state /var/lib/rotapass/state.bin`.
   It refuses if the new key equals the current one, and first verifies
   the key-change log under the current key (refusing, with nothing
   changed, if it does not verify). It then writes a backup of the old
   state as `<state>.bak-<UTC timestamp>` and — only when a log file
   exists — a backup of the old log as
   `<state>.log.bak-<same timestamp>`, before replacing either. It
   then rewrites the whole log re-MACed under the new key (see
   "Key-change log") *before* replacing the state file, re-encrypts
   the state atomically under the new key with a fresh nonce, verifies
   the new file loads with the new key, and prints the backup path(s)
   — the log backup line only when a log backup was written — before
   exiting 0.
4. Start the service again with **only the new key** configured as its
   master-key source. Restart every replica with the new key right
   after the change (stop them for the change, or restart them
   immediately): a replica left on the old key keeps serving its old
   snapshot and reports `"state": "stale"` on `/v1/health` until it is
   restarted with the new key.
5. Keep the `.bak` file(s) until a restore test passes (copy them plus
   the old key to a spare host, start the service, and verify a known
   user), then delete them — the state backup is a full copy of the old
   state under the old key. If a crash leaves the pair mismatched
   (old-key state, new-key log — possible because the log is rewritten
   before the state file is replaced), restore the state `.bak` and,
   when a log backup was written, the log `.bak` together under the
   old key (see "Key-change log").

## Rotating keys

![Changing the key: rotate, then rekey every record until a pass changes nothing, then retire the old keys](../assets/rotation.svg)

Planned rotation (compromise response or routine hygiene) is three
steps, in this order:

1. **Rotate.** Call `POST /v1/rotate` with the admin token (or stop the
   service and run `uv run rotapass rotate --state …`). The new epoch's
   state is persisted atomically **before** the endpoint responds.
2. **Rekey every stored record.** Call `POST /v1/rekey` (API token, at
   most 1000 records per call) over the whole user table, in batches,
   and keep the `failed` indices: those records are returned unchanged
   and must be investigated (they are corrupt, from another key holder,
   or already retired). Write each rekeyed record back with the same
   compare-and-swap the login path uses (`UPDATE ... WHERE id = ? AND
   record = <the record you sent>`). If zero rows changed, a login
   saved a refreshed record meanwhile: re-read that user's record and
   rekey it again, until the write succeeds. A record that is simply
   overwritten, in either direction, can be left below the new floor
   and be locked out by step 3. **Then run the pass again over the
   whole table, and repeat until a pass changes nothing.** Rekeying a
   record that is already current returns it unchanged, so a repeat
   pass is cheap, and it catches password changes and registrations
   saved with a record minted before the rotate while the pass ran.
   New users whose insert lands after the last pass are covered by the
   app's post-insert verify (see "Client snippets" in `docs/api.md`),
   or pause registrations during the last pass and the retire. The
   passes must read current, committed rows, at the epoch you are about
   to retire to. Rekey brings each record forward with the
   public tokens and then recreates it, keylessly from the password's
   point of view, as a fresh record *created at the current epoch* —
   `/v1/apply` alone is not enough, because it leaves the creation
   epoch unchanged. Rekey also resets the accumulated update noise
   (subject to the 16-rotation age limit below).
3. **Retire the old creation epochs.** Only once a rekey pass has
   changed nothing — every record written back, no `failed` entries
   left unaccounted for — call
   `POST /v1/retire {"before_epoch": <new epoch>}` with the admin token
   (or run `uv run rotapass retire --state … --before-epoch <new epoch>`
   offline). Records created below that epoch are then rejected by
   `/v1/verify` and `/v1/rekey`. The floor can never decrease, and
   cannot exceed the current epoch.

**Rekey age limit: rekey at least every 16 rotations.** Stored records
are compressed, and each public `apply` adds a little decryption
noise (measured std about 192k after 16 applies, against a q/4 ≈
2.1M margin; estimated rekey/decryption failure at most 2^-64 per
record at 16 applies — see `scripts/noise_budget.py`). A passwordless
rekey decrypts, so it is only reliable for a record that has had at
most **16 applies since it was created or last rekeyed/refreshed**
(i.e. keep `current_epoch − creation_epoch ≤ 16` before rekeying).
The routine rotate → rekey → retire sequence above does this after
every rotation. Older records normally still verify and refresh at
login — verification recomputes the record byte-exactly and never
decrypts — but a passwordless rekey of one may fail (it is then
returned unchanged and listed in `failed`); those users need a login
refresh or a password reset instead.

**Why rekey + retire make one rotation enough after a key theft.**
Anyone holding a retired epoch-`c` secret plus the public tokens could
otherwise keep attacking and forging records created at epoch `<= c`
offline, forever. After the three steps, that stolen secret is useless
against the current database: it can neither recreate records created
at the new epoch (updates are one-way — the old secret and the tokens
do not yield the new secret) nor forge old-epoch records (every
creation epoch the stolen key could claim is retired and rejected).

**Caveat:** rekey cannot tell a forged record — made with the stolen
secret and planted in the database *before* the rekey pass — from a
genuine one, and will bring it forward to the new epoch like any other
record. After a key theft, also compare the user table against a
backup from before the exposure, or force password resets for rows
changed during the exposure, before trusting the rekeyed database.

**Lockout warning:** retiring *before* the rekey pass has finished
locks out every user whose record has not been rekeyed yet — their
logins fail until their record is re-created (e.g. by a password reset
through `/v1/register`). That is why retire is a separate, explicit
step rather than something rotation does automatically: finish step 2
first, then retire.

Registration and verification are safe to run concurrently with
rotation: each request works on one immutable snapshot of the key
(epoch, tokens, retirement floor and secret together). Old tokens stay
in the state file — they are still needed to bring records forward and
to re-derive older secrets during verification/rekey.

## Running more than one copy

![One primary reads and writes the shared state file; read-only replicas pick up key changes within a second and refuse rotate and retire](../assets/replicas.svg)

Run one primary `serve` (exactly as above: it holds the state lock and
is the only writer) plus any number of replicas,
`serve --replica --state …`, all sharing the same state file (for
example on a shared volume), for capacity or availability. A replica
needs the same master key as the primary, takes **no** state lock, and
never writes the state file or the key-change log. It answers
register, verify, apply, rekey, tokens, health and events;
`POST /v1/rotate` and `POST /v1/retire` on a replica answer
`409 {"error": "read-only replica"}` (after authentication, so an
unauthenticated caller still gets `401`). The offline
`rotate`/`retire`/`change-master-key` commands still take the lock, so
they refuse while the primary runs but are allowed while only replicas
run; replicas pick up their result just like a primary's.

Before each request a replica stats the state file (mtime, size, inode
where available — one stat, the fast path). When that stat differs
from the last read it hashed, it reads the file once, hashes those
bytes (SHA-256) and decrypts *the same bytes*, then swaps in the new
snapshot and log head if they validate. Because a stat tuple alone can
miss a change — a same-size retire on a filesystem with coarse mtime
resolution, a reused/zero inode, an mtime-preserving copy — the replica
also re-reads and re-hashes the file at least once every
`--replica-check-seconds` (default 1.0, minimum 0.1). Because the
primary replaces the file atomically, a replica sees either the
complete old file or the complete new one, and the hash and stat it
stores are those of the one read it loaded from.

**The freshness bound, plainly:** a replica notices a change within
one request after the file's stat changes, and within
`--replica-check-seconds` in any case. On a network filesystem whose
client caches file contents (for example NFS without close-to-open
consistency), the bound is that cache's lifetime instead. A request
already in flight on a replica during a switch may return a record at
the old epoch — that record is still valid and will be refreshed at the
next login. So the runbook rule stands: after `rotate`, wait until
every replica's `/v1/health` shows the new epoch before the rekey pass,
and after `retire` confirm every replica's health shows the new floor
— do not rely on the check interval alone.

A replica never moves backwards. If a reload fails (corrupt file,
wrong master key, partial copy) or the file's epoch or floor is lower
than the one it is serving — the restored-old-backup mistake — it
keeps serving its last good snapshot and `/v1/health` stays `200` but
reports `"state": "stale"` with a short `"error"` reason (a healthy
replica reports `"state": "current"`; every process also reports its
`"role"`). Alert on `stale`, and take a stale replica out of rotation:
it keeps serving its last good snapshot, including accepting logins
the primary may already have retired. Load balancers get a `200`
either way and must decide what to do with a stale copy. One case is
expected:
`change-master-key` requires replicas to be restarted with the new
key — stop the replicas, or restart them with the new key right after
the change. A replica left on the old key cannot decrypt the new file,
so it keeps serving the old snapshot and reports `stale` until it is
restarted.

A replica trusts any file that decrypts under the master key and whose
epoch/floor are not lower than its own — including a same-epoch file
carrying a different secret — so the shared volume and the master key
remain the whole trust boundary.

Login-attempt limits are per process (see above), so with *N* copies
the effective limit is *N* times the configured one; use sticky
routing by user id at the load balancer if that matters.

## Key-change log

Every admin operation that changes key state is recorded in an
append-only log next to the state file, `<state>.log` (JSON Lines, one
event per line). `init` creates it; HTTP and offline `rotate`/`retire`
append their event line only after the state change they describe has
persisted, so the log never claims a change that did not happen — plus
a `gap` line for each missing sequence slot owed (see below), so
gap-filling can append several lines for one operation. (A no-op
`retire` — to the current floor — changes nothing and writes no line.)
`change-master-key` is the exception to "append": it rewrites the
whole log re-MACed under the new key *before* replacing the state
file, so a crash in between can leave old-key state with a new-key
log (see the recovery note under "Master key"). Each event has `seq`
(1, 2, …), `time` (UTC ISO-8601), `event`, the resulting `epoch` and
`min_creation_epoch`, the
path (`via`: `http` or `cli`), and `mac`. No secrets, tokens or user
data are ever written to it.

`mac` makes the log tamper-evident: it is the hex of HMAC-SHA256 under a
log key derived from the master key with HKDF-SHA256 (no salt,
`info=b"rotapass key-change log v1"`), over the canonical JSON of the
other fields (sorted keys, compact separators) followed by the previous
line's raw `mac` bytes (32 zero bytes for the first line). Editing,
deleting or reordering a line breaks the chain. Truncating the tail is
caught separately: the encrypted state file records the last
`seq`/`mac`, and verification compares the log head against it. State
files from before this log existed load as "no log yet"; their first
post-upgrade event is seq 1 (earlier history is not reconstructed).
Conversely, `init` refuses if a non-empty log already sits next to a
fresh state path, and the first mutating operation on a pre-log state
file refuses a non-empty log beside it (a stray log from elsewhere;
move it aside — it is never adopted).

**Rollback of the pair is not detectable locally.** Restoring an older
state file *and* its matching older log together (same master key)
yields a perfectly consistent chain and head — nothing on the host can
tell the history was rolled back. Detecting it needs the latest
`seq`/head recorded somewhere else: monitor `GET /v1/events` and keep
the latest `seq` and `mac` off-host, alerting if the `seq` ever goes
backwards or an already-seen `seq` comes back with a different `mac`.
(`uv run rotapass status` prints four lines — epoch, token count,
`min_creation_epoch`, and a `log:` line giving the event count and
whether the chain verifies — which catches a rollback to fewer
events but not a same-length rewrite.)

If appending fails after the state change persisted (e.g. a full disk),
the operation still succeeds and the failure is logged by the service;
the next successful append first writes a `gap` event for each missing
sequence slot, so the chain stays contiguous and the loss stays
visible. A `gap` records only that events were lost: its epoch/floor
are those of the state when the gap was written, not those of the
missing event(s), whose content is not reconstructed. A crash
mid-append can also tear the final line; the next append repairs it
first (truncating a fragment that is not a complete valid line back to
the last newline, or terminating a complete line that is only missing
its newline — "valid" here means well-formed; the mac is checked
afterwards by verification, so a forged tail is still reported), then
gap-fills as above. Until then, verification reports the torn line,
and `change-master-key` refuses; run any mutating operation (e.g.
`uv run rotapass rotate`) first, or truncate the file to its last
newline.

`change-master-key` first verifies the existing chain under the old
key (and its head against the state, allowing a cleanly truncated tail
to gap-fill) and refuses — changing nothing — if it does not verify,
so tampered history is never re-MACed into validity. It then writes
`<state>.bak-<timestamp>` and — only when a log file exists —
`<state>.log.bak-<same timestamp>`, before rewriting the whole log
re-MACed under the new master key (same content, plus any owed `gap`
lines and the `change-master-key` event) and then replacing the
state file: the log rewrite lands first. A *caught* failure restores
the state file (and the original log, if one was rewritten; a crash
does not restore either: see the recovery note under "Master key"),
and the command prints the backup path(s) — the log backup only when
one was written.

Read it with `uv run rotapass log --state …`, which prints a header
row first, then seq/time/event/epoch/floor/via per event line (plus a
warning line if the chain does not verify), or add `--verify` to
check the chain and head against the state file (exit 2 with a
one-line reason on failure).
`uv run rotapass status` prints four lines (epoch, token count,
`min_creation_epoch`, and one `log:` line — `log: N events, chain
OK`, or the failure). Both are read-only and can run while the
service is up. Over HTTP, `GET /v1/events?after=<seq>&limit=<n>`
(admin token)
returns the same events plus a `verified` flag — see `docs/api.md`.

## Backups — read this before deploying

- **Losing the state file *or* the master key means every user must
  reset their password.** There is no recovery: without the current
  secret, no stored record can be verified at any epoch. Treat the pair
  like a CA private key.
- Back up the state file and the master key **separately** (different
  storage, different access control). The state file alone is useless
  without the master key; together they are the whole key holder.
- Writes are atomic (temp file + fsync + rename), so a copy taken at any
  moment is either the complete old state or the complete new one.
  Still, prefer backups taken while rotation is not in flight, and
  **test restores**: copy state + log + master key to a spare host, run
  the service, and verify a known user. An untested backup is a hope,
  not a backup.
- **Restoring an older state file and its log together is not
  detectable locally** (see "Key-change log"): the chain and head agree
  again, so the rollback is invisible from the host alone. Record the
  latest log `seq`/head somewhere else — e.g. monitoring `GET
  /v1/events`, or periodic off-host copies of `uv run rotapass status`
  output — and alert if it ever goes backwards. The same goes for
  restoring a `change-master-key` pair: restore the state `.bak` and,
  when a log backup was written (the log backup is printed only
  then), the log `.bak` together, never just one of them.
- The state file contains the current secret in encrypted form plus all
  issued public tokens. Anyone who obtains both files gets the key
  holder, including every older epoch (see below).

## What is and is not protected

![What happens if something goes wrong: seven failures, what an attacker can do, and what you do](../assets/what-if.svg)

**Protected against a database-only leak.** The stored record is not a
password hash an attacker can grind offline: verifying a guess requires
the key holder's secret (ModuleRCV derives each record deterministically
from the secret, the user id and the Argon2id output). Someone with only
your database can see opaque strings, salts and Argon2 parameters, but
cannot test password guesses without the service — they would have to
submit guesses through `/v1/verify`, which is rate-limited by the
service itself (see "Login attempt limits") and which your app can
also monitor. Tampering with a stored record makes login fail rather than
succeed (exact-recomputation check).

**Key rotation limits one direction of damage.** Public rotation tokens
move records from an old key to a new one, but an old key plus the tokens
does not reveal the new key (that would require solving Module-LWE).
So an expired/leaked *old* key cannot expose records *created at the
new epoch* — but it stays sensitive for records created at or before
its own epoch (offline dictionary attacks and forgeries claiming that
creation epoch) until those records are rekeyed to the current epoch
and the old epochs retired (see "Rotating keys").

**Not protected:**

- **Compromise of the key holder itself** (state file + master key, or a
  running process/memory): the current secret plus the stored tokens
  reveals every older secret (the scheme's known backward leak), so all
  epochs are exposed. After a suspected compromise, rotate, rekey every
  stored record and retire the old epochs (see "Rotating keys") — that
  sequence is what limits the damage to one rotation. Records you
  cannot rekey (corrupt or missing) still need forced password resets,
  and assume passwords may already have been cracked offline while the
  old secret was live.
- **Compromise of your app server / API token:** the caller of the
  service can register and test passwords online. The API token is a
  single shared secret for all users — there is no per-user authority,
  and leaking it means anyone who reaches the service can try guesses.
  Protect it like a database credential. The service rate-limits login
  attempts by default (see "Login attempt limits"); your app may still
  add its own throttling and monitoring on top.
- **Passwords in transit and at rest in your app:** the service receives
  plaintext passwords from your app over HTTP on your private network,
  and your app necessarily handles them at login/registration. TLS (or
  loopback) between app and service is your responsibility.
- **Rollback:** if an attacker can restore an old copy of a user's
  record from a database backup, applying later public tokens makes it
  valid again for the old password. If you change a user's password,
  register a fresh record (new salt via `/v1/register`) rather than
  relying on rotation.
- **Weak passwords** remain guessable online through the verify
  endpoint, and Argon2 parameters chosen too cheaply (the `--argon2
  test` preset exists for tests only — never use it in production) would
  weaken the offline margin if the secret ever leaked.
- Availability, traffic analysis, and user enumeration by *your app's*
  behaviour are out of scope. (Only `{"ok": false}` answers carry the
  always-run-Argon2 timing promise: attempts that produce one always
  run Argon2id, including on cheap-envelope rejections, so Argon2
  dominates their timing — but envelope parameters and verification
  chain length are visible in timing by construction, and attempts
  refused with `429`, or answered `503` because the Argon2 concurrency
  limit is reached, return before Argon2 by design, so do not rely on
  timing indistinguishability beyond that.)

### Lattice-estimator security level (measured)

Measured with [malb/lattice-estimator](https://github.com/malb/lattice-estimator)
(pinned by digest/commit in `.github/workflows/lattice-estimate.yml`, which
reruns weekly; `scripts/lattice_estimate.py` reproduces it). Assumptions,
plainly: Module-LWE flattened to plain LWE (the standard treatment), `a`
modelled as uniform, classical rop cost model. "Rough" is the estimator's
rough model, "full" its default cost/shape models; cheapest attack shown.

| Case | Rough | Full |
| --- | --- | --- |
| Stored record, 1 record (m=256) | 278.6 (usvp) | 290.7 (bdd) |
| Records sharing a secret, m=1280 (≥ 5 records) | 152.4 (dual_hybrid) | 177.4 (dual_hybrid) |
| Rotation token given the old secret (m=3840) | 152.4 (dual_hybrid) | 177.4 (dual_hybrid) |
| k=4 sensitivity, not deployed (m=3072) | 114.9 (dual_hybrid) | 141.0 (dual_hybrid) |
| Kyber512 (reference) | 115.5 | 139.7 (dual_hybrid) |

All figures are log₂ classical rop. The binding cases are many records under
one secret and a token with the old secret known, both ≈177 bits full at the
sample counts above — above Kyber512's ≈140. (Rotated records carry much
larger error, σ≈3970 per rotation, and are harder still; they are not the
binding case.)

Quantum: core-SVP heuristic only (0.265·β): ≈137 bits vs ≈102.6 for
Kyber512. That is a derived heuristic, not estimator output.

Algebraic attacks (Arora-GB) are infinite at these finite sample counts;
they appear only in the unlimited-sample limit (≈2^89), which would need
≈2^45 samples — on the order of 10^11 records — and are not realistic here.

Still unaudited by humans: the estimator measures the flattened plain-LWE
problem, not ModuleRCV's construction, its determinism, or this
implementation.

## Configuration summary

- `ROTAPASS_MASTER_KEY` / `ROTAPASS_MASTER_KEY_FILE` / `ROTAPASS_MASTER_KEY_COMMAND` — master key, exactly one source (see "Master key" above; `ROTAPASS_NEW_MASTER_KEY*` are the same three with a `ROTAPASS_NEW_` prefix, for `change-master-key`).
- `ROTAPASS_API_TOKEN`, `ROTAPASS_ADMIN_TOKEN` — bearer tokens, ≥ 32 printable
  non-space ASCII characters, distinct.
- `serve --argon2 owasp|test` — Argon2id parameters for new/refreshed
  records (default `owasp`: m = 19 MiB, t = 2, p = 1). Changing this
  triggers a refresh (new salt + parameters) at next successful login.
- `serve --replica` — run as a read-only replica sharing the primary's
  state file: no state lock, rotate/retire refused with `409`, state
  reloaded whenever the primary changes it (see "Running more than one
  copy"). `--replica-check-seconds` (default 1.0, minimum 0.1) bounds
  how long a change whose stat tuple does not move can go unnoticed.
- Login attempt limits: `serve --login-failures N` /
  `ROTAPASS_LOGIN_FAILURES` (default 10; 0 disables),
  `--login-refill-seconds N` / `ROTAPASS_LOGIN_REFILL_SECONDS`
  (default 60), `--client-attempts N` / `ROTAPASS_CLIENT_ATTEMPTS`
  (default 100; 0 disables), `--client-refill-seconds N` /
  `ROTAPASS_CLIENT_REFILL_SECONDS` (default 1). See "Login attempt
  limits" above.
- Request limits: user 1–256 UTF-8 bytes, password 1–1024 UTF-8 bytes,
  body ≤ 1 MiB (≤ 8 MiB for `/v1/apply` and `/v1/rekey`, ≤ 1000 records
  per call, each entry a string of at most 64 KiB),
  at most 8 concurrent Argon2 computations (excess → `503` with
  `Retry-After`).
