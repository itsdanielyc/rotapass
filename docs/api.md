# rotapass API

Base URL: `http://<host>:<port>` (default `http://127.0.0.1:8000`).
All request and response bodies are JSON (`Content-Type:
application/json`) except that binary data inside them is base64.

Commands are for a POSIX shell (Linux/macOS, or Git Bash/WSL on
Windows). In PowerShell use `curl.exe` in place of `curl`, pass JSON
bodies from a file (`-d @body.json`) — PowerShell 5.1 mangles the
quotes in inline native arguments — and use `$env:NAME = ...` in
place of `export NAME=...` (see the Quick start in
[../README.md](../README.md)). `rpv2.…` below is a placeholder for
a real record string returned by `/v1/register` (truncated for
readability) — use the actual record from the register response, or a
stored record from your database, in its place. The curl examples
read the bearer tokens from `ROTAPASS_API_TOKEN` /
`ROTAPASS_ADMIN_TOKEN`, as set in the Quick start.

## Authentication

Every endpoint except `GET /v1/health` requires
`Authorization: Bearer <token>`:

- `ROTAPASS_API_TOKEN` — register, verify, apply, rekey, tokens.
- `ROTAPASS_ADMIN_TOKEN` — rotate, retire and events only. The API token
  gets `403` here; missing/wrong tokens get `401`.

Compare failure is uniform: `401 {"error": "unauthorized"}`.

## Errors and limits

| Status | Meaning |
| --- | --- |
| `200` | Success (note: a *failed login* is `200 {"ok": false}`, never `401`) |
| `400` | Malformed JSON, wrong types, or field out of range |
| `401` | Missing or wrong bearer token |
| `403` | API token presented to `/v1/rotate`, `/v1/retire` or `/v1/events` |
| `409` | `POST /v1/rotate` or `/v1/retire` presented to a read-only replica (`serve --replica`): `{"error": "read-only replica"}` (after authentication) |
| `413` | Body too large (1 MiB; 8 MiB for `/v1/apply` and `/v1/rekey`) |
| `429` | Too many failed logins for this user, or too many attempts from this `client`; retry after `Retry-After` seconds. Treat it like `503`: the login is neither accepted nor refused; show the user a wait message. |
| `503` | Too many concurrent Argon2 computations, or a key rotation/retire landed mid-request; retry after `Retry-After` (1 s). Treat it like a timeout: the login is neither accepted nor refused. |
| `500` | Internal failure (e.g. cannot persist a rotation) |

Limits: `user` 1–256 UTF-8 bytes, `password` 1–1024 UTF-8 bytes,
`client` (optional, on `/v1/register` and `/v1/verify`) 1–64 UTF-8 bytes.
**Use a stable, never-reused user id** (an immutable account id, not an
email address that can change): the id is cryptographically bound into
the record. `client` is an opaque string your app chooses for the end
user's origin — their IP address or a device id; rotapass's own TCP peer
is your app server, so it cannot derive this itself. A `client` of the
wrong type or length is a `400`; omit it for no per-client limit.

## Endpoints

### `GET /v1/health`

No auth. `200 {"status": "ok", "epoch": <int>, "min_creation_epoch": <int>, "role": "primary"}`
— reveals nothing else. `min_creation_epoch` is the retirement floor:
records created below it are rejected.

On a read-only replica (`serve --replica`) the response also carries
`"role": "replica"` and `"state": "current" | "stale"` — `current`
when the replica has loaded the primary's latest state file, `stale`
when its last reload failed (corrupt/unreadable file, wrong master
key, or a state that would move epoch/floor backwards), with a short
`"error"` reason; a stale replica keeps serving its last good snapshot
and health stays `200`, so alert on `"state": "stale"`, take a stale
replica out of rotation (it may accept logins the primary has since
retired), and let the load balancer decide. `"current"` means as of the
replica's last check: within one request after the state file's stat
changes, and within `--replica-check-seconds` (default 1.0) in any
case. See [keyholder.md](keyholder.md) ("Running more than one copy").

### `POST /v1/register`

```json
{"user": "alice", "password": "correct horse battery staple"}
```

`200 {"record": "rpv2.…"}`
Store `record` as the user's credential string. Treat it as opaque;
it is a 1,993-byte record inside a 2,025-byte envelope, 2,705
characters as stored. An optional `"client"` field
counts this attempt toward the per-client limit (see "Attempt limits"
under `/v1/verify`); when that bucket is empty the response is `429`
without running Argon2.

### `POST /v1/verify`

```json
{"user": "alice", "password": "…", "record": "rpv2.…"}
```

`record` may be `null` (unknown user). Responses:

- `200 {"ok": true}` — password correct, record already current.
- `200 {"ok": true, "record": "rpv2.…"}`
  — password correct, and the record was refreshed (its creation epoch
  is older than the current key epoch, or its Argon2 parameters differ
  from the configured ones). **Store the new record**, replacing the
  old one. (A changed *salt alone* does not trigger a refresh — it
  changes the Argon2 output, so verification simply fails.) The
  refresh is best-effort, though: a successful login with a stale
  record may return no new record (`{"ok": true}` only) if the refresh
  cannot be built — e.g. the Argon2 concurrency limit is reached or
  the key state is changing. The stored record still works then,
  unless it was retired meanwhile (its creation epoch is now below
  the floor), in which case the answer is `503` instead (see below).
- `200 {"ok": false}` — wrong password, wrong user, unparsable or
  tampered record, another user's record, a record from a different
  key holder, or a record created below the retirement floor
  (`min_creation_epoch`). Only `ok:false` answers carry the
  always-run-Argon2 timing promise: producing one always runs
  Argon2id — including a dummy hash on cheap-envelope rejections — so
  Argon2 dominates the timing, but envelope parameters and chain length
  remain visible in timing by construction. A bad record by itself
  therefore yields `ok:false`, never a 5xx — but a saturated server
  answers `503` for a request before Argon2 runs, whatever record it
  carries, and a `429` (below) likewise returns before Argon2 by
  design; neither is an `ok:false` answer, so neither carries that
  timing promise.
- `429 {"error": "too many attempts"}` with `Retry-After: <seconds>` —
  the per-user failure bucket or the per-client attempt bucket is empty.
  Argon2 is not run and the record is not touched. Treat it like `503`:
  the login is neither accepted nor refused; show the user a wait
  message.

On success with a stale record the service tries to bring it to the
current epoch with the public tokens and normally returns a freshly
created record; your app does not need to do any cryptography. If the
refresh cannot be built (Argon2 concurrency limit reached, or the key
state changing), the login still succeeds with no new record and the
stored record keeps working — unless a retire landed meanwhile made
it dead (created below the new floor), in which case the answer is
`503` with `Retry-After` rather than a stranded `ok:true`.

**Attempt limits.** Each verify attempt reserves one token from the
user's bucket up front (default capacity 10, refilling one token per
60 s), so concurrent attempts cannot all pass against the same tokens:
a `200 {"ok": false}` (including `record: null`) keeps the token spent,
a successful verify refills the bucket to full minus the tokens held by
attempts still in flight (their later failures still count), and a
request that ends without an answer (e.g. `503`) refunds the reserved
user and client tokens. If the
request carries a `client`, each verify/register attempt also spends one
token from that client's bucket (default capacity 100, refilling one per
second). Defaults are configurable on `serve`
(`--login-failures`/`ROTAPASS_LOGIN_FAILURES`,
`--login-refill-seconds`/`ROTAPASS_LOGIN_REFILL_SECONDS`,
`--client-attempts`/`ROTAPASS_CLIENT_ATTEMPTS`,
`--client-refill-seconds`/`ROTAPASS_CLIENT_REFILL_SECONDS`; a capacity of
0 disables that limit). One protection against lockout: when the user
bucket is empty, an attempt is still allowed through if it carries a
`client` whose bucket is not empty and that (user, client) pair is
trusted — it has had a successful login before and no failure since —
and no other attempt from that pair is already in flight (the bypass
is single-flight; a success restores the trust, a failure removes it,
a refund restores it), so a legitimate user can still log in from a
previously used client
even after an attacker exhausts the bucket, while a client that has
never succeeded cannot bypass the limit. See [keyholder.md](keyholder.md)
("Login attempt limits") for the trade-off.

### `POST /v1/rotate` (admin token)

Body `{}` or empty. Creates the next epoch, persists the new state
atomically, then responds
`200 {"epoch": <new epoch>, "token_bytes": 11561}`. On a read-only
replica (`serve --replica`) this answers
`409 {"error": "read-only replica"}` (with the admin token; `401`/`403`
still come first for missing/wrong tokens).

### `POST /v1/apply`

```json
{"records": ["rpv2.…", "rpv2.…"]}
```

`200 {"records": […], "failed": [<indices>]}` — each record brought to
the current epoch using only public tokens. Entries that cannot be
moved — unparsable, an envelope epoch in the future, an inconsistent
creation epoch, a creation epoch below the retirement floor
(`min_creation_epoch`), or records token application cannot move
(parsable and live, but applying the tokens leaves them unchanged) —
are returned unchanged and listed in `failed` (below-floor entries are
*not* moved:
`/v1/verify` would reject them anyway). Already-current records are
returned unchanged and are not failures. At most 1000 records per call,
each entry a string of at most 64 KiB (anything else is a `400` for the
whole request). Use after rotation to update a whole user table in
batches, or skip it and let `/v1/verify` refresh lazily at login. Note
`/v1/apply` keeps each record's creation epoch — see `/v1/rekey` for
recreating records at the current epoch.

### `POST /v1/rekey`

```json
{"records": ["rpv2.…", "rpv2.…"]}
```

`200 {"records": […], "failed": [<indices>]}` — each record is brought
to the current epoch with the public tokens and then recreated,
without the password, as a fresh record created at the current epoch
(same envelope salt and Argon2 parameters). Entries that cannot be
rekeyed (unparsable, a tampered record body or inconsistent epochs,
created below the retirement floor, or from a different key holder)
are returned unchanged and listed in `failed`. A changed salt or
changed Argon2 parameters cannot be detected here — that would need
the password — so such an entry is rekeyed as-is (salt and parameters
are carried over verbatim) and is not listed in `failed`; it will
simply fail verification later. At most 1000 records per call, each
entry a string of at most 64 KiB (anything else is a `400` for the
whole request). Run this over
every stored record after a rotation, before `/v1/retire` — see
`docs/keyholder.md` ("Rotating keys"). Rekey is reliable for records
carried through at most 16 rotations since they were created, rekeyed
or refreshed; an older record may land in `failed` (its user can still
log in, and the login refreshes it).

### `POST /v1/retire` (admin token)

```json
{"before_epoch": 3}
```

`200 {"epoch": <int>, "min_creation_epoch": <int>}` — records created
below `before_epoch` are rejected by `/v1/verify` and `/v1/rekey`.
`before_epoch` must be an integer no greater than the current epoch
and must never decrease the floor; violations are `400`. The API token
gets `403`; on a read-only replica the admin token gets
`409 {"error": "read-only replica"}`. Retiring before every stored
record has been rekeyed locks those users out, so treat this as a
separate, deliberate step. The
offline equivalent is `uv run rotapass retire --state … --before-epoch N`.

### `GET /v1/events` (admin token)

Query: `after=<seq>` (default `0`) and `limit=<n>` (default `100`, max
`1000`; out-of-range or non-integer values are `400`). Responds
`200 {"events": […], "verified": <bool>}` with the key-change log events
whose `seq` is greater than `after`, oldest first, at most `limit` of
them — poll with `after` set to the last `seq` seen. Each event is
`{"seq", "time", "event", "epoch", "min_creation_epoch", "via", "mac"}`:
`event` is `init`/`rotate`/`retire`/`change-master-key`/`gap` (a `gap`
fills a sequence slot whose original log write failed after its state
change had persisted; a gap records only that events were lost, with
the epoch/floor current when it was written), and `via` is `http` or
`cli`. `verified` is true only if the log's HMAC chain verifies under
the master key and its last `seq`/`mac` match the state file (a
long-lived service mac-checks only lines newer than its already-verified
head), so a tampered or truncated log reports `false` rather than
failing the request. This works on a read-only replica too (it reads
and verifies the log the primary wrote; replicas never write it).
Events contain no
secrets, tokens or user data. The offline equivalent is
`uv run rotapass log --state … --verify`. See `docs/keyholder.md`
("Key-change log") for the exact `mac` construction.

### `GET /v1/tokens`

`200 {"epoch": <int>, "tokens": ["<base64 token>", …]}` — the public
rotation tokens, e.g. for audits. Token *i* moves records from epoch
*i* to *i+1*.

## curl examples

```sh
BASE=http://127.0.0.1:8000
# Tokens come from the environment, as set in the Quick start:
# ROTAPASS_API_TOKEN (app) and ROTAPASS_ADMIN_TOKEN (admin).

# Register and verify. The "rpv2.…" below is a placeholder: put the
# real record returned by the register call in its place (for apply,
# a real stored record from your database).
curl -s -X POST $BASE/v1/register \
  -H "Authorization: Bearer $ROTAPASS_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"correct horse battery staple"}'

curl -s -X POST $BASE/v1/verify \
  -H "Authorization: Bearer $ROTAPASS_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"correct horse battery staple","record":"rpv2.…"}'

# Rotate (admin), then apply to a batch of stored records
curl -s -X POST $BASE/v1/rotate \
  -H "Authorization: Bearer $ROTAPASS_ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{}'
curl -s -X POST $BASE/v1/apply \
  -H "Authorization: Bearer $ROTAPASS_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"records":["rpv2.…"]}'
```

## Client snippets

![A login: read the record, verify it, and save any updated record only if the stored one is unchanged](../assets/login-save.svg)

The app-side contract in every language: store one record string per
user; on register save the returned record; on login, if verify returns
a `record`, save it in place of the old one before responding — **but
only if the stored record is still the one you sent** (a
compare-and-swap):

```sql
UPDATE users SET record = :new_record
 WHERE id = :user_id AND record = :record_sent_to_verify
```

If zero rows changed, something else (usually a rekey pass) already
replaced the record; keep that one and discard the refreshed one. An
unconditional `UPDATE` can overwrite a newer rekeyed record with an
older refreshed one if the save is delayed past a rotate → rekey →
retire, locking that user out.

The same applies to registration:

- **Password change** (register for an existing user): save with the
  same compare-and-swap, against the record the user had when the
  change began. If zero rows changed, discard the new record and call
  register again (it mints at the then-current epoch), then try again.
- **New user:** a new row has nothing to compare against, and a record
  minted just before a rotation but inserted after the rekey pass would
  be retired with it. So, after inserting, and before telling the user
  they are registered, call verify once with the password they just
  chose and the record you stored: if it returns a refreshed `record`,
  save that with the compare-and-swap above; if it returns
  `{"ok": false}` (a retire landed meanwhile), register again and save
  by compare-and-swap; on `503`, retry. (Alternatively, pause
  registrations during the final rekey pass and the retire.)

Two assumptions the rules rely on: password changes for one user do
not run concurrently (serialize them, e.g. with a row lock), and the
rekey pass reads current, committed rows (not a lagging read replica or
an old snapshot).

### Node.js (fetch)

Needs Node 18 or newer (for the built-in `fetch`). The snippet below
is an ES module (save it as `.mjs`, or use `"type": "module"`).

```js
const BASE = "http://127.0.0.1:8000";
const API_TOKEN = process.env.ROTAPASS_API_TOKEN;

async function kh(path, body) {
  const res = await fetch(BASE + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${API_TOKEN}`,
    },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`keyholder ${path}: ${res.status} ${JSON.stringify(data)}`);
  return data;
}

// Registration: store `record` in the users table.
async function register(userId, password) {
  const { record } = await kh("/v1/register", { user: String(userId), password });
  return record;
}

// Login: verify, and persist a refreshed record if one comes back.
// `stored` is the record string from your DB, or null for an unknown
// user — pass the real stored record, not a placeholder.
async function login(userId, password, stored) {
  const result = await kh("/v1/verify", {
    user: String(userId),
    password,
    record: stored ?? null,
  });
  if (!result.ok) { /* reject login */ }
  if (result.record) {
    /* UPDATE users SET record = result.record
         WHERE id = userId AND record = stored   -- compare-and-swap, see above */
  }
  return result;
}
```

### PHP (curl)

```php
<?php
function kh_post(string $path, array $body): array {
    $ch = curl_init('http://127.0.0.1:8000' . $path);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . getenv('ROTAPASS_API_TOKEN'),
        ],
        CURLOPT_POSTFIELDS => json_encode($body),
    ]);
    $raw = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    $data = json_decode($raw, true);
    if ($status !== 200 || !is_array($data)) {
        throw new RuntimeException("keyholder $path: HTTP $status");
    }
    return $data;
}

// $recordFromDb may be null for an unknown user.
$result = kh_post('/v1/verify', [
    'user' => (string) $userId,
    'password' => $password,
    'record' => $recordFromDb,
]);
if (!($result['ok'] ?? false)) { /* reject login */ }
if (isset($result['record'])) {
    /* UPDATE users SET record = ? WHERE id = ? AND record = ?  -- compare-and-swap:
       new record, user id, the record you sent to verify */
}
```

### Go (net/http)

```go
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
)

type verifyResponse struct {
	OK     bool   `json:"ok"`
	Record string `json:"record,omitempty"`
}

func verify(userID, password string, stored *string) (verifyResponse, error) {
	body, _ := json.Marshal(map[string]any{
		"user": userID, "password": password, "record": stored,
	})
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8000/v1/verify", bytes.NewReader(body))
	if err != nil {
		return verifyResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+os.Getenv("ROTAPASS_API_TOKEN"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return verifyResponse{}, err
	}
	defer resp.Body.Close()
	var out verifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return verifyResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return verifyResponse{}, fmt.Errorf("keyholder: %s", resp.Status)
	}
	return out, nil
}

// Login flow: if out.OK and out.Record != "" {
//   UPDATE users SET record = out.Record WHERE id = userID AND record = *stored
//   (compare-and-swap: keep a record a rekey pass wrote meanwhile)
// }
```
