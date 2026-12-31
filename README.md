<img src="assets/icon.svg" width="64" height="64" alt="">

# PostQuantumSecretManagement

Research prototypes for **post-quantum rotatable password verifiers**: rotating
the secret key ("pepper") of password storage without passwords, users, or
exposing the password hash.

Start with [research/README.md](research/README.md) for findings and status.

Not for production use.

```
uv sync
uv run pytest -q
```
