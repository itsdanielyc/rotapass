"""Shared refuse-to-start errors for the key-holder service."""

from __future__ import annotations

__all__ = ["KeystoreError"]


class KeystoreError(Exception):
    """Refuse-to-start error: wrong master key, corrupt state, bad config."""
