"""Versioned, immutable OS keyring entries for saved snapshots only."""

import base64
import hashlib
import re
import secrets

from .credential import Credential, Problem
from .keyring_store import KeyringError, WriteStatus, snapshot_backend

# 1536 bytes -> 2048 ASCII bytes. Fits WinCred even without compaction,
# macOS security's extra base64 layer, and secret-tool's text interface.
PART_BYTES = 1536
MAX_PARTS = 64
VAULT_KEY = "keyring_snapshots_v1"


def validate_refs(refs):
    if not isinstance(refs, dict):
        raise Problem("Invalid snapshot references.")
    seen = set()
    for key, entry in refs.items():
        if (
            not re.fullmatch(r"acct_[0-9a-f]{12}", key)
            or not isinstance(entry, dict)
            or set(entry) != {"ref", "parts", "mtime_ns"}
            or not isinstance(entry.get("ref"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", entry["ref"])
            or entry["ref"] in seen
            or type(entry.get("parts")) is not int
            or not 1 <= entry["parts"] <= MAX_PARTS
            or type(entry.get("mtime_ns")) is not int
        ):
            raise Problem("Invalid snapshot reference.")
        seen.add(entry["ref"])
    return refs


def snapshot_parts(key, raw):
    cred = Credential.parse(raw)
    if not cred or cred.id != key:
        raise Problem("Missing or invalid account snapshot.")
    # Keep the integrity check inside the keyring, never in the registry.
    payload = hashlib.sha256(raw).digest() + raw
    if len(payload) > PART_BYTES * MAX_PARTS:
        raise Problem("Snapshot too large for protected storage.")
    return [
        base64.b64encode(payload[i : i + PART_BYTES])
        for i in range(0, len(payload), PART_BYTES)
    ]


def slots_for(backend, entry):
    for i in range(entry["parts"]):
        yield snapshot_backend(backend, f"{entry['ref']}-{i:02d}")


def read_protected(backend, key, entry):
    try:
        parts = []
        for slot in slots_for(backend, entry):
            part = slot.get()
            if not part or not slot.available or len(part) > 2048:
                raise KeyringError
            decoded = base64.b64decode(part, validate=True)
            if not decoded or len(decoded) > PART_BYTES:
                raise KeyringError
            parts.append(decoded)
        payload = b"".join(parts)
    except (ValueError, KeyringError):
        raise Problem(
            "Cannot read a protected snapshot. Check keyring access."
        ) from None
    digest, raw = payload[:32], payload[32:]
    if hashlib.sha256(raw).digest() != digest:
        raise Problem("Missing or damaged protected snapshot. Check the keyring.")
    cred = Credential.parse(raw)
    if not cred or cred.id != key:
        raise Problem("Protected snapshot identity mismatch.")
    return raw


def check_vault_access(backend):
    # Probe only an unoccupied, random name in the private namespace.
    slot = snapshot_backend(backend, secrets.token_hex(16) + "-00")
    if slot.get() is not None or not slot.available:
        raise Problem("Cannot access protected storage. Check the keyring.")


def plan_entry(backend, key, raw, mtime_ns):
    parts = snapshot_parts(key, raw)
    entry = {"ref": secrets.token_hex(16), "parts": len(parts), "mtime_ns": mtime_ns}
    for slot in slots_for(backend, entry):
        if slot.get() is not None or not slot.available:
            raise Problem("Cannot reserve an empty snapshot slot. Check the keyring.")
    return entry


def write_protected(backend, key, entry, raw):
    for slot, part in zip(
        slots_for(backend, entry), snapshot_parts(key, raw), strict=True
    ):
        if slot.set(part) != WriteStatus.STORED:
            raise Problem("Snapshot storage unavailable. Check the keyring.")
    if read_protected(backend, key, entry) != raw:
        raise Problem("Snapshot verification failed. Check the keyring.")


def erase_protected(backend, entry):
    for slot in slots_for(backend, entry):
        if slot.get() is not None:
            slot.delete()
        if slot.get() is not None or not slot.available:
            raise Problem("Snapshot removal failed. Check the keyring.")
