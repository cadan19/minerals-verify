#!/usr/bin/env python3
"""
minerals_verify.py — Zero-dependency offline cryptographic verifier for
Minerals Ledger Suite (mineralsledger.org · strategicmaterials.report · batterymaterials.report)
JSON Evidence Packs, RFC 3161 timestamps, and daily RFC-6962 Merkle roots.

License: MIT (Python 3.8+ stdlib only; optional OpenSSL CLI for RFC 3161 .der verification).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GENESIS_HASH = "0" * 64


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value.strip()))


def normalize_utc_microseconds(iso_ts: str) -> str:
    s = iso_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_row_hash(obs: Dict[str, Any], source_id: str) -> str:
    """
    Recompute exact minerals.snapshot_attestations row_hash:
      SHA256(UTF8(concat_ws('|',
        prev_hash, source_id, snapshot_ref, observed_utc_iso_us_z,
        http_status, fetch_outcome, sha256, coalesce(content_length_bytes, '')
      )))
    """
    digest = str(obs.get("sha256") or obs.get("norm_sha256") or "").strip().lower()
    clen = obs.get("content_length_bytes")
    clen_str = "" if clen is None else str(clen)
    parts = [
        str(obs.get("prev_hash") or "").strip().lower(),
        str(obs.get("source_id") or source_id).strip(),
        str(obs.get("snapshot_ref") or "").strip(),
        normalize_utc_microseconds(str(obs.get("observed_utc") or "")),
        str(obs.get("http_status") if obs.get("http_status") is not None else ""),
        str(obs.get("fetch_outcome") or ""),
        digest,
        clen_str,
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def merkle_leaf_hash(row_hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + row_hash_hex.strip().lower().encode("ascii")).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_merkle_root(row_hashes: List[str]) -> str:
    cleaned = sorted({h.strip().lower() for h in row_hashes if is_hex64(h)})
    if not cleaned:
        return hashlib.sha256(b"").hexdigest()
    level = [merkle_leaf_hash(h) for h in cleaned]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(merkle_node_hash(left, right))
        level = nxt
    return level[0].hex()


def verify_rfc3161_b64(
    token_b64: str,
    expected_digest_hex: str,
    ca_file: Optional[Path] = None,
    untrusted_certs: Optional[Path] = None,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "der_bytes": 0,
        "openssl_available": False,
        "digest_matched_in_token": False,
        "openssl_verified": False,
        "details": "",
    }
    try:
        der = base64.b64decode(token_b64)
        result["der_bytes"] = len(der)
    except Exception as exc:
        result["details"] = f"Invalid base64 DER token: {exc}"
        return result

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        result["digest_matched_in_token"] = bytes.fromhex(expected_digest_hex.lower()) in der
        result["details"] = "OpenSSL CLI not on PATH; confirmed raw 32-byte SHA-256 digest inside DER."
        return result

    result["openssl_available"] = True
    with tempfile.NamedTemporaryFile(suffix=".tsr", delete=False) as tmp:
        tmp.write(der)
        tsr_path = Path(tmp.name)
    try:
        info = subprocess.run(
            [openssl_bin, "ts", "-reply", "-in", str(tsr_path), "-text"],
            capture_output=True, text=True, check=False,
        )
        compact_out = re.sub(r"\s+", "", info.stdout.lower()).replace(":", "")
        result["digest_matched_in_token"] = (
            expected_digest_hex.lower() in compact_out
            or bytes.fromhex(expected_digest_hex.lower()) in der
        )
        if ca_file:
            cmd = [openssl_bin, "ts", "-verify", "-digest", expected_digest_hex.lower(), "-in", str(tsr_path), "-CAfile", str(ca_file)]
            if untrusted_certs:
                cmd.extend(["-untrusted", str(untrusted_certs)])
            v = subprocess.run(cmd, capture_output=True, text=True, check=False)
            combined = (v.stdout + "\n" + v.stderr).strip()
            result["openssl_verified"] = (v.returncode == 0) and ("Verification: OK" in combined)
            result["details"] = combined
        else:
            result["details"] = "Parsed DER reply via OpenSSL; pass --ca-file for full CA chain verification."
    finally:
        tsr_path.unlink(missing_ok=True)
    return result


def verify_evidence_pack(pack: Dict[str, Any], ca_file: Optional[Path] = None, untrusted: Optional[Path] = None) -> Dict[str, Any]:
    obs_list = pack.get("attestation_history") or pack.get("observations") or []
    src = pack.get("source") or {}
    source_id = str(src.get("id") or src.get("source_id") or "")
    is_latest_only = str(pack.get("public_scope") or "") == "latest_attestation_only" and len(obs_list) == 1
    errors: List[str] = []
    tsa_checks: List[Dict[str, Any]] = []
    prev_expected = GENESIS_HASH

    for idx, obs in enumerate(obs_list):
        stored_prev = str(obs.get("prev_hash") or "").strip().lower()
        stored_row = str(obs.get("row_hash") or "").strip().lower()
        recomputed = compute_row_hash(obs, source_id)
        if not is_latest_only and stored_prev != prev_expected:
            errors.append(f"obs[{idx}] broken prev_hash link: expected {prev_expected}, got {stored_prev}")
        if stored_row != recomputed:
            errors.append(f"obs[{idx}] row_hash mismatch: stored {stored_row}, recomputed {recomputed}")
        prev_expected = stored_row

        tok_b64 = obs.get("tsa_token_b64") or (obs.get("rfc3161") or {}).get("token_b64")
        if tok_b64:
            tr = verify_rfc3161_b64(tok_b64, stored_row, ca_file, untrusted)
            tsa_checks.append(tr)
            if not tr["digest_matched_in_token"]:
                errors.append(f"obs[{idx}] RFC 3161 token digest mismatch")

    return {
        "canonical_key": src.get("canonical_key") or pack.get("canonical_key"),
        "site_code": pack.get("site_code"),
        "public_scope": pack.get("public_scope", "full_chain"),
        "checked_observations": len(obs_list),
        "chain_valid": len(errors) == 0 and len(obs_list) > 0,
        "tsa_checks": tsa_checks,
        "errors": errors,
    }


def load_json(target: str, is_url: bool) -> Dict[str, Any]:
    if is_url:
        req = urllib.request.Request(target, headers={"User-Agent": "minerals-verify/1.0 (+https://mineralsledger.org)"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return json.loads(Path(target).read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline verifier for Minerals Ledger Evidence Packs & RFC-6962 Merkle roots.")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--file")
    grp.add_argument("--url")
    grp.add_argument("--merkle-file")
    ap.add_argument("--ca-file", type=Path)
    ap.add_argument("--untrusted", type=Path)
    args = ap.parse_args()

    if args.merkle_file:
        doc = load_json(args.merkle_file, is_url=False)
        leaves = doc.get("leaf_hashes") or []
        recomputed = compute_merkle_root(leaves)
        ok = recomputed == str(doc.get("merkle_root_sha256") or "").lower()
        print(json.dumps({
            "date_utc": doc.get("date_utc"),
            "leaf_count": len(leaves),
            "stored_merkle_root": doc.get("merkle_root_sha256"),
            "recomputed_merkle_root": recomputed,
            "merkle_valid": ok,
        }, indent=2))
        return 0 if ok else 1

    pack = load_json(args.url or args.file, is_url=bool(args.url))
    report = verify_evidence_pack(pack, ca_file=args.ca_file, untrusted=args.untrusted)
    print(json.dumps(report, indent=2))
    return 0 if report["chain_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
