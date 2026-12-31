# minerals-verify

Zero-dependency offline cryptographic verifier & daily RFC-6962 SHA-256 Merkle transparency log for the **Minerals Ledger Suite**:

- **Hub:** `mineralsledger.org`
- **Upstream Critical Minerals (`smr`):** `strategicmaterials.report`
- **Downstream Battery Materials & EV-OEMs (`bmr`):** `batterymaterials.report`

## Quick Start (Python 3.8+, Zero Dependencies)

Verify any public latest-only Evidence Pack:

```bash
python3 minerals_verify.py --url "https://strategicmaterials.report/api/v1/evidence.json?site=smr&key=rmi_rmap_facilities"
```

Verify the daily RFC-6962 Merkle transparency root offline:

```bash
python3 minerals_verify.py --merkle-file merkle-roots/latest.json
```

## Public Scope vs. M&A Data Room

Public `/api/v1/evidence.json` endpoints return `latest_attestation_only` (most recent digest + RFC 3161 proof). Full multi-year append-only hash-chain histories and NDA-only `minerals-vault` raw archives remain strictly confidential for institutional/M&A licensing.

## License

MIT
