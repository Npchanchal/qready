# Contributing

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check src tests && pytest -q
```

## Good first contributions
- **Algorithm catalogue** (`src/qready/algorithms.py`): new names and aliases, with a test
  in `tests/test_algorithms.py`.
- **Code patterns** (`src/qready/scanners/code.py`): more languages and frameworks (Rust,
  PHP, Kotlin/Android, Swift, Terraform/KMS, Kubernetes ingress annotations).
- **Third-party integrations:** more Indian and global rails and regulators' systems.
- **Rulebook** (`src/qready/data/controls.yaml`): sector controls and references. Cite the
  official circular, include the date, and mark anything unconfirmed with *verify*.
- **Vendor PQ status:** documented ML-KEM/ML-DSA support in CDNs, WAFs, HSMs, IdPs and
  core banking platforms (with links).

## Rules
- No network calls in unit tests (live checks belong in CI smoke jobs).
- Scanners must not send customer code or secrets anywhere.
- Keep the regulatory language factual and dated; qready is not legal advice.
