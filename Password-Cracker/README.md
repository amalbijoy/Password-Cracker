# Password Cracker
**Purpose:** Educational / authorized security research only. Do **NOT** use this tool on systems you do not own or have explicit consent to test.

## What this package contains
- `cracker/` — Core package (`core.py`, `app.py`, `cli.py`, `api.py`, `tools.py`, `security.py`)
- `password_cracker.py` — Legacy CLI entry point delegating to `cracker.cli`
- `install.py` — Local virtual environment setup helper
- `tests/` — Pytest unit and integration test suite
- `wordlist/` — Small synthetic demo wordlists
- `requirements.txt` — Package dependencies
- `requirements-pinned.txt` — Example pinned dependency template
- `-how to use the script-.txt` — Concise CLI quick reference
- `README.md` — This file

## Responsible use & disclaimer
This repository is intended for defensive, educational, and authorized security testing. By using this code you agree to only run it against systems and hashes you own or have explicit permission to test. The authors are **not** responsible for misuse.

## Quick start (example)
```bash
python -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
# Run CLI (example)
python -m cracker.cli --help
# Run unit tests
python -m pytest -v
# Optional: run local HTTP API on 127.0.0.1:5000
python -m cracker.api
```

## Safety & API defaults
- **Workspace-scoped file access:** Wordlists must reside inside `wordlist/` (unless `--allow-external-wordlist` is passed to the CLI) and hash files must reside inside the working directory (unless `--allow-external-hash-file` is passed to the CLI). Symlink escapes, non-regular files, extensions other than `.txt`/`.lst`, and files larger than 50 MB are rejected.
- **Local-only HTTP API:** `python -m cracker.api` listens on `127.0.0.1:5000` and rejects requests from non-localhost addresses (`403`).
- **Server-gated external paths in the API:** Requests passing `allow_external_wordlist: true` or `allow_external_hash_file: true` are refused (`403`) by default, even from localhost. To explicitly opt in when starting the API server, set `CRACKER_ALLOW_EXTERNAL_PATHS=1`; requests must still pass the corresponding boolean override flag for external paths.

## Contributing
- Follow coding standards (PEP8)
- Add unit tests using pytest and keep test data synthetic & non-sensitive
- Open an issue or PR for proposed changes
