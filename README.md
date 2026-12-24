# Password Cracker

> [!WARNING]
> **Research use only.** This prototype is intended for controlled, authorized lab work. It is not ready for deployment. Use synthetic test data only.

## Research scope

This project explores why weak or reused passwords put accounts at risk. The educational goal is to understand those risks and explain how to reduce them.

## Responsible use

- Work only in an isolated environment you own or have explicit permission to use.
- Keep real credentials, personal information and third-party accounts out of the research.
- Share findings without exposing sensitive data.

## Repository layout & safety defaults

- `Password-Cracker/` contains the Python package (`cracker/`), legacy CLI wrapper (`password_cracker.py`), local setup helper (`install.py`), requirements, synthetic test fixtures, and unit tests (`tests/`). See [`Password-Cracker/README.md`](Password-Cracker/README.md) for local setup and test instructions.
- File access is workspace-scoped by default: wordlists must reside inside `wordlist/` and hash files inside the working directory unless explicitly overridden.
- The optional local HTTP API (`cracker.api`) binds to `127.0.0.1:5000`, rejects non-localhost requests, and refuses external-path overrides (`allow_external_wordlist`, `allow_external_hash_file`) unless the server process is explicitly started with `CRACKER_ALLOW_EXTERNAL_PATHS=1`.

## Limitations

Lab observations cannot establish whether a real account or service is secure. This project makes no claims about production readiness or real-world performance.
