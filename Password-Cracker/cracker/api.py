"""
HTTP API layer for the password cracker.

This module exposes a small Flask application that translates HTTP
requests into calls on the application service layer (`cracker.app`).
By default, it accepts localhost requests only and refuses external-path
overrides unless the server is started with `CRACKER_ALLOW_EXTERNAL_PATHS=1`.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional, Sequence

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from .app import CrackJobConfig, load_hashes_from_file, run_crack_job
from .core import DEFAULT_MASKS, DEFAULT_RULESET, SUPPORTED_ALGOS
from .security import CrackerError, InvalidConfigError


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

ALLOW_EXTERNAL_PATHS_ENV = "CRACKER_ALLOW_EXTERNAL_PATHS"


def _external_paths_enabled() -> bool:
    """Return True only when the operator explicitly opted into external paths."""
    return os.environ.get(ALLOW_EXTERNAL_PATHS_ENV, "").strip() == "1"


@app.before_request
def _local_only() -> Optional[tuple[Any, int]]:
    remote = request.remote_addr
    if remote not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return jsonify({"error": "Local requests only"}), 403
    return None


@app.errorhandler(HTTPException)
def _handle_http_exception(exc: HTTPException) -> tuple[Any, int]:
    return jsonify({"error": exc.description or exc.name}), exc.code or 500


@app.errorhandler(Exception)
def _handle_unexpected_exception(_exc: Exception) -> tuple[Any, int]:
    logging.exception("Unhandled API error")
    return jsonify({"error": "Internal error"}), 500


def _parse_bool_field(payload: Dict[str, Any], key: str, default: bool) -> bool:
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if not isinstance(value, bool):
        raise InvalidConfigError(f"'{key}' must be a boolean")
    return value


def _parse_int_field(
    payload: Dict[str, Any],
    key: str,
    default: Optional[int],
    *,
    min_value: Optional[int] = None,
) -> Optional[int]:
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidConfigError(f"'{key}' must be an integer")
    if min_value is not None and value < min_value:
        raise InvalidConfigError(f"'{key}' must be >= {min_value}")
    return value


def _parse_str_list_field(
    payload: Dict[str, Any], key: str
) -> Optional[List[str]]:
    if key not in payload or payload[key] is None:
        return None
    raw = payload[key]
    if isinstance(raw, str):
        return [item.strip() for item in raw.split(",") if item.strip()]
    if isinstance(raw, list):
        items: List[str] = []
        for entry in raw:
            if not isinstance(entry, str):
                raise InvalidConfigError(f"All entries in '{key}' must be strings")
            stripped = entry.strip()
            if stripped:
                items.append(stripped)
        return items
    raise InvalidConfigError(f"'{key}' must be a string or list of strings")


def _parse_algo(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise InvalidConfigError("'algo' must be a string")
    algo = raw.strip().lower()
    if algo not in SUPPORTED_ALGOS:
        raise InvalidConfigError(
            f"Unknown algo '{raw}'. Supported: {', '.join(SUPPORTED_ALGOS)}"
        )
    return algo


def _parse_hash_inputs(
    payload: Dict[str, Any], allow_external_hash_file: bool
) -> List[str]:
    """
    Accept a single hash, a list of hashes, or a path to a hash file.
    """
    hashes: List[str] = []

    if "hashes" in payload and payload["hashes"] is not None:
        raw_hashes = payload["hashes"]
        if not isinstance(raw_hashes, list):
            raise InvalidConfigError("'hashes' must be a list of strings")
        for entry in raw_hashes:
            if not isinstance(entry, str):
                raise InvalidConfigError("All entries in 'hashes' must be strings")
            stripped = entry.strip()
            if stripped:
                hashes.append(stripped)
    elif "hash" in payload and payload["hash"] is not None:
        raw_hash = payload["hash"]
        if not isinstance(raw_hash, str):
            raise InvalidConfigError("'hash' must be a string")
        h = raw_hash.strip()
        if h:
            hashes = [h]
    elif "hash_file" in payload and payload["hash_file"] is not None:
        raw_path = payload["hash_file"]
        if not isinstance(raw_path, str):
            raise InvalidConfigError("'hash_file' must be a string")
        path = raw_path.strip()
        if path:
            hashes = load_hashes_from_file(
                path, allow_external=allow_external_hash_file
            )

    return hashes


def _parse_attack_order(raw: Any) -> Optional[Sequence[str]]:
    return _parse_str_list_field({"attack_order": raw}, "attack_order")


def _parse_ruleset(raw: Any) -> Sequence[str]:
    parsed = _parse_str_list_field({"ruleset": raw}, "ruleset")
    return parsed or DEFAULT_RULESET


@app.route("/crack", methods=["POST"])
def crack() -> Any:
    """
    Crack one or more hashes.

    Expected JSON body (examples):

    - Single hash:
        {"hash": "...", "wordlist": "wordlist/rockyou.txt", "maxlen": 5}

    - Multiple hashes:
        {"hashes": ["...", "..."], "wordlist": "wordlist/rockyou.txt"}

    - Hash file:
        {"hash_file": "hashes.txt", "wordlist": "wordlist/rockyou.txt"}
    """
    raw_payload = request.get_json(silent=True)
    if raw_payload is None:
        payload: Dict[str, Any] = {}
    elif not isinstance(raw_payload, dict):
        return jsonify({"error": "JSON body must be an object"}), 400
    else:
        payload = raw_payload

    try:
        allow_external_hash_file = _parse_bool_field(
            payload, "allow_external_hash_file", False
        )
        allow_external_wordlist = _parse_bool_field(
            payload, "allow_external_wordlist", False
        )
        if (
            allow_external_hash_file or allow_external_wordlist
        ) and not _external_paths_enabled():
            return (
                jsonify(
                    {
                        "error": (
                            "External path overrides are disabled on this server; "
                            f"set {ALLOW_EXTERNAL_PATHS_ENV}=1 to enable"
                        )
                    }
                ),
                403,
            )
        hashes = _parse_hash_inputs(payload, allow_external_hash_file)
        if not hashes:
            return jsonify({"error": "No hashes provided"}), 400

        raw_wordlist = payload.get("wordlist")
        if raw_wordlist is None:
            wordlist = "wordlist/rockyou.txt"
        elif isinstance(raw_wordlist, str):
            wordlist = raw_wordlist
        else:
            raise InvalidConfigError("'wordlist' must be a string")

        maxlen = _parse_int_field(payload, "maxlen", 5, min_value=1)
        assert maxlen is not None
        use_mp = _parse_bool_field(payload, "use_multiprocessing", True)
        max_lines = _parse_int_field(
            payload, "max_wordlist_lines", None, min_value=0
        )
        attack_order = _parse_attack_order(payload.get("attack_order"))
        ruleset = _parse_ruleset(payload.get("ruleset"))

        raw_masks = payload.get("mask_patterns")
        if raw_masks is None:
            mask_patterns = None
        elif isinstance(raw_masks, str):
            mask_patterns = [raw_masks] if raw_masks else []
        elif isinstance(raw_masks, list) and all(
            isinstance(item, str) for item in raw_masks
        ):
            mask_patterns = [item for item in raw_masks if item]
        else:
            raise InvalidConfigError(
                "'mask_patterns' must be a string or list of strings"
            )

        enable_mask = _parse_bool_field(payload, "enable_mask", False) or bool(
            mask_patterns
        )
        enable_rules = _parse_bool_field(payload, "enable_rules", True)

        if enable_mask and not mask_patterns:
            mask_patterns = list(DEFAULT_MASKS)

        max_mask_candidates = _parse_int_field(
            payload, "max_mask_candidates", None, min_value=1
        )
        max_rule_candidates = _parse_int_field(
            payload, "max_rule_candidates", None, min_value=1
        )
        max_rule_variants = _parse_int_field(
            payload, "max_rule_variants_per_word", 48, min_value=1
        )
        assert max_rule_variants is not None
        algo_override = _parse_algo(payload.get("algo"))
    except CrackerError as exc:
        return jsonify({"error": str(exc)}), 400

    cfg = CrackJobConfig(
        hashes=hashes,
        wordlist_path=wordlist,
        max_bruteforce_length=maxlen,
        use_multiprocessing=use_mp,
        max_wordlist_lines=max_lines,
        attack_order=attack_order or ["dictionary", "rules", "mask", "bruteforce"],
        enable_rules=enable_rules,
        enable_mask=enable_mask,
        mask_patterns=mask_patterns,
        max_mask_candidates=max_mask_candidates,
        ruleset=ruleset,
        max_rule_candidates=max_rule_candidates,
        max_rule_variants_per_word=max_rule_variants,
        algo_override=algo_override,
        allow_external_wordlist=allow_external_wordlist,
        allow_external_hash_file=allow_external_hash_file,
    )

    try:
        result = run_crack_job(cfg)
    except CrackerError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        logging.exception("Unhandled error in /crack")
        return jsonify({"error": "Internal error"}), 500

    return jsonify(
        {
            "cracked": [
                {"hash": h, "password": pwd} for (h, pwd) in result.cracked
            ],
            "failed": result.failed,
        }
    )


if __name__ == "__main__":
    # Allow running `python -m cracker.api` directly for local testing.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    app.run(host="127.0.0.1", port=5000, debug=False)