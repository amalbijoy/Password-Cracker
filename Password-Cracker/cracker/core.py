"""
Core cryptographic and attack primitives for the password cracker.

This module deliberately avoids any CLI- or HTTP-specific behavior.
It focuses on:
- hash type detection
- hashing / verification for supported algorithms
- dictionary, rule-based, mask, and brute-force attack engines
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import itertools
import logging
import os
import re
import string
import sys
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence

import bcrypt
from argon2 import PasswordHasher, exceptions as argon2_exceptions
from tqdm import tqdm


ph = PasswordHasher()


# Supported algorithms and regex patterns for hash detection.
SUPPORTED_ALGOS = [
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "sha3_256",
    "sha3_512",
    "bcrypt",
    "argon2",
]

HASH_PATTERNS = [
    (r"^\$2[aby]\$.{56}$", "bcrypt"),
    (r"^\$argon2.*\$.{20,}$", "argon2"),
    (r"^[a-fA-F0-9]{32}$", "md5"),
    (r"^[a-fA-F0-9]{40}$", "sha1"),
    (r"^[a-fA-F0-9]{64}$", "sha256"),
    (r"^[a-fA-F0-9]{128}$", "sha512"),
]

COMMON_PASSWORDS = [
    "password",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "master",
    "shadow",
    "trustno1",
    "superman",
    "secret",
    "passw0rd",
    "princess",
]

DEFAULT_RULESET: Sequence[str] = (
    "lower",
    "upper",
    "capitalize",
    "swapcase",
    "reverse",
    "leet",
    "append_digits",
    "prepend_digits",
    "append_symbols",
)

DEFAULT_MASKS: Sequence[str] = (
    "?l?l?l?l?d?d",
    "?l?l?l?d?d",
    "?u?l?l?l?d",
    "?l?l?l?l",
)

MASK_TOKENS = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": "!@#$%^&*()_-+=[]{}|:;,.?/",
    "?a": string.ascii_letters + string.digits,
}

LEET_TABLE = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"})


_HASHLIB_ALGOS: dict[str, Callable[[bytes], hashlib._Hash]] = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "sha3_512": hashlib.sha3_512,
}


def _worker_count() -> int:
    return max(1, os.cpu_count() or 1)


def _progress_disabled() -> bool:
    return sys.stderr is None or not sys.stderr.isatty()


def _validate_chunk_size(chunk_size: int) -> int:
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise ValueError("chunk_size must be an integer >= 1")
    return chunk_size


def _run_pool_search(
    worker: Callable[[tuple[str, str, str]], Optional[str]],
    task_args: Iterable[tuple[str, str, str]],
    *,
    chunk_size: int,
    total: Optional[int],
    desc: str,
) -> Optional[str]:
    from multiprocessing import Pool

    pool = Pool(processes=_worker_count())
    completed = False
    try:
        for result in tqdm(
            pool.imap_unordered(worker, task_args, chunksize=chunk_size),
            total=total,
            desc=desc,
            disable=_progress_disabled(),
        ):
            if result:
                pool.terminate()
                return result
        completed = True
        pool.close()
        return None
    finally:
        if not completed:
            pool.terminate()
        pool.join()


def hash_for_testing(password: str, algo: str = "md5") -> str:
    """
    Helper for quickly generating hashes in examples or tests.

    This mirrors the original development utility and is intentionally
    simple: it always generates a fresh salted hash for bcrypt/argon2.
    """
    algo = algo.lower()
    if algo not in SUPPORTED_ALGOS:
        raise ValueError(
            f"Unsupported algorithm '{algo}'. Supported: {', '.join(SUPPORTED_ALGOS)}"
        )
    if algo == "bcrypt":
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    if algo == "argon2":
        return ph.hash(password)
    return _HASHLIB_ALGOS[algo](password.encode("utf-8")).hexdigest()


def detect_hash_algo(hash_str: str) -> Optional[str]:
    """Best-effort hash type detection.

    SHA-256 and SHA3-256 (and SHA-512/SHA3-512) have identical digest lengths,
    so length-only detection intentionally resolves to SHA-256/SHA-512.
    Use an explicit algorithm override when the SHA-3 family is required.
    """
    if not isinstance(hash_str, str):
        return None
    normalized = hash_str.strip()
    if not normalized:
        return None

    for pattern, algo in HASH_PATTERNS:
        if algo in {"sha3_256", "sha3_512"}:
            continue
        if re.fullmatch(pattern, normalized):
            return algo
    return None


def hash_password(password: str, algo: str, target_hash: str) -> bool:
    """
    Return True if `password` matches `target_hash` using the given algorithm.

    This mirrors the behavior from the original scripts but is side-effect free
    except for logging on unexpected errors.
    """
    if not isinstance(password, str) or not isinstance(target_hash, str):
        return False
    algo = algo.lower()
    target = target_hash.strip()
    if not target or algo not in SUPPORTED_ALGOS:
        return False
    try:
        if algo == "bcrypt":
            password_bytes = password.encode("utf-8")
            if len(password_bytes) > 72:
                return False
            try:
                return bcrypt.checkpw(password_bytes, target.encode("utf-8"))
            except ValueError:
                logging.debug("Skipping invalid bcrypt input/hash")
                return False
        if algo == "argon2":
            try:
                ph.verify(target, password)
                return True
            except argon2_exceptions.VerifyMismatchError:
                return False
            except (
                argon2_exceptions.InvalidHashError,
                argon2_exceptions.VerificationError,
            ):
                logging.debug("Skipping invalid argon2 hash")
                return False
        digest = _HASHLIB_ALGOS[algo](password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(
            digest.encode("ascii"),
            target.lower().encode("utf-8"),
        )
    except Exception:
        logging.exception("Hashing error for algo=%s", algo)
        return False


def _verify_worker(args: tuple[str, str, str]) -> Optional[str]:
    candidate, algo, target = args
    if hash_password(candidate, algo, target):
        return candidate
    return None


def _materialize_candidates(
    candidates: Iterable[str], max_candidates: Optional[int]
) -> tuple[list[str], int]:
    if max_candidates is not None:
        if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or max_candidates < 0:
            raise ValueError("max_candidates must be an integer >= 0")
        if max_candidates == 0:
            return [], 0
        base = list(itertools.islice(candidates, max_candidates))
    else:
        base = list(candidates)

    normalized = [
        str(item).strip()
        for item in base
        if item is not None and str(item).strip()
    ]
    return normalized, len(normalized)


@dataclass
class DictionaryAttackConfig:
    hash_to_crack: str
    algo: str
    candidates: Iterable[str]
    max_candidates: Optional[int] = None
    use_multiprocessing: bool = True
    chunk_size: int = 512


def run_dictionary_attack(config: DictionaryAttackConfig) -> Optional[str]:
    """
    Run a dictionary attack over an iterable of candidate passwords.

    This is the core engine; higher layers are responsible for loading
    wordlists from disk and providing an iterator of candidates.
    """
    hash_to_crack = config.hash_to_crack.strip()
    algo = config.algo.lower()
    chunk_size = _validate_chunk_size(config.chunk_size)

    candidate_list, total = _materialize_candidates(
        config.candidates, config.max_candidates
    )
    if not hash_to_crack or not candidate_list:
        return None

    if config.use_multiprocessing:
        task_args = ((c, algo, hash_to_crack) for c in candidate_list)
        with contextlib.closing(task_args):
            return _run_pool_search(
                _verify_worker,
                task_args,
                chunk_size=chunk_size,
                total=total,
                desc=f"[Dict:{algo}]",
            )

    for word in tqdm(
        candidate_list,
        total=total,
        desc=f"[Dict:{algo}]",
        disable=_progress_disabled(),
    ):
        if hash_password(word, algo, hash_to_crack):
            return word

    return None


def _generate_rule_variants(
    word: str,
    ruleset: Sequence[str],
    max_variants_per_word: int,
) -> list[str]:
    variants: list[str] = []
    seen: set[str] = set()
    base_variants: list[str] = []

    def push(value: str) -> None:
        if value and value not in seen:
            seen.add(value)
            variants.append(value)

    def push_base(value: str) -> None:
        if value and value not in base_variants:
            base_variants.append(value)
            push(value)

    base = word
    push_base(base)

    if "lower" in ruleset:
        push_base(base.lower())
    if "upper" in ruleset:
        push_base(base.upper())
    if "capitalize" in ruleset:
        push_base(base.capitalize())
    if "swapcase" in ruleset:
        push_base(base.swapcase())
    if "reverse" in ruleset:
        push_base(base[::-1])
    if "leet" in ruleset:
        push_base(base.translate(LEET_TABLE))
        push_base(base.lower().translate(LEET_TABLE))

    if any(rule in ruleset for rule in ("append_digits", "prepend_digits", "append_symbols")):
        affix_bases = list(base_variants)
        for root in affix_bases:
            if "append_digits" in ruleset:
                for i in range(0, 100):
                    push(f"{root}{i}")
                    if len(variants) >= max_variants_per_word:
                        return variants[:max_variants_per_word]
            if "prepend_digits" in ruleset:
                for i in range(0, 100):
                    push(f"{i}{root}")
                    if len(variants) >= max_variants_per_word:
                        return variants[:max_variants_per_word]
            if "append_symbols" in ruleset:
                for symbol in ("!", "@", "#", "$"):
                    push(f"{root}{symbol}")
                    if len(variants) >= max_variants_per_word:
                        return variants[:max_variants_per_word]

    return variants[:max_variants_per_word]


@dataclass
class RuleAttackConfig:
    hash_to_crack: str
    algo: str
    base_words: Iterable[str]
    ruleset: Sequence[str] = DEFAULT_RULESET
    max_candidates: Optional[int] = None
    max_variants_per_word: int = 48
    use_multiprocessing: bool = True
    chunk_size: int = 256


def _iter_rule_candidates(config: RuleAttackConfig) -> Iterable[str]:
    if config.max_variants_per_word <= 0:
        return
    if config.max_candidates is not None and config.max_candidates <= 0:
        return
    produced = 0
    for word in config.base_words:
        if word is None:
            continue
        base = str(word).strip()
        if not base:
            continue
        variants = _generate_rule_variants(
            base, config.ruleset, config.max_variants_per_word
        )
        for variant in variants:
            yield variant
            produced += 1
            if config.max_candidates is not None and produced >= config.max_candidates:
                return


def run_rule_attack(config: RuleAttackConfig) -> Optional[str]:
    if config.max_candidates is not None:
        if (
            isinstance(config.max_candidates, bool)
            or not isinstance(config.max_candidates, int)
            or config.max_candidates < 0
        ):
            raise ValueError("max_candidates must be an integer >= 0")
    chunk_size = _validate_chunk_size(config.chunk_size)
    hash_to_crack = config.hash_to_crack.strip()
    algo = config.algo.lower()
    if (
        not hash_to_crack
        or config.max_variants_per_word <= 0
        or config.max_candidates == 0
    ):
        return None

    total = config.max_candidates
    iterable = _iter_rule_candidates(config)

    with contextlib.closing(iterable):
        if config.use_multiprocessing:
            task_args = ((c, algo, hash_to_crack) for c in iterable)
            with contextlib.closing(task_args):
                return _run_pool_search(
                    _verify_worker,
                    task_args,
                    chunk_size=chunk_size,
                    total=total,
                    desc=f"[Rules:{algo}]",
                )

        for candidate in tqdm(
            iterable,
            total=total,
            desc=f"[Rules:{algo}]",
            disable=_progress_disabled(),
        ):
            if hash_password(candidate, algo, hash_to_crack):
                return candidate

    return None


@dataclass
class MaskAttackConfig:
    hash_to_crack: str
    algo: str
    masks: Sequence[str]
    max_candidates: Optional[int] = 200_000
    use_multiprocessing: bool = True
    chunk_size: int = 512


def _mask_to_charsets(mask: str) -> list[str]:
    charsets: list[str] = []
    idx = 0
    while idx < len(mask):
        if mask[idx] == "?" and idx + 1 < len(mask):
            token = f"?{mask[idx + 1]}"
            if token in MASK_TOKENS:
                charsets.append(MASK_TOKENS[token])
                idx += 2
                continue
        charsets.append(mask[idx])
        idx += 1
    return charsets


def _estimate_mask_space(charsets: list[str]) -> int:
    total = 1
    for charset in charsets:
        total *= len(charset)
        if total > 1_000_000_000:
            return total
    return total


def _iter_mask_candidates(
    masks: Sequence[str],
    max_candidates: Optional[int],
) -> Iterable[str]:
    if max_candidates is not None and max_candidates <= 0:
        return
    produced = 0
    for mask in masks:
        charsets = _mask_to_charsets(mask)
        if not charsets:
            continue
        for combo in itertools.product(*charsets):
            yield "".join(combo)
            produced += 1
            if max_candidates is not None and produced >= max_candidates:
                return


def run_mask_attack(config: MaskAttackConfig) -> Optional[str]:
    if config.max_candidates is not None:
        if (
            isinstance(config.max_candidates, bool)
            or not isinstance(config.max_candidates, int)
            or config.max_candidates < 0
        ):
            raise ValueError("max_candidates must be an integer >= 0")
    chunk_size = _validate_chunk_size(config.chunk_size)
    hash_to_crack = config.hash_to_crack.strip()
    algo = config.algo.lower()
    if not config.masks or not hash_to_crack or config.max_candidates == 0:
        return None

    total = config.max_candidates
    if total is None:
        total = 0
        for mask in config.masks:
            total += _estimate_mask_space(_mask_to_charsets(mask))
        if total <= 0 or total > 5_000_000_000:
            total = None

    iterable = _iter_mask_candidates(config.masks, config.max_candidates)

    with contextlib.closing(iterable):
        if config.use_multiprocessing:
            task_args = ((c, algo, hash_to_crack) for c in iterable)
            with contextlib.closing(task_args):
                return _run_pool_search(
                    _verify_worker,
                    task_args,
                    chunk_size=chunk_size,
                    total=total,
                    desc=f"[Mask:{algo}]",
                )

        for candidate in tqdm(
            iterable,
            total=total,
            desc=f"[Mask:{algo}]",
            disable=_progress_disabled(),
        ):
            if hash_password(candidate, algo, hash_to_crack):
                return candidate

    return None


@dataclass
class BruteForceConfig:
    hash_to_crack: str
    algo: str
    max_length: int = 5
    charset: str = string.ascii_letters + string.digits + string.punctuation
    use_multiprocessing: bool = True
    chunk_size: int = 512


def _brute_worker(args: tuple[str, str, str]) -> Optional[str]:
    guess, algo, target = args
    if hash_password(guess, algo, target):
        return guess
    return None


def run_bruteforce_attack(config: BruteForceConfig) -> Optional[str]:
    """
    Run a brute-force attack according to the given configuration.

    This is a slightly generalized version of the original `brute_force_crack`.
    """
    if (
        isinstance(config.max_length, bool)
        or not isinstance(config.max_length, int)
        or config.max_length < 1
    ):
        raise ValueError("max_length must be an integer >= 1")
    chunk_size = _validate_chunk_size(config.chunk_size)
    if not config.charset:
        raise ValueError("charset must not be empty")

    charset = "".join(dict.fromkeys(config.charset))
    algo = config.algo.lower()
    hash_to_crack = config.hash_to_crack.strip()
    if not hash_to_crack:
        return None

    if config.use_multiprocessing:
        from multiprocessing import Pool

        pool = Pool(processes=_worker_count())
        completed = False
        try:
            for length in range(1, config.max_length + 1):
                combos = itertools.product(charset, repeat=length)
                task_args = (("".join(c), algo, hash_to_crack) for c in combos)
                with contextlib.closing(task_args):
                    for result in tqdm(
                        pool.imap_unordered(
                            _brute_worker, task_args, chunksize=chunk_size
                        ),
                        desc=f"[Brute:{length}:{algo}]",
                        disable=_progress_disabled(),
                    ):
                        if result:
                            pool.terminate()
                            return result
            completed = True
            pool.close()
            return None
        finally:
            if not completed:
                pool.terminate()
            pool.join()

    for length in range(1, config.max_length + 1):
        combos = itertools.product(charset, repeat=length)
        task_args = (("".join(c), algo, hash_to_crack) for c in combos)
        with contextlib.closing(task_args):
            for args in tqdm(
                task_args,
                desc=f"[Brute:{length}:{algo}][NoMP]",
                disable=_progress_disabled(),
            ):
                result = _brute_worker(args)
                if result:
                    return result

    return None