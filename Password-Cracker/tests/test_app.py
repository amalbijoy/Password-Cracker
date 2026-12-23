import hashlib

import pytest

from cracker.app import (
    CrackJobConfig,
    CrackJobResult,
    list_wordlists,
    load_hashes_from_file,
    run_crack_job,
    write_results,
)
from cracker.security import (
    InvalidConfigError,
    InvalidPathError,
    resolve_safe_path,
    resolve_wordlist_path,
)


def test_run_crack_job_with_small_wordlist(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "rockyou.txt"
    hashes_path = tmp_path / "hashes.txt"

    password = "secret"
    target_hash = hashlib.md5(password.encode()).hexdigest()

    wordlist_path.write_text(f"{password}\nother\n", encoding="latin-1")
    hashes_path.write_text(f"{target_hash}\n", encoding="utf-8")

    config = CrackJobConfig(
        hashes=[target_hash],
        wordlist_path="wordlist/rockyou.txt",
        max_bruteforce_length=3,
        use_multiprocessing=False,
        max_wordlist_lines=None,
        output_dir=str(tmp_path / "results"),
    )

    result = run_crack_job(config)
    assert result.cracked == [(target_hash, password)]
    assert result.failed == []


def test_write_results_creates_expected_files(tmp_path):
    output_dir = tmp_path / "out"
    result = CrackJobResult(
        cracked=[("h1", "p1"), ("h2", "p2")],
        failed=["h3", "h4"],
    )

    write_results(str(output_dir), result)

    cracked_path = output_dir / "cracked_results.txt"
    failed_path = output_dir / "failed_attempts.txt"

    assert cracked_path.exists()
    assert failed_path.exists()

    cracked_content = cracked_path.read_text(encoding="utf-8").strip().splitlines()
    failed_content = failed_path.read_text(encoding="utf-8").strip().splitlines()

    assert "h1 -> p1" in cracked_content
    assert "h2 -> p2" in cracked_content
    assert "h3" in failed_content
    assert "h4" in failed_content


def test_list_wordlists_and_load_hashes_from_file(tmp_path, monkeypatch):
    # Create a fake wordlist directory and ensure it is discovered.
    base_dir = tmp_path
    wordlist_file = base_dir / "mylist.lst"
    wordlist_file.write_text("one\ntwo\nthree\n", encoding="latin-1")

    files = list_wordlists(base_dir=str(base_dir))
    # list_wordlists always prefixes entries with "wordlist/" regardless of base_dir.
    assert any("wordlist/mylist.lst" in f for f in files)

    # Now test load_hashes_from_file separately.
    monkeypatch.chdir(tmp_path)
    hashes_file = tmp_path / "hashes.txt"
    hashes_file.write_text("h1\n\nh2\n", encoding="utf-8")

    hashes = load_hashes_from_file("hashes.txt")
    assert hashes == ["h1", "h2"]


def test_run_crack_job_rejects_external_wordlist(tmp_path):
    wordlist_path = tmp_path / "external.txt"
    wordlist_path.write_text("secret\n", encoding="latin-1")

    password = "secret"
    target_hash = hashlib.md5(password.encode()).hexdigest()

    config = CrackJobConfig(
        hashes=[target_hash],
        wordlist_path=str(wordlist_path),
        max_bruteforce_length=2,
        use_multiprocessing=False,
    )

    with pytest.raises(InvalidPathError):
        run_crack_job(config)


def test_write_results_removes_stale_files(tmp_path):
    output_dir = tmp_path / "out"
    write_results(
        str(output_dir),
        CrackJobResult(cracked=[("h1", "p1")], failed=["h2"]),
    )
    assert (output_dir / "cracked_results.txt").exists()
    assert (output_dir / "failed_attempts.txt").exists()

    write_results(str(output_dir), CrackJobResult(cracked=[("h3", "p3")], failed=[]))
    assert (output_dir / "cracked_results.txt").exists()
    assert not (output_dir / "failed_attempts.txt").exists()

    write_results(str(output_dir), CrackJobResult(cracked=[], failed=["h4"]))
    assert not (output_dir / "cracked_results.txt").exists()
    assert (output_dir / "failed_attempts.txt").exists()


def test_list_wordlists_sorted_and_skips_directories(tmp_path):
    (tmp_path / "z.txt").write_text("z\n", encoding="utf-8")
    (tmp_path / "a.LST").write_text("a\n", encoding="utf-8")
    (tmp_path / "dir.txt").mkdir()

    assert list_wordlists(base_dir=str(tmp_path)) == ["wordlist/a.LST", "wordlist/z.txt"]


def test_run_crack_job_sha3_override_and_empty_common_passwords(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    (wordlist_dir / "rockyou.txt").write_text("onlyword\n", encoding="latin-1")

    sha3_hash = hashlib.sha3_256(b"password").hexdigest()
    result_empty_common = run_crack_job(
        CrackJobConfig(
            hashes=[sha3_hash],
            wordlist_path="wordlist/rockyou.txt",
            algo_override="sha3_256",
            attack_order=["dictionary"],
            enable_rules=False,
            common_passwords=[],
            use_multiprocessing=False,
        )
    )
    assert result_empty_common.cracked == []
    assert result_empty_common.failed == [sha3_hash]

    result_default_common = run_crack_job(
        CrackJobConfig(
            hashes=[sha3_hash],
            wordlist_path="wordlist/rockyou.txt",
            algo_override="sha3_256",
            attack_order=["dictionary"],
            enable_rules=False,
            use_multiprocessing=False,
        )
    )
    assert result_default_common.cracked == [(sha3_hash, "password")]


def test_run_crack_job_config_validation(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    (wordlist_dir / "rockyou.txt").write_text("secret\n", encoding="latin-1")

    with pytest.raises(InvalidConfigError):
        run_crack_job(
            CrackJobConfig(
                hashes=["abc"],
                wordlist_path="wordlist/rockyou.txt",
                max_wordlist_lines=-1,
                use_multiprocessing=False,
            )
        )
    with pytest.raises(InvalidConfigError):
        run_crack_job(
            CrackJobConfig(
                hashes=["abc"],
                wordlist_path="wordlist/rockyou.txt",
                max_bruteforce_length=True,  # type: ignore[arg-type]
                use_multiprocessing=False,
            )
        )
    with pytest.raises(InvalidConfigError):
        run_crack_job(
            CrackJobConfig(
                hashes=["abc"],
                wordlist_path="wordlist/rockyou.txt",
                algo_override=123,  # type: ignore[arg-type]
                use_multiprocessing=False,
            )
        )
    with pytest.raises(InvalidConfigError):
        run_crack_job(
            CrackJobConfig(
                hashes=[None],  # type: ignore[list-item]
                wordlist_path="wordlist/rockyou.txt",
                use_multiprocessing=False,
            )
        )


def test_security_blocks_symlink_escape_null_byte_and_directory(tmp_path, monkeypatch):
    base = tmp_path / "app"
    wl_dir = base / "wordlist"
    wl_dir.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")

    symlink = wl_dir / "escape.txt"
    symlink.symlink_to(outside)
    with pytest.raises(InvalidPathError):
        resolve_wordlist_path(str(symlink), base_dir=str(base))

    fake_dir = wl_dir / "dir.txt"
    fake_dir.mkdir()
    with pytest.raises(InvalidPathError):
        resolve_wordlist_path(str(fake_dir), base_dir=str(base))

    with pytest.raises(InvalidPathError):
        resolve_safe_path("bad\x00path.txt", base_dir=str(base))

    with pytest.raises(InvalidPathError):
        resolve_safe_path("", base_dir=str(base))

    def raise_value_error(_paths):
        raise ValueError("Paths don't have the same drive")

    monkeypatch.setattr("cracker.security.os.path.commonpath", raise_value_error)
    valid = wl_dir / "valid.txt"
    valid.write_text("ok\n", encoding="utf-8")
    with pytest.raises(InvalidPathError):
        resolve_safe_path(str(valid), base_dir=str(base))


