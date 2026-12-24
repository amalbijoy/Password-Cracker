import hashlib
import importlib.util
import logging
import os
from pathlib import Path

import pytest

from cracker import api, tools
from cracker import cli as cli_mod
from cracker.security import InvalidConfigError


def test_cli_single_hash_flow(tmp_path, monkeypatch):
    """
    Simulate an end-to-end CLI run for a single hash, using a tiny
    local wordlist so the test stays fast and deterministic.
    """
    # Run CLI from an isolated working directory with a small wordlist.
    monkeypatch.chdir(tmp_path)

    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "rockyou.txt"

    password = "secret"
    target_hash = hashlib.md5(password.encode()).hexdigest()
    wordlist_path.write_text(f"{password}\nother\n", encoding="latin-1")

    # Prepare fake user input sequence:
    # 1) choose single-hash mode
    # 2) provide the hash
    # 3) accept default wordlist (blank input)
    # 4) provide max brute-force length (won't be used because dict finds it)
    inputs = iter(["s", target_hash, "", "5"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    output_dir = tmp_path / "results"
    exit_code = cli_mod.main(["--output-dir", str(output_dir), "--no-mp"])

    assert exit_code == 0
    cracked_path = output_dir / "cracked_results.txt"
    assert cracked_path.exists()
    content = cracked_path.read_text(encoding="utf-8")
    assert password in content


def test_cli_watch_invokes_watch_folder(monkeypatch):
    """
    Ensure that --watch wiring passes the correct parameters to tools.watch_folder.
    """
    called = {}

    def fake_watch_folder(**kwargs):
        called.update(kwargs)

    monkeypatch.setattr(tools, "watch_folder", fake_watch_folder)

    exit_code = cli_mod.main(["--watch", "--watch-folder", "somefolder", "--no-mp"])
    assert exit_code == 0

    assert called["folder"] == "somefolder"
    assert called["wordlist"] == "wordlist/rockyou.txt"
    assert called["max_bruteforce_length"] == 5
    # no-mp -> use_multiprocessing=False
    assert called["use_multiprocessing"] is False
    assert called["enable_rules"] is True
    assert called["enable_mask"] is False


def test_api_crack_single_hash(tmp_path, monkeypatch):
    """
    Use Flask's test client to verify that POST /crack can successfully
    crack a single hash with a small custom wordlist.
    """
    monkeypatch.chdir(tmp_path)

    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "api_list.txt"

    password = "secret"
    target_hash = hashlib.md5(password.encode()).hexdigest()
    wordlist_path.write_text(f"{password}\nother\n", encoding="latin-1")

    client = api.app.test_client()
    resp = client.post(
        "/crack",
        json={
            "hash": target_hash,
            "wordlist": str(wordlist_path),
            "maxlen": 5,
            "use_multiprocessing": False,
        },
    )

    assert resp.status_code == 200
    data = resp.get_json()
    assert any(item["password"] == password for item in data["cracked"])
    assert data["failed"] == []


def test_api_crack_missing_hash_returns_400():
    client = api.app.test_client()
    resp = client.post("/crack", json={})
    assert resp.status_code == 400
    data = resp.get_json()
    assert "error" in data


def test_watch_folder_processes_new_file_and_writes_results(tmp_path, monkeypatch):
    """
    Run watch_folder in a controlled way by forcing the polling loop to stop
    after the first sleep, and assert that a result directory was created.
    """
    monkeypatch.chdir(tmp_path)

    incoming_dir = tmp_path / "incoming"
    incoming_dir.mkdir()

    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "rockyou.txt"

    password = "secret"
    target_hash = hashlib.md5(password.encode()).hexdigest()
    wordlist_path.write_text(f"{password}\nother\n", encoding="latin-1")

    hash_file = incoming_dir / "job1.txt"
    hash_file.write_text(f"{target_hash}\n", encoding="utf-8")

    output_root = tmp_path / "watch_results"

    class StopWatch(Exception):
        pass

    def fake_sleep(_seconds):
        raise StopWatch()

    # Cause the watcher loop to exit after the first sleep call.
    monkeypatch.setattr(tools.time, "sleep", fake_sleep)

    with pytest.raises(StopWatch):
        tools.watch_folder(
            folder=str(incoming_dir),
            wordlist=str(wordlist_path),
            max_bruteforce_length=5,
            use_multiprocessing=False,
            poll_interval=0.0,
            output_root=str(output_root),
        )

    # After the first iteration, a results subdirectory should have been created.
    subdirs = [p for p in output_root.iterdir() if p.is_dir()]
    assert subdirs, "Expected at least one results directory to be created"
    cracked_files = [
        p / "cracked_results.txt" for p in subdirs if (p / "cracked_results.txt").exists()
    ]
    assert cracked_files, "Expected cracked_results.txt in at least one results directory"
    content = cracked_files[0].read_text(encoding="utf-8")
    assert password in content


def test_cli_closes_logging_handler_and_validates_args(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    (wordlist_dir / "rockyou.txt").write_text("secret\n", encoding="latin-1")

    root_logger = logging.getLogger()
    before_handlers = list(root_logger.handlers)

    target_hash = hashlib.md5(b"secret").hexdigest()
    out_dir = tmp_path / "out"
    assert (
        cli_mod.main(
            [
                "--hash",
                target_hash,
                "--wordlist",
                "wordlist/rockyou.txt",
                "--maxlen",
                "5",
                "--output-dir",
                str(out_dir),
                "--no-mp",
            ]
        )
        == 0
    )
    assert list(root_logger.handlers) == before_handlers
    assert (out_dir / "debug.log").exists()

    bad_out = tmp_path / "should_not_exist"
    assert cli_mod.main(["--max-lines", "-1", "--output-dir", str(bad_out)]) == 1
    assert cli_mod.main(["--maxlen", "0", "--output-dir", str(bad_out)]) == 1
    assert not bad_out.exists()


def test_cli_interactive_max_length_and_interrupts(tmp_path, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "0")
    assert cli_mod._interactive_max_length() == 5
    monkeypatch.setattr("builtins.input", lambda _: "-2")
    assert cli_mod._interactive_max_length() == 5

    monkeypatch.chdir(tmp_path)
    out_dir = tmp_path / "out"

    def raise_eof(_prompt):
        raise EOFError()

    monkeypatch.setattr("builtins.input", raise_eof)
    assert cli_mod.main(["--output-dir", str(out_dir)]) == 1

    def raise_interrupt(**_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(tools, "watch_folder", raise_interrupt)
    assert cli_mod.main(["--watch"]) == 130


def test_cli_watch_forwards_algo_and_output_dir(monkeypatch):
    called = {}

    def fake_watch_folder(**kwargs):
        called.update(kwargs)

    monkeypatch.setattr(tools, "watch_folder", fake_watch_folder)
    assert (
        cli_mod.main(
            [
                "--watch",
                "--algo",
                "sha3_256",
                "--output-dir",
                "watch_out",
                "--no-mp",
            ]
        )
        == 0
    )
    assert called["algo_override"] == "sha3_256"
    assert called["output_root"] == "watch_out"


def test_cli_ignores_non_dict_resume_file(tmp_path):
    (tmp_path / cli_mod.RESUME_FILENAME).write_text("[]", encoding="utf-8")
    assert cli_mod._load_resume(str(tmp_path)) is None


def test_api_validation_algo_and_json_error_handlers(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "api_list.txt"
    wordlist_path.write_text("secret\n", encoding="latin-1")

    client = api.app.test_client()

    # Non-string / None entries in hashes rejected
    for bad_payload in (
        {"hashes": [None], "wordlist": str(wordlist_path)},
        {"hashes": [123], "wordlist": str(wordlist_path)},
        {"hashes": "not-a-list", "wordlist": str(wordlist_path)},
        {"hash": 123, "wordlist": str(wordlist_path)},
        {"hash_file": 123, "wordlist": str(wordlist_path)},
        {"hash": "abc", "wordlist": 123},
        {"hash": "abc", "wordlist": str(wordlist_path), "use_multiprocessing": "false"},
        {"hash": "abc", "wordlist": str(wordlist_path), "maxlen": "bad"},
        {"hash": "abc", "wordlist": str(wordlist_path), "maxlen": True},
        {"hash": "abc", "wordlist": str(wordlist_path), "max_wordlist_lines": -1},
        {"hash": "abc", "wordlist": str(wordlist_path), "mask_patterns": 123},
        {"hash": "abc", "wordlist": str(wordlist_path), "algo": "bogus"},
        {"hash": "abc", "wordlist": str(wordlist_path), "algo": 123},
        ["not-an-object"],
    ):
        resp = client.post("/crack", json=bad_payload)
        assert resp.status_code == 400, bad_payload
        assert resp.is_json

    # Explicit SHA3-256 override works
    sha3_hash = hashlib.sha3_256(b"secret").hexdigest()
    ok_resp = client.post(
        "/crack",
        json={
            "hash": sha3_hash,
            "algo": "sha3_256",
            "wordlist": str(wordlist_path),
            "attack_order": ["dictionary"],
            "use_multiprocessing": False,
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.get_json()["cracked"] == [{"hash": sha3_hash, "password": "secret"}]

    # Non-local request rejected (including missing REMOTE_ADDR)
    for remote in ("10.0.0.1", None):
        resp = client.post("/crack", json={}, environ_base={"REMOTE_ADDR": remote})
        assert resp.status_code == 403
        assert resp.is_json

    # 404 returns JSON rather than HTML
    not_found = client.get("/does-not-exist")
    assert not_found.status_code == 404
    assert not_found.is_json

    # Non-boolean external path override flags rejected
    for bad_flag_payload in (
        {"hash": "abc", "wordlist": str(wordlist_path), "allow_external_wordlist": "true"},
        {"hash": "abc", "wordlist": str(wordlist_path), "allow_external_hash_file": 1},
    ):
        resp = client.post("/crack", json=bad_flag_payload)
        assert resp.status_code == 400, bad_flag_payload
        assert resp.is_json

    # Unexpected 500 returns JSON without HTML traceback
    def boom(_cfg):
        raise RuntimeError("sensitive internal detail")

    monkeypatch.setattr(api, "run_crack_job", boom)
    err_resp = client.post(
        "/crack",
        json={"hash": sha3_hash, "wordlist": str(wordlist_path), "use_multiprocessing": False},
    )
    assert err_resp.status_code == 500
    assert err_resp.is_json
    assert err_resp.get_json() == {"error": "Internal error"}


def test_api_external_paths_refused_by_default_and_gated_by_env(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    wordlist_dir = workspace / "wordlist"
    wordlist_dir.mkdir(parents=True)
    local_wordlist = wordlist_dir / "local.txt"
    local_wordlist.write_text("secret\n", encoding="latin-1")

    external_dir = tmp_path / "external"
    external_dir.mkdir()
    external_wordlist = external_dir / "outside_words.txt"
    external_wordlist.write_text("extpass\n", encoding="latin-1")

    local_hash = hashlib.md5(b"secret").hexdigest()
    ext_hash = hashlib.md5(b"extpass").hexdigest()

    external_hash_file = external_dir / "outside_hashes.txt"
    external_hash_file.write_text(f"{local_hash}\n", encoding="utf-8")

    external_combo_hash_file = external_dir / "outside_combo_hashes.txt"
    external_combo_hash_file.write_text(f"{ext_hash}\n", encoding="utf-8")

    monkeypatch.chdir(workspace)
    monkeypatch.delenv(api.ALLOW_EXTERNAL_PATHS_ENV, raising=False)

    client = api.app.test_client()

    # Default (env unset): request with allow_external_wordlist=True is refused (403)
    resp = client.post(
        "/crack",
        json={
            "hash": ext_hash,
            "wordlist": str(external_wordlist),
            "allow_external_wordlist": True,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 403
    assert resp.is_json
    assert api.ALLOW_EXTERNAL_PATHS_ENV in resp.get_json()["error"]

    # Default (env unset): request with allow_external_hash_file=True is refused (403)
    resp = client.post(
        "/crack",
        json={
            "hash_file": str(external_hash_file),
            "wordlist": "wordlist/local.txt",
            "allow_external_hash_file": True,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 403
    assert resp.is_json
    assert api.ALLOW_EXTERNAL_PATHS_ENV in resp.get_json()["error"]

    # Default (env unset): external paths without override flags are blocked (400)
    resp = client.post(
        "/crack",
        json={
            "hash": ext_hash,
            "wordlist": str(external_wordlist),
            "attack_order": ["dictionary"],
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 400
    assert resp.is_json

    resp = client.post(
        "/crack",
        json={
            "hash_file": str(external_hash_file),
            "wordlist": "wordlist/local.txt",
            "attack_order": ["dictionary"],
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 400
    assert resp.is_json

    # Explicit False flags with workspace files still succeed when env is unset
    resp = client.post(
        "/crack",
        json={
            "hash": local_hash,
            "wordlist": "wordlist/local.txt",
            "allow_external_wordlist": False,
            "allow_external_hash_file": False,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["cracked"] == [{"hash": local_hash, "password": "secret"}]

    # Non-"1" env var values keep external path overrides disabled
    for disabled_val in ("", "0", "false", "true", "yes"):
        monkeypatch.setenv(api.ALLOW_EXTERNAL_PATHS_ENV, disabled_val)
        resp = client.post(
            "/crack",
            json={
                "hash": ext_hash,
                "wordlist": str(external_wordlist),
                "allow_external_wordlist": True,
                "attack_order": ["dictionary"],
                "use_multiprocessing": False,
            },
        )
        assert resp.status_code == 403, f"Expected 403 for env={disabled_val!r}"

    # Explicit opt-in: CRACKER_ALLOW_EXTERNAL_PATHS=1
    monkeypatch.setenv(api.ALLOW_EXTERNAL_PATHS_ENV, "1")

    # Even when server opts in, omitting the per-request flag still blocks external paths
    resp = client.post(
        "/crack",
        json={
            "hash": ext_hash,
            "wordlist": str(external_wordlist),
            "attack_order": ["dictionary"],
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 400

    resp = client.post(
        "/crack",
        json={
            "hash_file": str(external_hash_file),
            "wordlist": "wordlist/local.txt",
            "attack_order": ["dictionary"],
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 400

    # With server opt-in + allow_external_wordlist=True, external wordlist succeeds
    resp = client.post(
        "/crack",
        json={
            "hash": ext_hash,
            "wordlist": str(external_wordlist),
            "allow_external_wordlist": True,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json() == {
        "cracked": [{"hash": ext_hash, "password": "extpass"}],
        "failed": [],
    }

    # With server opt-in + allow_external_hash_file=True, external hash file succeeds
    resp = client.post(
        "/crack",
        json={
            "hash_file": str(external_hash_file),
            "wordlist": "wordlist/local.txt",
            "allow_external_hash_file": True,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json() == {
        "cracked": [{"hash": local_hash, "password": "secret"}],
        "failed": [],
    }

    # Both external hash file and external wordlist succeed when both flags are set
    resp = client.post(
        "/crack",
        json={
            "hash_file": str(external_combo_hash_file),
            "wordlist": str(external_wordlist),
            "allow_external_hash_file": True,
            "allow_external_wordlist": True,
            "attack_order": ["dictionary"],
            "enable_rules": False,
            "use_multiprocessing": False,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json() == {
        "cracked": [{"hash": ext_hash, "password": "extpass"}],
        "failed": [],
    }

    # Non-local clients remain blocked even when server opts into external paths
    resp = client.post(
        "/crack",
        json={
            "hash": ext_hash,
            "wordlist": str(external_wordlist),
            "allow_external_wordlist": True,
        },
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
    )
    assert resp.status_code == 403
    assert resp.get_json() == {"error": "Local requests only"}


def test_watch_folder_skips_dirs_sorts_validates_and_avoids_collisions(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(InvalidConfigError):
        tools.watch_folder(folder=str(tmp_path / "in"), poll_interval=-1.0)
    with pytest.raises(InvalidConfigError):
        tools.watch_folder(folder=str(tmp_path / "in"), poll_interval=float("nan"))
    with pytest.raises(InvalidConfigError):
        tools.watch_folder(folder=str(tmp_path / "in"), max_rule_variants_per_word=0)

    output_root = tmp_path / "watch_out"
    d1 = tools._create_unique_output_dir(str(output_root), "20260101_000000_job")
    d2 = tools._create_unique_output_dir(str(output_root), "20260101_000000_job")
    assert d1 != d2

    incoming_dir = tmp_path / "incoming"
    incoming_dir.mkdir()
    (incoming_dir / "folder.txt").mkdir()
    (incoming_dir / "b.txt").write_text(f"{hashlib.sha3_256(b'secret').hexdigest()}\n", encoding="utf-8")
    (incoming_dir / "a.txt").write_text(f"{hashlib.sha3_256(b'secret').hexdigest()}\n", encoding="utf-8")

    wordlist_dir = tmp_path / "wordlist"
    wordlist_dir.mkdir()
    wordlist_path = wordlist_dir / "rockyou.txt"
    wordlist_path.write_text("secret\n", encoding="latin-1")

    seen_order = []
    orig_run = tools.run_crack_job

    def spy_run(cfg):
        seen_order.append(os.path.basename(cfg.output_dir))
        return orig_run(cfg)

    class StopWatch(Exception):
        pass

    monkeypatch.setattr(tools, "run_crack_job", spy_run)
    monkeypatch.setattr(tools.time, "sleep", lambda _s: (_ for _ in ()).throw(StopWatch()))

    with pytest.raises(StopWatch):
        tools.watch_folder(
            folder=str(incoming_dir),
            wordlist=str(wordlist_path),
            algo_override="sha3_256",
            attack_order=["dictionary"],
            enable_rules=False,
            use_multiprocessing=False,
            poll_interval=0.0,
            output_root=str(output_root / "run"),
        )

    assert len(seen_order) == 2
    assert seen_order[0].endswith("_a")
    assert seen_order[1].endswith("_b")


def test_install_helpers_symlinks_and_broken_venv(tmp_path):
    install_path = Path(__file__).resolve().parent.parent / "install.py"
    spec = importlib.util.spec_from_file_location("install_mod", install_path)
    assert spec and spec.loader
    install_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(install_mod)

    missing_venv = tmp_path / "missing"
    assert install_mod.is_venv_broken(str(missing_venv)) is False

    # Broken symlink is detected and unlinked cleanly
    broken_link = tmp_path / "broken_venv"
    broken_link.symlink_to(tmp_path / "nonexistent_target")
    assert install_mod.is_venv_broken(str(broken_link)) is True
    install_mod.clean_virtualenv(str(broken_link))
    assert not broken_link.is_symlink()

    # Valid symlink is unlinked without touching target directory
    target_dir = tmp_path / "real_target"
    target_dir.mkdir()
    sentinel = target_dir / "keep.txt"
    sentinel.write_text("safe", encoding="utf-8")
    valid_link = tmp_path / "symlink_venv"
    valid_link.symlink_to(target_dir)
    install_mod.clean_virtualenv(str(valid_link))
    assert not valid_link.is_symlink()
    assert sentinel.exists()

    # Missing python (even when pip exists) is treated as broken
    venv_dir = tmp_path / "partial_venv"
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    bin_dir.mkdir(parents=True)
    pip_exe = Path(install_mod.get_venv_executable(str(venv_dir), "pip"))
    pip_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    pip_exe.chmod(0o755)
    assert install_mod.is_venv_broken(str(venv_dir)) is True

    # Both python and pip present & executable -> healthy
    py_exe = Path(install_mod.get_venv_executable(str(venv_dir), "python"))
    py_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    py_exe.chmod(0o755)
    assert install_mod.is_venv_broken(str(venv_dir)) is False

    # Non-directory regular file refuses removal
    regular_file = tmp_path / "not_a_dir"
    regular_file.write_text("x", encoding="utf-8")
    with pytest.raises(RuntimeError):
        install_mod.clean_virtualenv(str(regular_file))


