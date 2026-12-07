"""Unit tests for the two-phase SHA-256 atomic patch engine."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from gemini_win_mcp.patcher import (
    AmbiguousMatchError,
    FileTooLargeError,
    HashMismatchError,
    InvalidPatchTokenError,
    PatchEngine,
    TargetNotFoundError,
    TokenExpiredError,
    read_text_lines_with_hash,
    sha256_file,
)


def test_read_text_lines_with_hash_ranges_and_tail(tmp_path: Path) -> None:
    target = tmp_path / "sample.md"
    target.write_text("line1\nline2\nline3\nline4\n", encoding="utf-8", newline="\n")

    r_range = read_text_lines_with_hash(target, start_line=2, end_line=3)
    assert r_range.total_lines == 4
    assert r_range.start_line == 2
    assert r_range.end_line == 3
    assert r_range.content == "line2\nline3\n"
    assert r_range.sha256 == sha256_file(target)
    assert r_range.truncated is False

    r_tail = read_text_lines_with_hash(target, tail_lines=2)
    assert r_tail.start_line == 3
    assert r_tail.end_line == 4
    assert r_tail.content == "line3\nline4\n"

    # Also verify CRLF bytes are preserved verbatim when reading Windows files.
    crlf_file = tmp_path / "windows_crlf.md"
    crlf_file.write_bytes(b"a\r\nb\r\nc\r\n")
    r_crlf = read_text_lines_with_hash(crlf_file, start_line=2, end_line=2)
    assert r_crlf.content == "b\r\n"


def test_two_phase_patch_preserves_windows_crlf(tmp_path: Path) -> None:
    target = tmp_path / "crlf_note.md"
    target.write_bytes(b"line1\r\nline2\r\nline3\r\n")
    initial_sha = sha256_file(target)

    engine = PatchEngine()
    preview = engine.preview_patch(
        target,
        old_text="line1\nline2",
        new_text="line1\nline2_updated",
        expected_sha256=initial_sha,
    )
    engine.commit_patch(patch_id=preview.patch_id, expected_sha256=initial_sha)

    assert target.read_bytes() == b"line1\r\nline2_updated\r\nline3\r\n"


def test_two_phase_patch_happy_path_and_utf8(tmp_path: Path) -> None:
    target = tmp_path / "note.md"
    target.write_text("# 标题\n旧内容\n结尾\n", encoding="utf-8")
    initial = read_text_lines_with_hash(target)

    engine = PatchEngine(ttl_seconds=60)
    preview = engine.preview_patch(
        target,
        old_text="旧内容",
        new_text="新内容（已更新）",
        expected_sha256=initial.sha256,
    )
    assert "-旧内容" in preview.diff
    assert "+新内容（已更新）" in preview.diff
    # Preview must NOT modify the file on disk.
    assert target.read_text(encoding="utf-8") == "# 标题\n旧内容\n结尾\n"

    result = engine.commit_patch(
        patch_id=preview.patch_id,
        expected_sha256=initial.sha256,
    )
    assert result.previous_sha256 == initial.sha256
    assert result.new_sha256 == preview.new_sha256
    assert target.read_text(encoding="utf-8") == "# 标题\n新内容（已更新）\n结尾\n"
    assert sha256_file(target) == result.new_sha256


def test_preview_rejects_hash_mismatch_missing_and_ambiguous(tmp_path: Path) -> None:
    target = tmp_path / "dup.txt"
    target.write_text("alpha\nbeta\nalpha\n", encoding="utf-8")
    actual_sha = sha256_file(target)
    engine = PatchEngine()

    with pytest.raises(HashMismatchError):
        engine.preview_patch(
            target,
            old_text="beta",
            new_text="gamma",
            expected_sha256="0" * 64,
        )

    with pytest.raises(TargetNotFoundError):
        engine.preview_patch(
            target,
            old_text="does_not_exist",
            new_text="x",
            expected_sha256=actual_sha,
        )

    with pytest.raises(AmbiguousMatchError):
        engine.preview_patch(
            target,
            old_text="alpha",
            new_text="ALPHA",
            expected_sha256=actual_sha,
        )


def test_commit_rejects_concurrent_modification(tmp_path: Path) -> None:
    target = tmp_path / "concurrent.txt"
    target.write_text("version=1\n", encoding="utf-8")
    initial_sha = sha256_file(target)

    engine = PatchEngine()
    preview = engine.preview_patch(
        target,
        old_text="version=1",
        new_text="version=2",
        expected_sha256=initial_sha,
    )

    # Simulate another process modifying the file before commit.
    target.write_text("version=99\n", encoding="utf-8")

    with pytest.raises(HashMismatchError):
        engine.commit_patch(patch_id=preview.patch_id, expected_sha256=initial_sha)

    # Concurrent edit must remain intact.
    assert target.read_text(encoding="utf-8") == "version=99\n"


def test_patch_token_is_one_time_use(tmp_path: Path) -> None:
    target = tmp_path / "once.txt"
    target.write_text("a=1\n", encoding="utf-8")
    sha = sha256_file(target)

    engine = PatchEngine()
    preview = engine.preview_patch(target, old_text="a=1", new_text="a=2", expected_sha256=sha)
    engine.commit_patch(patch_id=preview.patch_id, expected_sha256=sha)

    with pytest.raises(InvalidPatchTokenError):
        engine.commit_patch(patch_id=preview.patch_id, expected_sha256=sha)


def test_patch_token_expiration(tmp_path: Path) -> None:
    target = tmp_path / "ttl.txt"
    target.write_text("hello\n", encoding="utf-8")
    sha = sha256_file(target)

    engine = PatchEngine(ttl_seconds=1)
    preview = engine.preview_patch(target, old_text="hello", new_text="world", expected_sha256=sha)
    time.sleep(1.1)

    with pytest.raises(TokenExpiredError):
        engine.commit_patch(patch_id=preview.patch_id, expected_sha256=sha)


def test_single_line_to_multiline_patch_preserves_pure_crlf(tmp_path: Path) -> None:
    target = tmp_path / "pure_crlf.md"
    target.write_bytes(b"line1\r\nline2\r\nline3\r\n")
    sha = sha256_file(target)

    engine = PatchEngine()
    preview = engine.preview_patch(
        target,
        old_text="line2",
        new_text="line2a\nline2b\nline2c",
        expected_sha256=sha,
    )
    engine.commit_patch(patch_id=preview.patch_id, expected_sha256=sha)

    result_bytes = target.read_bytes()
    assert result_bytes == b"line1\r\nline2a\r\nline2b\r\nline2c\r\nline3\r\n"
    assert b"\n" not in result_bytes.replace(b"\r\n", b"")


def test_read_text_lines_out_of_range_returns_empty(tmp_path: Path) -> None:
    target = tmp_path / "three_lines.txt"
    target.write_text("a\nb\nc\n", encoding="utf-8", newline="\n")

    res = read_text_lines_with_hash(target, start_line=4, end_line=10)
    assert res.total_lines == 3
    assert res.start_line == 4
    assert res.end_line == 0
    assert res.content == ""
    assert res.truncated is False
    assert res.sha256 == sha256_file(target)


def test_file_too_large_and_pending_patch_fifo_eviction(tmp_path: Path) -> None:
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 2048)

    with pytest.raises(FileTooLargeError):
        read_text_lines_with_hash(big, max_file_bytes=1024)

    small_engine = PatchEngine(max_file_bytes=1024)
    with pytest.raises(FileTooLargeError):
        small_engine.preview_patch(
            big,
            old_text="x",
            new_text="y",
            expected_sha256=sha256_file(big),
        )

    # Pending patch count FIFO eviction.
    f1 = tmp_path / "f1.txt"
    f2 = tmp_path / "f2.txt"
    f3 = tmp_path / "f3.txt"
    for f, body in [(f1, "v1\n"), (f2, "v1\n"), (f3, "v1\n")]:
        f.write_text(body, encoding="utf-8")

    bounded = PatchEngine(max_pending_patches=2, max_pending_bytes=1024)
    p1 = bounded.preview_patch(f1, old_text="v1", new_text="v2", expected_sha256=sha256_file(f1))
    p2 = bounded.preview_patch(f2, old_text="v1", new_text="v2", expected_sha256=sha256_file(f2))
    p3 = bounded.preview_patch(f3, old_text="v1", new_text="v2", expected_sha256=sha256_file(f3))

    with pytest.raises(InvalidPatchTokenError):
        bounded.commit_patch(patch_id=p1.patch_id, expected_sha256=p1.expected_sha256)

    bounded.commit_patch(patch_id=p2.patch_id, expected_sha256=p2.expected_sha256)
    bounded.commit_patch(patch_id=p3.patch_id, expected_sha256=p3.expected_sha256)
    assert f2.read_text(encoding="utf-8") == "v2\n"
    assert f3.read_text(encoding="utf-8") == "v2\n"

    # Byte-budget FIFO eviction.
    fa = tmp_path / "fa.txt"
    fb = tmp_path / "fb.txt"
    fa.write_text("A" * 60, encoding="utf-8")
    fb.write_text("B" * 60, encoding="utf-8")
    byte_bounded = PatchEngine(max_pending_patches=10, max_pending_bytes=100)
    pa = byte_bounded.preview_patch(
        fa, old_text="A" * 60, new_text="C" * 60, expected_sha256=sha256_file(fa)
    )
    pb = byte_bounded.preview_patch(
        fb, old_text="B" * 60, new_text="D" * 60, expected_sha256=sha256_file(fb)
    )
    with pytest.raises(InvalidPatchTokenError):
        byte_bounded.commit_patch(patch_id=pa.patch_id, expected_sha256=pa.expected_sha256)
    byte_bounded.commit_patch(patch_id=pb.patch_id, expected_sha256=pb.expected_sha256)


def test_concurrent_commits_same_file_never_both_succeed_or_clobber(tmp_path: Path) -> None:
    target = tmp_path / "shared.md"
    target.write_text("alpha\nbeta\ngamma\n", encoding="utf-8", newline="\n")
    initial_sha = sha256_file(target)

    engine = PatchEngine()
    p1 = engine.preview_patch(
        target,
        old_text="alpha",
        new_text="ALPHA_1",
        expected_sha256=initial_sha,
    )
    p2 = engine.preview_patch(
        target,
        old_text="gamma",
        new_text="GAMMA_2",
        expected_sha256=initial_sha,
    )

    barrier = threading.Barrier(2)
    results: list[tuple[str, str]] = []
    errors: list[tuple[str, Exception]] = []
    res_lock = threading.Lock()

    def _worker(label: str, patch_id: str) -> None:
        barrier.wait()
        try:
            committed = engine.commit_patch(patch_id=patch_id, expected_sha256=initial_sha)
            with res_lock:
                results.append((label, committed.new_sha256))
        except Exception as exc:  # noqa: BLE001
            with res_lock:
                errors.append((label, exc))

    t1 = threading.Thread(target=_worker, args=("p1", p1.patch_id))
    t2 = threading.Thread(target=_worker, args=("p2", p2.patch_id))
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    # Exactly one commit may succeed; the second must be rejected without clobbering the first.
    assert len(results) == 1, f"Expected 1 winner, got results={results}, errors={errors}"
    assert len(errors) == 1, f"Expected 1 rejection, got results={results}, errors={errors}"
    assert isinstance(errors[0][1], HashMismatchError)

    winner_label, winner_sha = results[0]
    assert sha256_file(target) == winner_sha
    final_text = target.read_text(encoding="utf-8")
    if winner_label == "p1":
        assert final_text == "ALPHA_1\nbeta\ngamma\n"
    else:
        assert final_text == "alpha\nbeta\nGAMMA_2\n"
