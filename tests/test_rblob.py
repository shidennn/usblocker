"""Tests for RandomAccessBlob: chunked random I/O, truncation, nonce freshness, and format-v1 interop."""

from pathlib import Path

import pytest

from mlref import blob as B
from mlref.constants import ALG_AES256GCM, BLOB_HDR_LEN, NONCE_LEN
from mlref.errors import IntegrityError
from mlref.rng import DeterministicRng
from mlvfs.rblob import RandomAccessBlob

VMK = b"\x11" * 32
VID = b"\x22" * 16
CLOG = 12  # 4096-byte chunks for fast multi-chunk boundary tests
CSIZE = 1 << CLOG


def _verify_with_mlref(blob_path: Path, expected_plain: bytes, expected_file_id: bytes) -> None:
    raw = blob_path.read_bytes()
    pt = B.decrypt_bytes(
        raw,
        vmk=VMK,
        vault_id=VID,
        chunk_log2=CLOG,
        content_alg=ALG_AES256GCM,
        expected_file_id=expected_file_id,
    )
    assert pt == expected_plain


def test_create_empty_and_verify_format_v1(tmp_path):
    p = tmp_path / "empty.mlf"
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG)
    fid = rb.file_id
    assert rb.size == 0
    assert rb.read(0, 100) == b""
    rb.close()
    _verify_with_mlref(p, b"", fid)


def test_random_read_write_across_chunk_boundaries(tmp_path):
    p = tmp_path / "multi.mlf"
    rng = DeterministicRng(b"rblob-multi")
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG, rng=rng)
    fid = rb.file_id

    # Write 2.5 chunks initially
    initial = bytes(i % 251 for i in range(CSIZE * 2 + 1234))
    assert rb.write(0, initial) == len(initial)
    assert rb.size == len(initial)
    assert rb.read(0, len(initial)) == initial
    assert rb.read(CSIZE - 10, 25) == initial[CSIZE - 10 : CSIZE + 15]

    # Mid-file overwrite straddling chunk 0 -> chunk 1 boundary
    patch = b"PATCHED-ACROSS-BOUNDARY!" * 40
    off = CSIZE - 100
    rb.write(off, patch)
    expected = bytearray(initial)
    expected[off : off + len(patch)] = patch
    assert rb.read(0, len(expected)) == bytes(expected)

    # Sparse write past EOF (creates zero-filled gap across chunk boundary)
    sparse_off = CSIZE * 4 + 50
    tail = b"SPARSE-TAIL"
    rb.write(sparse_off, tail)
    expected.extend(b"\x00" * (sparse_off - len(expected)))
    expected.extend(tail)
    assert rb.size == len(expected)
    assert rb.read(0, len(expected)) == bytes(expected)

    rb.close()
    _verify_with_mlref(p, bytes(expected), fid)

    # Re-open existing blob and verify random reads
    rb2 = RandomAccessBlob.open(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG, expected_file_id=fid)
    assert rb2.size == len(expected)
    assert rb2.read(sparse_off - 20, 40) == bytes(expected[sparse_off - 20 : sparse_off + 20])
    rb2.close()


def test_truncate_grow_shrink_and_zero(tmp_path):
    p = tmp_path / "trunc.mlf"
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG)
    fid = rb.file_id

    # Grow from empty to 3 chunks + 7 bytes
    rb.truncate(CSIZE * 3 + 7)
    assert rb.size == CSIZE * 3 + 7
    assert rb.read(0, rb.size) == b"\x00" * (CSIZE * 3 + 7)
    rb.write(10, b"HELLO")
    rb.write(CSIZE * 2 + 5, b"WORLD")

    # Shrink to exact chunk boundary (2 * CSIZE)
    rb.truncate(CSIZE * 2)
    assert rb.size == CSIZE * 2
    expected = bytearray(CSIZE * 2)
    expected[10:15] = b"HELLO"
    assert rb.read(0, rb.size) == bytes(expected)
    rb.flush()
    _verify_with_mlref(p, bytes(expected), fid)

    # Shrink to 12 bytes
    rb.truncate(12)
    assert rb.read(0, 100) == bytes(expected[:12])
    rb.flush()
    _verify_with_mlref(p, bytes(expected[:12]), fid)

    # Shrink to 0
    rb.truncate(0)
    assert rb.size == 0
    assert rb.read(0, 10) == b""
    rb.close()
    _verify_with_mlref(p, b"", fid)


def test_fresh_nonce_on_every_chunk_rewrite(tmp_path):
    p = tmp_path / "nonce.mlf"
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG)
    rb.write(0, b"first version")
    rb.flush()
    nonce1 = p.read_bytes()[BLOB_HDR_LEN : BLOB_HDR_LEN + NONCE_LEN]

    rb.write(0, b"second version")
    rb.flush()
    nonce2 = p.read_bytes()[BLOB_HDR_LEN : BLOB_HDR_LEN + NONCE_LEN]

    rb.close()
    assert nonce1 != nonce2


def test_bitflip_detected_on_read(tmp_path):
    p = tmp_path / "tamper.mlf"
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG)
    fid = rb.file_id
    rb.write(0, b"secret content" * 500)
    rb.close()

    raw = bytearray(p.read_bytes())
    raw[BLOB_HDR_LEN + 20] ^= 0x01
    p.write_bytes(bytes(raw))

    rb2 = RandomAccessBlob.open(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG, expected_file_id=fid)
    try:
        with pytest.raises(IntegrityError):
            rb2.read(0, 100)
    finally:
        rb2.close()


def test_cache_zeroed_on_close(tmp_path):
    p = tmp_path / "wipe.mlf"
    rb = RandomAccessBlob.create(p, vmk=VMK, vault_id=VID, chunk_log2=CLOG)
    rb.write(0, b"TOPSECRET" * 100)
    buf_ref = next(iter(rb._cache.values()))
    assert b"TOPSECRET" in bytes(buf_ref)
    rb.close()
    assert all(b == 0 for b in buf_ref)
    assert len(rb._cache) == 0
