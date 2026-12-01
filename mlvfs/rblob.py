"""Random-access chunked AES-256-GCM blob I/O (100% compatible with format-v1 §5).

Every chunk on disk has layout:
    nonce[12] || AEAD_AES256GCM(K_content, nonce, chunk_plain, AAD_i)

where AAD_i = SHA256(header[0:96]) || LE64(chunk_idx) || u8(is_last).

Every chunk write generates a fresh random 96-bit nonce so in-place edits never
reuse a (key, nonce) pair. Decrypted chunks are kept in a bounded LRU cache of
mutable bytearrays that are zeroed on eviction and on close().
"""

from __future__ import annotations

import os
import struct
import threading
from collections import OrderedDict
from pathlib import Path
from typing import BinaryIO

from mlref import rng as _rng
from mlref.blob import FileKeys, _HDR, _aad, derive_file_keys, parse_header
from mlref.constants import (
    ALG_AES256GCM,
    BLOB_HDR_LEN,
    BLOB_MAGIC,
    BLOB_VERSION,
    MAX_CHUNKS,
    NONCE_LEN,
    TAG_LEN,
    WRAP_DERIVED,
)
from mlref.crypto import aead_decrypt, aead_encrypt, ct_equal, sha256
from mlref.errors import FormatError, IntegrityError

CHUNK_OVERHEAD = NONCE_LEN + TAG_LEN  # 28 bytes


def _zero_bytearray(buf: bytearray) -> None:
    """Best-effort in-place zeroing of a mutable bytearray."""
    for i in range(len(buf)):
        buf[i] = 0


def _read_exact(fh: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = fh.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class RandomAccessBlob:
    """Thread-safe random-access reader/writer for a single `.mlf` blob."""

    def __init__(
        self,
        path: Path,
        fh: BinaryIO,
        *,
        vmk: bytes,
        vault_id: bytes,
        file_id: bytes,
        header_raw: bytes,
        header_hash: bytes,
        keys: FileKeys,
        chunk_log2: int,
        content_alg: int,
        size: int,
        writable: bool,
        rng: _rng.Rng = _rng.SYSTEM,
        cache_chunks: int = 64,
        path_label: str | None = None,
    ) -> None:
        self.path = Path(path)
        self._fh = fh
        self._vmk = vmk
        self.vault_id = vault_id
        self.file_id = file_id
        self.header_raw = header_raw
        self.header_hash = header_hash
        self._keys = keys
        self.chunk_log2 = chunk_log2
        self.content_alg = content_alg
        self.chunk_size = 1 << chunk_log2
        self.full_disk_chunk = self.chunk_size + CHUNK_OVERHEAD
        self.size = size
        self.writable = writable
        self._rng = rng
        self._cache_limit = max(1, cache_chunks)
        self._cache: OrderedDict[int, bytearray] = OrderedDict()
        self._lock = threading.RLock()
        self.path_label = path_label
        self.dirty = False
        self._closed = False

    # --- construction -------------------------------------------------------

    @classmethod
    def open(
        cls,
        path: Path,
        *,
        vmk: bytes,
        vault_id: bytes,
        chunk_log2: int,
        content_alg: int = ALG_AES256GCM,
        expected_file_id: bytes | None = None,
        expected_header_hash: bytes | None = None,
        expected_size: int | None = None,
        writable: bool = True,
        rng: _rng.Rng = _rng.SYSTEM,
        cache_chunks: int = 64,
        path_label: str | None = None,
    ) -> "RandomAccessBlob":
        path = Path(path)
        mode = "r+b" if writable else "rb"
        fh = open(path, mode)
        try:
            raw_hdr = _read_exact(fh, BLOB_HDR_LEN)
            hdr = parse_header(raw_hdr)
            if hdr.content_alg != content_alg or hdr.chunk_log2 != chunk_log2:
                raise IntegrityError("blob algorithm/chunk size differs from vault", path=path_label)
            if hdr.vault_id != vault_id:
                raise IntegrityError("blob belongs to another vault", path=path_label)
            if expected_file_id is not None and hdr.file_id != expected_file_id:
                raise IntegrityError("blob file_id mismatch", path=path_label)
            h = sha256(hdr.raw)
            if expected_header_hash is not None and not ct_equal(h, expected_header_hash):
                raise IntegrityError("blob header hash mismatch", path=path_label)
            keys = derive_file_keys(vmk, vault_id, hdr.file_id)
            if not ct_equal(keys.commit, hdr.key_commit):
                raise IntegrityError("key commitment mismatch", path=path_label)

            fh.seek(0, os.SEEK_END)
            disk_len = fh.tell()
            rem_total = disk_len - BLOB_HDR_LEN
            if rem_total < CHUNK_OVERHEAD:
                raise IntegrityError("blob has no valid chunk", path=path_label)

            csize = 1 << chunk_log2
            fsize = csize + CHUNK_OVERHEAD
            full_chunks = (rem_total - 1) // fsize
            last_disk_len = rem_total - full_chunks * fsize
            if last_disk_len < CHUNK_OVERHEAD:
                raise IntegrityError("truncated final chunk", path=path_label, chunk=full_chunks)
            if full_chunks + 1 > MAX_CHUNKS:
                raise FormatError("too many chunks")
            plain_size = full_chunks * csize + (last_disk_len - CHUNK_OVERHEAD)

            if expected_size is not None and plain_size != expected_size:
                raise IntegrityError("size differs from manifest", path=path_label)

            return cls(
                path,
                fh,
                vmk=vmk,
                vault_id=vault_id,
                file_id=hdr.file_id,
                header_raw=hdr.raw,
                header_hash=h,
                keys=keys,
                chunk_log2=chunk_log2,
                content_alg=content_alg,
                size=plain_size,
                writable=writable,
                rng=rng,
                cache_chunks=cache_chunks,
                path_label=path_label,
            )
        except BaseException:
            fh.close()
            raise

    @classmethod
    def create(
        cls,
        path: Path,
        *,
        vmk: bytes,
        vault_id: bytes,
        chunk_log2: int,
        file_id: bytes | None = None,
        rng: _rng.Rng = _rng.SYSTEM,
        cache_chunks: int = 64,
        path_label: str | None = None,
    ) -> "RandomAccessBlob":
        """Create a brand new empty format-v1 blob at `path` (header + 1 empty final chunk)."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fid = file_id if file_id is not None else rng.bytes(32)
        keys = derive_file_keys(vmk, vault_id, fid)
        header = _HDR.pack(
            BLOB_MAGIC,
            BLOB_VERSION,
            ALG_AES256GCM,
            chunk_log2,
            WRAP_DERIVED,
            b"\x00" * 3,
            vault_id,
            fid,
            keys.commit,
        )
        h = sha256(header)
        nonce = rng.bytes(NONCE_LEN)
        empty_chunk = nonce + aead_encrypt(keys.content, nonce, b"", _aad(h, 0, True))

        fh = open(path, "w+b")
        try:
            fh.write(header)
            fh.write(empty_chunk)
            fh.flush()
            os.fsync(fh.fileno())
        except BaseException:
            fh.close()
            path.unlink(missing_ok=True)
            raise

        return cls(
            path,
            fh,
            vmk=vmk,
            vault_id=vault_id,
            file_id=fid,
            header_raw=header,
            header_hash=h,
            keys=keys,
            chunk_log2=chunk_log2,
            content_alg=ALG_AES256GCM,
            size=0,
            writable=True,
            rng=rng,
            cache_chunks=cache_chunks,
            path_label=path_label,
        )

    # --- internal chunk helpers --------------------------------------------

    def _num_chunks(self, size: int | None = None) -> int:
        s = self.size if size is None else size
        if s == 0:
            return 1
        return (s + self.chunk_size - 1) // self.chunk_size

    def _chunk_plain_len(self, idx: int, size: int | None = None) -> int:
        s = self.size if size is None else size
        if s == 0:
            return 0
        num = self._num_chunks(s)
        if idx < num - 1:
            return self.chunk_size
        return s - idx * self.chunk_size

    def _disk_offset(self, idx: int) -> int:
        return BLOB_HDR_LEN + idx * self.full_disk_chunk

    def _cache_put(self, idx: int, buf: bytearray) -> None:
        if idx in self._cache:
            old = self._cache.pop(idx)
            if old is not buf:
                _zero_bytearray(old)
        self._cache[idx] = buf
        while len(self._cache) > self._cache_limit:
            _, evicted = self._cache.popitem(last=False)
            _zero_bytearray(evicted)

    def _cache_evict_from(self, min_idx: int) -> None:
        to_remove = [k for k in self._cache if k >= min_idx]
        for k in to_remove:
            _zero_bytearray(self._cache.pop(k))

    def _read_chunk(self, idx: int) -> bytearray:
        cached = self._cache.get(idx)
        if cached is not None:
            self._cache.move_to_end(idx)
            return cached

        num = self._num_chunks()
        is_last = idx == num - 1
        expected_plain = self._chunk_plain_len(idx)
        expected_disk = expected_plain + CHUNK_OVERHEAD

        self._fh.seek(self._disk_offset(idx))
        raw = _read_exact(self._fh, expected_disk)
        if len(raw) != expected_disk:
            raise IntegrityError("truncated chunk", path=self.path_label, chunk=idx)

        try:
            pt = aead_decrypt(
                self._keys.content,
                raw[:NONCE_LEN],
                raw[NONCE_LEN:],
                _aad(self.header_hash, idx, is_last),
            )
        except IntegrityError:
            raise IntegrityError("chunk authentication failed", path=self.path_label, chunk=idx) from None

        buf = bytearray(pt)
        self._cache_put(idx, buf)
        return buf

    def _write_chunk(self, idx: int, pt: bytearray | bytes, is_last: bool) -> None:
        if idx >= MAX_CHUNKS:
            raise FormatError("file too large for one key")
        nonce = self._rng.bytes(NONCE_LEN)
        raw_pt = bytes(pt)
        ct_tag = aead_encrypt(self._keys.content, nonce, raw_pt, _aad(self.header_hash, idx, is_last))
        self._fh.seek(self._disk_offset(idx))
        self._fh.write(nonce + ct_tag)
        self._cache_put(idx, bytearray(raw_pt))

    def _ensure_open(self) -> None:
        if self._closed:
            raise ValueError("RandomAccessBlob is closed")

    def _ensure_writable(self) -> None:
        self._ensure_open()
        if not self.writable:
            raise PermissionError("RandomAccessBlob opened read-only")

    # --- public I/O API -----------------------------------------------------

    def read(self, offset: int, length: int) -> bytes:
        with self._lock:
            self._ensure_open()
            if offset < 0 or length < 0:
                raise ValueError("offset and length must be non-negative")
            if length == 0 or offset >= self.size:
                return b""

            end = min(self.size, offset + length)
            start_chunk = offset // self.chunk_size
            end_chunk = (end - 1) // self.chunk_size

            out = bytearray()
            for idx in range(start_chunk, end_chunk + 1):
                chunk_buf = self._read_chunk(idx)
                c_start = max(0, offset - idx * self.chunk_size)
                c_end = min(len(chunk_buf), end - idx * self.chunk_size)
                out.extend(chunk_buf[c_start:c_end])
            return bytes(out)

    def write(self, offset: int, data: bytes | bytearray | memoryview) -> int:
        with self._lock:
            self._ensure_writable()
            if offset < 0:
                raise ValueError("offset must be non-negative")
            data_bytes = bytes(data)
            if not data_bytes:
                return 0

            old_size = self.size
            old_num = self._num_chunks(old_size)
            old_last = old_num - 1

            new_end = offset + len(data_bytes)
            new_size = max(old_size, new_end)
            new_num = self._num_chunks(new_size)
            if new_num > MAX_CHUNKS:
                raise FormatError("file too large for one key")

            start_chunk = offset // self.chunk_size
            end_chunk = (new_end - 1) // self.chunk_size

            # Pre-read old last chunk while self.size is still old_size so AAD is_last=True matches.
            old_last_buf: bytearray | None = None
            if new_num > old_num:
                if old_size > 0:
                    old_last_buf = bytearray(self._read_chunk(old_last))
                else:
                    old_last_buf = bytearray()
                if len(old_last_buf) < self.chunk_size:
                    old_last_buf.extend(b"\x00" * (self.chunk_size - len(old_last_buf)))

            # If old_last is NOT covered by the write range [start_chunk..end_chunk],
            # re-encrypt it now with is_last=False and fill any sparse zero gap chunks.
            if new_num > old_num and old_last < start_chunk:
                assert old_last_buf is not None
                self._write_chunk(old_last, old_last_buf, is_last=False)
                zero_full = b"\x00" * self.chunk_size
                for gap_idx in range(old_num, start_chunk):
                    self._write_chunk(gap_idx, zero_full, is_last=False)

            # Write every chunk touched by [offset, new_end).
            data_pos = 0
            for idx in range(start_chunk, end_chunk + 1):
                is_last = idx == new_num - 1
                target_len = self._chunk_plain_len(idx, new_size)
                c_start = max(0, offset - idx * self.chunk_size)
                c_end = min(target_len, new_end - idx * self.chunk_size)
                slice_len = c_end - c_start

                if c_start == 0 and slice_len == target_len:
                    buf = bytearray(data_bytes[data_pos : data_pos + slice_len])
                else:
                    if idx == old_last and old_last_buf is not None:
                        buf = bytearray(old_last_buf[:target_len])
                    elif idx < old_num and old_size > 0:
                        buf = bytearray(self._read_chunk(idx))
                        if len(buf) < target_len:
                            buf.extend(b"\x00" * (target_len - len(buf)))
                    else:
                        buf = bytearray(target_len)
                    buf[c_start:c_end] = data_bytes[data_pos : data_pos + slice_len]

                self._write_chunk(idx, buf, is_last=is_last)
                data_pos += slice_len

            self.size = new_size
            self.dirty = True
            return len(data_bytes)

    def truncate(self, new_size: int) -> None:
        with self._lock:
            self._ensure_writable()
            if new_size < 0:
                raise ValueError("new_size must be non-negative")
            if new_size == self.size:
                return

            if new_size == 0:
                self._cache_evict_from(0)
                self._write_chunk(0, b"", is_last=True)
                self._fh.truncate(BLOB_HDR_LEN + CHUNK_OVERHEAD)
                self.size = 0
                self.dirty = True
                return

            old_size = self.size
            old_num = self._num_chunks(old_size)
            new_num = self._num_chunks(new_size)
            if new_num > MAX_CHUNKS:
                raise FormatError("file too large for one key")

            if new_size > old_size:
                old_last = old_num - 1
                if old_size > 0:
                    last_buf = bytearray(self._read_chunk(old_last))
                else:
                    last_buf = bytearray()

                if new_num == old_num:
                    target_len = self._chunk_plain_len(old_last, new_size)
                    last_buf.extend(b"\x00" * (target_len - len(last_buf)))
                    self._write_chunk(old_last, last_buf, is_last=True)
                else:
                    last_buf.extend(b"\x00" * (self.chunk_size - len(last_buf)))
                    self._write_chunk(old_last, last_buf, is_last=False)
                    zero_full = b"\x00" * self.chunk_size
                    for idx in range(old_num, new_num - 1):
                        self._write_chunk(idx, zero_full, is_last=False)
                    new_last_len = self._chunk_plain_len(new_num - 1, new_size)
                    self._write_chunk(new_num - 1, b"\x00" * new_last_len, is_last=True)

                self.size = new_size
                self.dirty = True
                return

            # Shrinking: new_size < old_size
            new_last = new_num - 1
            new_last_len = self._chunk_plain_len(new_last, new_size)
            buf = bytearray(self._read_chunk(new_last))[:new_last_len]
            self._write_chunk(new_last, buf, is_last=True)
            self._cache_evict_from(new_num)
            disk_end = self._disk_offset(new_last) + new_last_len + CHUNK_OVERHEAD
            self._fh.truncate(disk_end)
            self.size = new_size
            self.dirty = True

    def flush(self) -> None:
        with self._lock:
            self._ensure_open()
            if self.writable:
                self._fh.flush()
                os.fsync(self._fh.fileno())

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                if self.writable and self.dirty:
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
            finally:
                self._cache_evict_from(0)
                self._fh.close()
                self._closed = True
