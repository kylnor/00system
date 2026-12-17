#!/usr/bin/env python3
"""Safe archive extractor for 00system lab (zip & tar) with bounded tar streaming, full ZIP64 preflight, and strict quotas."""

import argparse
import bz2
import gzip
import hashlib
import json
import lzma
import os
import pathlib
import signal
import stat
import struct
import sys
import tarfile
import tempfile
import zipfile

CHUNK_SIZE = 65536
DEFAULT_MAX_FILES = 20000
DEFAULT_MAX_DIRS = 5000
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_CD_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_HEADER_BYTES = 256 * 1024


class ArchiveError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class BoundedTarStream:
    """Wraps a raw or decompressed tar stream to bound total decompressed bytes and per-member header/PAX/GNU allocations."""

    def __init__(self, stream, max_total_bytes: int, max_header_bytes: int):
        self._stream = stream
        self._max_total_bytes = max_total_bytes
        self._max_header_bytes = max_header_bytes
        self.total_read = 0
        self.header_read = 0
        self.in_header = True

    def enter_payload(self):
        self.in_header = False

    def reset_header(self):
        self.in_header = True
        self.header_read = 0

    def read(self, size: int = -1) -> bytes:
        # Clamp individual reads when in header mode so tarfile cannot allocate unbounded buffers in a single call.
        if self.in_header:
            remaining_header = self._max_header_bytes - self.header_read + 1
            if remaining_header <= 0:
                raise ArchiveError("archive_header_too_large", "Tar member header/extension metadata exceeds limit.")
            if size < 0 or size > remaining_header:
                size = remaining_header
        remaining_total = self._max_total_bytes - self.total_read + 1
        if remaining_total <= 0:
            raise ArchiveError("archive_size_limit_exceeded", "Decompressed tar stream exceeds maximum allowed size.")
        if size < 0 or size > remaining_total:
            size = remaining_total

        chunk = self._stream.read(size)
        if not chunk:
            return chunk
        n = len(chunk)
        self.total_read += n
        if self.total_read > self._max_total_bytes:
            raise ArchiveError("archive_size_limit_exceeded", "Decompressed tar stream exceeds maximum allowed size.")
        if self.in_header:
            self.header_read += n
            if self.header_read > self._max_header_bytes:
                raise ArchiveError("archive_header_too_large", "Tar member header/extension metadata exceeds limit.")
        return chunk

    def close(self):
        self._stream.close()


def validate_rel_path(raw_name: str, dest_root: pathlib.Path, max_depth: int):
    try:
        raw_name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ArchiveError("archive_path_unsafe", "Non-UTF-8 archive member path refused.") from exc
    if "\x00" in raw_name:
        raise ArchiveError("archive_path_unsafe", "Unsafe NUL byte in archive member path.")
    name = raw_name.replace("\\", "/")
    if not name or name.startswith("/") or name.startswith("~"):
        raise ArchiveError("archive_path_unsafe", "Unsafe absolute archive member path.")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise ArchiveError("archive_path_unsafe", "Unsafe Windows drive path in archive.")
    raw_parts = name.split("/")
    if any(p == ".." for p in raw_parts):
        raise ArchiveError("archive_path_traversal", "Path traversal refused in archive member.")
    parts = [p for p in raw_parts if p and p != "."]
    if not parts:
        return None, []
    if len(parts) > max_depth:
        raise ArchiveError("archive_depth_limit_exceeded", f"Archive member exceeds max directory depth ({max_depth}).")
    target = dest_root.joinpath(*parts)
    resolved = target.resolve(strict=False)
    root_resolved = dest_root.resolve(strict=False)
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise ArchiveError("archive_path_traversal", "Archive member escapes destination root.")
    return target, parts


def reserve_dirs(parts: list[str], is_dir: bool, created_dirs: set, seen_files: set, max_dirs: int):
    dir_depth = len(parts) if is_dir else len(parts) - 1
    if dir_depth <= 0:
        return
    new_prefixes = []
    for i in range(1, dir_depth + 1):
        prefix = tuple(parts[:i])
        if prefix in seen_files:
            raise ArchiveError("archive_duplicate_entry", "File and directory path collision refused in archive.")
        if prefix not in created_dirs:
            new_prefixes.append(prefix)
    if len(created_dirs) + len(new_prefixes) > max_dirs:
        raise ArchiveError("archive_dir_limit_exceeded", f"Archive exceeds maximum directory count ({max_dirs}).")
    created_dirs.update(new_prefixes)


def ensure_dirs(dest_root: pathlib.Path, parts: list[str], is_dir: bool):
    dir_depth = len(parts) if is_dir else len(parts) - 1
    cur = dest_root
    for i in range(dir_depth):
        cur = cur / parts[i]
        cur.mkdir(exist_ok=True)
        os.chmod(cur, 0o755)


def normalized_file_mode(unix_mode: int) -> int:
    return 0o755 if (unix_mode & 0o111) else 0o644


def open_dest_file(target: pathlib.Path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o644)
    return os.fdopen(fd, "wb")


def check_zip_central_directory(fh, max_entries: int, max_cd_bytes: int):
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    if file_size < 22:
        raise ArchiveError("archive_corrupt", "Invalid ZIP archive (too small).")
    tail_len = min(file_size, 65557)
    fh.seek(file_size - tail_len)
    tail = fh.read(tail_len)

    # Bind strictly to the LAST EOCD signature in the comment window (the exact record Python's zipfile selects).
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos < 0 or eocd_pos + 22 > len(tail):
        raise ArchiveError("archive_corrupt", "ZIP end-of-central-directory record not found.")

    _, disk_no, cd_disk, _, total_entries, cd_size, cd_offset, comment_len = struct.unpack_from("<4sHHHHIIH", tail, eocd_pos)
    if eocd_pos + 22 + comment_len != len(tail):
        raise ArchiveError("archive_corrupt", "Ambiguous ZIP end-of-central-directory comment length or trailing data.")

    eocd_abs = file_size - tail_len + eocd_pos
    has_sentinel = (total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF)

    eff_entries = total_entries
    eff_cd_size = cd_size
    eff_cd_offset = cd_offset

    # Python's zipfile checks for a ZIP64 locator unconditionally when eocd_abs >= 20, even without legacy sentinels.
    z64_found = False
    expected_loc = eocd_abs
    if eocd_abs >= 20:
        fh.seek(eocd_abs - 20)
        locator = fh.read(20)
        if len(locator) == 20 and locator[:4] == b"PK\x06\x07":
            z64_found = True
            _, z64_disk, z64_offset, total_disks = struct.unpack("<4sIQI", locator)
            if z64_disk != 0 or total_disks > 1:
                raise ArchiveError("archive_corrupt", "Multi-disk ZIP64 archive refused.")
            if z64_offset + 56 > file_size:
                raise ArchiveError("archive_corrupt", "Invalid ZIP64 end-of-central-directory offset.")
            fh.seek(z64_offset)
            z64 = fh.read(56)
            if len(z64) != 56 or z64[:4] != b"PK\x06\x06":
                raise ArchiveError("archive_corrupt", "Invalid ZIP64 end-of-central-directory record.")
            _, _, _, _, z64_disk_no, z64_cd_disk, _, z64_entries, z64_cd_size, z64_cd_offset = struct.unpack(
                "<4sQHHIIQQQQ", z64
            )
            if z64_disk_no != 0 or z64_cd_disk != 0:
                raise ArchiveError("archive_corrupt", "Multi-disk ZIP64 archive refused.")
            eff_entries = z64_entries
            eff_cd_size = z64_cd_size
            eff_cd_offset = z64_cd_offset
            expected_loc = z64_offset

    if has_sentinel and not z64_found:
        raise ArchiveError("archive_corrupt", "ZIP64 sentinel present without valid ZIP64 locator.")

    if not z64_found and (disk_no != 0 or cd_disk != 0):
        raise ArchiveError("archive_corrupt", "Multi-disk ZIP archive refused.")
    if eff_cd_offset + eff_cd_size > file_size:
        raise ArchiveError("archive_corrupt", "ZIP central directory extends beyond end of file.")
    if eff_cd_size > max_cd_bytes:
        raise ArchiveError("archive_cd_too_large", f"ZIP central directory exceeds limit ({max_cd_bytes} bytes).")
    if eff_entries > max_entries:
        raise ArchiveError("archive_entry_limit_exceeded", f"Archive exceeds maximum entry count ({max_entries}).")

    # Cross-check against zipfile's own EOCD reader (reads only EOCD/ZIP64 footer, never the central directory)
    # on the EXACT same open file object that ZipFile will parse.
    try:
        endrec = zipfile._EndRecData(fh)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError("archive_corrupt", "ZIP end-of-central-directory rejected by parser.") from exc
    if endrec is None:
        raise ArchiveError("archive_corrupt", "ZIP end-of-central-directory rejected by parser.")
    py_entries = endrec[zipfile._ECD_ENTRIES_TOTAL]
    py_cd_size = endrec[zipfile._ECD_SIZE]
    py_cd_offset = endrec[zipfile._ECD_OFFSET]
    py_eocd_offset = endrec[zipfile._ECD_LOCATION]
    if (py_entries != eff_entries or py_cd_size != eff_cd_size or
            py_cd_offset != eff_cd_offset or py_eocd_offset != expected_loc):
        raise ArchiveError("archive_corrupt", "ZIP end-of-central-directory mismatch between preflight and parser.")


def extract_zip(
    archive_path: pathlib.Path,
    dest_root: pathlib.Path,
    max_files: int,
    max_dirs: int,
    max_depth: int,
    max_bytes: int,
    max_cd_bytes: int,
):
    entries = 0
    files = 0
    total_bytes = 0
    created_dirs = set()
    explicit_dirs = set()
    seen_files = set()

    # Open the private snapshot ONCE and share the exact file object across preflight and ZipFile extraction.
    with open(archive_path, "rb") as fh:
        check_zip_central_directory(fh, max_files, max_cd_bytes)
        fh.seek(0)
        try:
            zf_ctx = zipfile.ZipFile(fh, "r")
        except zipfile.BadZipFile as exc:
            raise ArchiveError("archive_corrupt", "Malformed ZIP archive.") from exc

        with zf_ctx as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                raise ArchiveError("archive_entry_limit_exceeded", f"Archive exceeds maximum entry count ({max_files}).")
            for info in infos:
                entries += 1
                if entries > max_files:
                    raise ArchiveError("archive_entry_limit_exceeded", f"Archive exceeds maximum entry count ({max_files}).")
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ArchiveError("archive_symlink_refused", "Symlink entry refused in ZIP archive.")
                if stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISSOCK(mode):
                    raise ArchiveError("archive_special_file_refused", "Special device entry refused in ZIP archive.")

                raw_name = getattr(info, "orig_filename", info.filename)
                if not isinstance(raw_name, str) or "\x00" in raw_name:
                    raise ArchiveError("archive_path_unsafe", "Unsafe NUL byte in archive member path.")
                if raw_name.replace("\\", "/") != info.filename.replace("\\", "/"):
                    raise ArchiveError("archive_path_unsafe", "Ambiguous ZIP member path refused.")

                target, parts = validate_rel_path(raw_name, dest_root, max_depth)
                if target is None:
                    continue

                key = tuple(parts)
                if info.is_dir():
                    if key in explicit_dirs:
                        raise ArchiveError("archive_duplicate_entry", "Duplicate directory entry refused in ZIP archive.")
                    reserve_dirs(parts, True, created_dirs, seen_files, max_dirs)
                    explicit_dirs.add(key)
                    ensure_dirs(dest_root, parts, True)
                    continue

                if stat.S_ISDIR(mode):
                    raise ArchiveError("archive_corrupt", "Ambiguous directory entry in ZIP archive.")
                if key in seen_files or key in created_dirs:
                    raise ArchiveError("archive_duplicate_entry", "Duplicate or colliding entry path refused in ZIP archive.")

                if info.file_size > max_bytes - total_bytes:
                    raise ArchiveError("archive_size_limit_exceeded", f"Archive exceeds maximum unpacked size ({max_bytes} bytes).")
                reserve_dirs(parts, False, created_dirs, seen_files, max_dirs)
                seen_files.add(key)
                files += 1
                ensure_dirs(dest_root, parts, False)
                try:
                    src_ctx = zf.open(info, "r")
                except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                    raise ArchiveError("archive_corrupt", "Malformed or unsupported ZIP member.") from exc
                with src_ctx as src, open_dest_file(target) as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise ArchiveError("archive_size_limit_exceeded", f"Archive exceeds maximum unpacked size ({max_bytes} bytes).")
                        dst.write(chunk)
                os.chmod(target, normalized_file_mode(mode))

    return {
        "ok": True,
        "format": "zip",
        "entries": entries,
        "files": files,
        "dirs": len(created_dirs),
        "bytes": total_bytes,
    }


def open_decompressed_tar_stream(archive_path: pathlib.Path):
    with open(archive_path, "rb") as fh:
        head = fh.read(6)
    if head.startswith(b"\x1f\x8b"):
        return gzip.open(archive_path, "rb")
    if head.startswith(b"BZh"):
        return bz2.open(archive_path, "rb")
    if head.startswith(b"\xfd7zXZ\x00"):
        return lzma.open(archive_path, "rb")
    return open(archive_path, "rb")


def is_transport_root_entry(member: tarfile.TarInfo) -> bool:
    return (
        member.isdir()
        and not (member.issym() or member.islnk() or member.isdev() or member.isfifo())
        and member.name in (".", "./")
    )


def extract_tar(
    archive_path: pathlib.Path,
    dest_root: pathlib.Path,
    max_files: int,
    max_dirs: int,
    max_depth: int,
    max_bytes: int,
    max_header_bytes: int,
    allow_single_root_entry: bool = False,
):
    entries = 0
    files = 0
    total_bytes = 0
    created_dirs = set()
    explicit_dirs = set()
    seen_files = set()
    skipped_root_entry = False

    # Cap total decompressed stream bytes (file payload budget + bounded tar header overhead) BEFORE tarfile reads.
    overhead_entries = max_files + (1 if allow_single_root_entry else 0)
    overhead_cap = min(overhead_entries * 1024 + 65536, 32 * 1024 * 1024)
    raw_stream = open_decompressed_tar_stream(archive_path)
    bounded = BoundedTarStream(raw_stream, max_total_bytes=max_bytes + overhead_cap, max_header_bytes=max_header_bytes)

    try:
        try:
            tf = tarfile.open(fileobj=bounded, mode="r|")
        except ArchiveError:
            raise
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError) as exc:
            raise ArchiveError("archive_corrupt", "Malformed or unsupported tar archive.") from exc

        with tf:
            while True:
                bounded.reset_header()
                try:
                    member = tf.next()
                except ArchiveError:
                    raise
                except (tarfile.TarError, OSError, EOFError, lzma.LZMAError) as exc:
                    raise ArchiveError("archive_corrupt", "Malformed or truncated tar stream.") from exc
                if member is None:
                    break

                if allow_single_root_entry and not skipped_root_entry and entries == 0 and is_transport_root_entry(member):
                    skipped_root_entry = True
                    continue

                entries += 1
                if entries > max_files:
                    raise ArchiveError("archive_entry_limit_exceeded", f"Archive exceeds maximum entry count ({max_files}).")
                if member.issym() or member.islnk():
                    raise ArchiveError("archive_symlink_refused", "Link entry refused in tar archive.")
                if member.isdev() or member.isfifo():
                    raise ArchiveError("archive_special_file_refused", "Special device entry refused in tar archive.")

                target, parts = validate_rel_path(member.name, dest_root, max_depth)
                if target is None:
                    continue

                key = tuple(parts)
                if member.isdir():
                    if key in explicit_dirs:
                        raise ArchiveError("archive_duplicate_entry", "Duplicate directory entry refused in tar archive.")
                    reserve_dirs(parts, True, created_dirs, seen_files, max_dirs)
                    explicit_dirs.add(key)
                    ensure_dirs(dest_root, parts, True)
                    continue

                if not member.isfile():
                    raise ArchiveError("archive_special_file_refused", "Unsupported non-regular tar entry refused.")

                if key in seen_files or key in created_dirs:
                    raise ArchiveError("archive_duplicate_entry", "Duplicate or colliding entry path refused in tar archive.")

                if member.size < 0 or member.size > max_bytes - total_bytes:
                    raise ArchiveError("archive_size_limit_exceeded", f"Archive exceeds maximum unpacked size ({max_bytes} bytes).")

                reserve_dirs(parts, False, created_dirs, seen_files, max_dirs)
                seen_files.add(key)
                files += 1
                ensure_dirs(dest_root, parts, False)
                bounded.enter_payload()
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open_dest_file(target) as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise ArchiveError("archive_size_limit_exceeded", f"Archive exceeds maximum unpacked size ({max_bytes} bytes).")
                        dst.write(chunk)
                os.chmod(target, normalized_file_mode(member.mode))
    finally:
        bounded.close()

    return {
        "ok": True,
        "format": "tar",
        "entries": entries,
        "files": files,
        "dirs": len(created_dirs),
        "bytes": total_bytes,
    }


def looks_like_zip(archive_path: pathlib.Path) -> bool:
    with open(archive_path, "rb") as fh:
        magic = fh.read(4)
    return magic in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def main():
    parser = argparse.ArgumentParser(description="Safe archive extractor for 00system lab")
    parser.add_argument("archive", help="Path to archive file (or '-' for stdin)")
    parser.add_argument("dest", help="Destination directory")
    parser.add_argument("--format", choices=["auto", "zip", "tar"], default="auto")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-dirs", type=int, default=DEFAULT_MAX_DIRS)
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--max-cd-bytes", type=int, default=DEFAULT_MAX_CD_BYTES)
    parser.add_argument("--max-header-bytes", type=int, default=DEFAULT_MAX_HEADER_BYTES)
    parser.add_argument("--temp-dir", default=None, help="Private directory for temporary input snapshot")
    parser.add_argument(
        "--allow-single-root-entry",
        action="store_true",
        help="Allow one leading '.'/'./' transport root directory entry in trusted snapshot tar streams",
    )
    args = parser.parse_args()

    dest_root = pathlib.Path(args.dest)
    dest_root.mkdir(parents=True, exist_ok=True)

    temp_archive = None

    def cleanup_snapshot():
        if temp_archive and temp_archive.exists():
            temp_archive.unlink(missing_ok=True)

    def handle_signal(signum, _frame):
        cleanup_snapshot()
        sys.exit(128 + signum)

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    try:
        # Always snapshot the input (stdin or local file) once into a private 0600 file bounded by max_bytes
        # so preflight, format detection, and extraction operate on one immutable set of bytes (no local TOCTOU).
        if args.temp_dir:
            snap_dir = pathlib.Path(args.temp_dir)
            snap_dir.mkdir(parents=True, exist_ok=True)
        else:
            snap_dir = dest_root.parent if os.access(dest_root.parent, os.W_OK) else pathlib.Path(tempfile.gettempdir())
        snap_fd, snap_path = tempfile.mkstemp(prefix=".00lab-snap-", suffix=".bin", dir=str(snap_dir))
        temp_archive = pathlib.Path(snap_path)
        written = 0
        archive_hasher = hashlib.sha256()
        if args.archive == "-":
            with os.fdopen(snap_fd, "wb") as out:
                while True:
                    chunk = sys.stdin.buffer.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > args.max_bytes:
                        raise ArchiveError("archive_input_too_large", f"Archive stream exceeds maximum size ({args.max_bytes} bytes).")
                    archive_hasher.update(chunk)
                    out.write(chunk)
        else:
            src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                src_fd = os.open(args.archive, src_flags)
            except OSError as exc:
                os.close(snap_fd)
                raise ArchiveError("archive_not_regular_file", "Archive input could not be opened safely.") from exc
            with os.fdopen(src_fd, "rb") as src, os.fdopen(snap_fd, "wb") as out:
                st = os.fstat(src.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise ArchiveError("archive_not_regular_file", "Archive input must be a regular file.")
                if st.st_size > args.max_bytes:
                    raise ArchiveError("archive_input_too_large", f"Archive input exceeds maximum size ({args.max_bytes} bytes).")
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > args.max_bytes:
                        raise ArchiveError("archive_input_too_large", f"Archive input exceeds maximum size ({args.max_bytes} bytes).")
                    archive_hasher.update(chunk)
                    out.write(chunk)
        archive_path = temp_archive
        archive_sha256 = archive_hasher.hexdigest()

        fmt = args.format
        if fmt == "auto":
            fmt = "zip" if looks_like_zip(archive_path) else "tar"

        if fmt == "zip":
            result = extract_zip(
                archive_path,
                dest_root,
                args.max_files,
                args.max_dirs,
                args.max_depth,
                args.max_bytes,
                args.max_cd_bytes,
            )
        else:
            result = extract_tar(
                archive_path,
                dest_root,
                args.max_files,
                args.max_dirs,
                args.max_depth,
                args.max_bytes,
                args.max_header_bytes,
                allow_single_root_entry=args.allow_single_root_entry,
            )
        result["archive_sha256"] = archive_sha256
        result["archive_bytes"] = written
        print(json.dumps(result))
    except ArchiveError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "error": str(exc)}), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print(json.dumps({"ok": False, "code": "archive_corrupt", "error": "Archive extraction failed."}), file=sys.stderr)
        sys.exit(1)
    finally:
        cleanup_snapshot()


if __name__ == "__main__":
    main()
