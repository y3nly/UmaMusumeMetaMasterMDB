"""Fetch the latest JP Umamusume master.mdb from Cygames' CDN and verify SQLite integrity.

Polls `https://uma.moe/api/ver?region=jp`, decodes the JP hashed root manifest token,
resolves Windows -> master -> master.mdb.lz4 on `prd-storage-game-umamusume.akamaized.net/dl`,
decompresses LZ4, checks `PRAGMA quick_check`, and atomically updates `master/master.mdb`
only when its SHA-256 changes.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sqlite3
import struct
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

JP_CDN_BASE = "https://prd-storage-game-umamusume.akamaized.net/dl"
JP_VERSION_URL = "https://uma.moe/api/ver?region=jp"
UNITY_USER_AGENT = "UnityPlayer/2022.3.46f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
BOT_USER_AGENT = "UmaMusumeMetaMasterMDB-Sync/1.0"

LZ4_FRAME_MAGIC = b"\x04\x22\x4d\x18"
BSV_MAGIC = 0xBF
BSV_FORMAT_VERSION = 1
BSV_FORMAT_ANONYMOUS = 1
BSV_RAW_U64 = 0x13


class BsvParser:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def read_vlq(self) -> int:
        val = 0
        for _ in range(8):
            if self.offset >= len(self.data):
                break
            b = self.data[self.offset]
            self.offset += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        return val

    def read_unum(self, num_bytes: int) -> int:
        if self.offset + num_bytes > len(self.data):
            raise ValueError(f"Unexpected end of BSV data at offset {self.offset}")
        val = 0
        for _ in range(num_bytes):
            val = (val << 8) | self.data[self.offset]
            self.offset += 1
        return val

    def read_text(self) -> str:
        start = self.offset
        while self.offset < len(self.data) and self.data[self.offset] != 0:
            self.offset += 1
        text = self.data[start : self.offset].decode("utf-8", errors="replace")
        if self.offset < len(self.data):
            self.offset += 1
        return text

    def read_byte(self) -> int:
        if self.offset >= len(self.data):
            raise ValueError("Unexpected end of BSV data")
        b = self.data[self.offset]
        self.offset += 1
        return b


def parse_anonymous_bsv(data: bytes) -> list[list[Any]]:
    if len(data) < 2 or data[0] != BSV_MAGIC:
        raise ValueError(f"Invalid BSV magic: {data[:2]!r}")
    fmt = data[1]
    if ((fmt >> 4) & 0x0F) != BSV_FORMAT_VERSION or (fmt & 0x0F) != BSV_FORMAT_ANONYMOUS:
        raise ValueError(f"Unsupported BSV format byte: {fmt:#x}")
    p = BsvParser(data)
    p.offset = 2
    p.read_unum(2)
    row_count = p.read_vlq()
    p.read_vlq()
    p.read_vlq()
    schema_count = p.read_vlq()
    schemas: list[tuple[int, int | None]] = []
    for _ in range(schema_count):
        tb = p.read_byte()
        fixed = p.read_vlq() if (((tb - 0x21) & 0xCF) == 0 and tb != 0x51) else None
        schemas.append((tb, fixed))
    rows: list[list[Any]] = []
    for _ in range(row_count):
        row: list[Any] = []
        for tb, fixed in schemas:
            base = tb & 0xF0
            if tb == 0x40 or base == 0x40:
                row.append(p.read_text())
            elif tb == BSV_RAW_U64:
                row.append(p.read_unum(8))
            elif tb in (0x11, 0x12) or base == 0x10:
                row.append(p.read_vlq())
            elif fixed is not None:
                row.append(p.read_unum(fixed))
            else:
                raise ValueError(f"Unknown BSV type: {tb:#x}")
        rows.append(row)
    return rows


def calc_hname(checksum: int, size: int, name: str) -> str:
    hdr = struct.pack(">QQ", checksum, size)
    digest = hashlib.sha1(hdr + name.encode("utf-8")).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=")


def parse_manifest_entries(rows: list[list[Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for r in rows:
        if len(r) >= 7:
            name, size, checksum = str(r[0]), int(r[4]), int(r[5])
        elif len(r) >= 3:
            name, size, checksum = str(r[0]), int(r[1]), int(r[2])
        else:
            continue
        entries.append(
            {
                "name": name,
                "size": size,
                "checksum": checksum,
                "hname": calc_hname(checksum, size, name),
            }
        )
    return entries


def decompress_lz4(data: bytes) -> bytes:
    import lz4.block  # type: ignore[import-not-found]
    import lz4.frame  # type: ignore[import-not-found]

    if data[:4] == LZ4_FRAME_MAGIC:
        return lz4.frame.decompress(data)
    uncomp_size = struct.unpack_from("<I", data, 0)[0]
    return lz4.block.decompress(data[4:], uncompressed_size=uncomp_size)


def http_get(url: str, *, user_agent: str = UNITY_USER_AGENT, timeout: int = 60, retries: int = 2) -> bytes:
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": user_agent, "Accept": "*/*", "Accept-Encoding": "identity"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as err:
            last_err = err
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def resource_url(folder: str, hname: str, base_url: str = JP_CDN_BASE) -> str:
    return f"{base_url}/resources/{folder}/{hname[:2]}/{hname}"


def decode_jp_root_hname(resource_version: str) -> str:
    if ":" not in resource_version:
        raise ValueError(f"JP resource_version missing token: {resource_version!r}")
    _, token = resource_version.split(":", 1)
    raw = base64.b64decode(token)
    p = BsvParser(raw)
    size = p.read_vlq()
    checksum = p.read_unum(8)
    if p.offset != len(raw):
        raise ValueError(f"Unexpected trailing bytes in JP token: {token!r}")
    return calc_hname(checksum, size, "root")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sqlite(path: Path) -> None:
    with path.open("rb") as f:
        hdr = f.read(16)
    if hdr != b"SQLite format 3\x00":
        raise RuntimeError(f"Invalid SQLite header: {hdr!r}")
    con = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
    try:
        res = con.execute("PRAGMA quick_check").fetchone()
        if not res or res[0] != "ok":
            raise RuntimeError(f"SQLite PRAGMA quick_check failed: {res}")
        tables = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        if tables < 100:
            raise RuntimeError(f"Unexpectedly few SQLite tables: {tables}")
        print(f"Verified SQLite DB: {tables} tables, PRAGMA quick_check=ok")
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=Path("master/master.mdb"))
    parser.add_argument("--version-url", type=str, default=JP_VERSION_URL)
    parser.add_argument("--cdn-base", type=str, default=JP_CDN_BASE)
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args(argv)

    ver_info = json.loads(http_get(args.version_url, user_agent=BOT_USER_AGENT, timeout=20).decode("utf-8"))
    rv = str(ver_info["resource_version"]).strip()
    av = str(ver_info.get("app_version") or "").strip()
    updated_at = str(ver_info.get("updated_at") or "").strip()
    data_date = updated_at[:10] if len(updated_at) >= 10 else dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    print(f"Live JP version: resource_version={rv} app_version={av} updated_at={updated_at}")

    root_hname = decode_jp_root_hname(rv)
    root_raw = http_get(resource_url("Manifest", root_hname, args.cdn_base))
    root_entries = parse_manifest_entries(parse_anonymous_bsv(decompress_lz4(root_raw)))
    win = next(e for e in root_entries if e["name"].lower() == "windows")

    win_raw = http_get(resource_url("Manifest", win["hname"], args.cdn_base))
    win_data = decompress_lz4(win_raw) if win_raw[:4] == LZ4_FRAME_MAGIC else win_raw
    cats = parse_manifest_entries(parse_anonymous_bsv(win_data))
    master_cat = next(e for e in cats if e["name"].lower() == "master")

    m_raw = http_get(resource_url("Manifest", master_cat["hname"], args.cdn_base))
    m_data = decompress_lz4(m_raw) if m_raw[:4] == LZ4_FRAME_MAGIC else m_raw
    m_files = parse_manifest_entries(parse_anonymous_bsv(m_data))
    mdb_entry = next(e for e in m_files if "master.mdb" in e["name"].lower())
    print(f"Downloading JP {mdb_entry['name']} ({mdb_entry['size']:,} B compressed, hname={mdb_entry['hname']})...")

    mdb_raw = http_get(resource_url("Generic", mdb_entry["hname"], args.cdn_base), timeout=120)
    mdb_bytes = decompress_lz4(mdb_raw) if (mdb_entry["name"].endswith(".lz4") or mdb_raw[:4] == LZ4_FRAME_MAGIC) else mdb_raw

    args.dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.dest.with_suffix(".mdb.tmp")
    tmp.write_bytes(mdb_bytes)
    try:
        verify_sqlite(tmp)
        new_sha = sha256_file(tmp)
        old_sha = sha256_file(args.dest) if args.dest.is_file() else None
        changed = new_sha != old_sha
        if changed:
            os.replace(tmp, args.dest)
            print(f"Updated {args.dest} ({len(mdb_bytes):,} B, sha256={new_sha[:12]})")
        else:
            tmp.unlink(missing_ok=True)
            print(f"No change in {args.dest} (sha256={new_sha[:12]})")
    finally:
        tmp.unlink(missing_ok=True)

    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as f:
            f.write(f"changed={str(changed).lower()}\n")
            f.write(f"data_date={data_date}\n")
            f.write(f"resource_version={rv}\n")
            f.write(f"app_version={av}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
