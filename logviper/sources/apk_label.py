"""Pure-Python Android binary manifest (AXML), resources.arsc, and remote APK label extractor."""

from __future__ import annotations

import re
import shlex
import struct
import subprocess
import zlib
from dataclasses import dataclass

_RES_STRING_POOL_TYPE = 0x0001
_RES_TABLE_TYPE = 0x0002
_RES_XML_TYPE = 0x0003
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_RES_TABLE_PACKAGE_TYPE = 0x0200
_RES_TABLE_TYPE_TYPE = 0x0201

_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_INT_BOOLEAN = 0x12

_ATTR_LABEL_RES_ID = 0x01010001
_ATTR_NAME_RES_ID = 0x01010003
_ATTR_ENABLED_RES_ID = 0x0101000E

_FLAG_UTF8 = 0x0100
_FLAG_SPARSE = 0x01
_FLAG_OFFSET16 = 0x02
_FLAG_COMPLEX = 0x0001
_NO_ENTRY = 0xFFFFFFFF
_NO_ENTRY_16 = 0xFFFF

_ZIP_EOCD_SIG = b"PK\x05\x06"
_ZIP_CD_SIG = b"PK\x01\x02"
_ZIP_LFH_SIG = b"PK\x03\x04"


@dataclass(frozen=True, slots=True)
class ZipMemberInfo:
    """Central Directory metadata for a single ZIP/APK entry."""

    name: str
    compress_method: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int


def _read_u8_len(buf: bytes, offset: int) -> tuple[int, int]:
    """Read Android UTF-8 string-pool 1-or-2 byte length prefix."""
    val = buf[offset]
    if val & 0x80:
        val = ((val & 0x7F) << 8) | buf[offset + 1]
        return val, offset + 2
    return val, offset + 1


def _read_u16_len(buf: bytes, offset: int) -> tuple[int, int]:
    """Read Android UTF-16 string-pool 2-or-4 byte length prefix."""
    val = struct.unpack_from("<H", buf, offset)[0]
    if val & 0x8000:
        val2 = struct.unpack_from("<H", buf, offset + 2)[0]
        return ((val & 0x7FFF) << 16) | val2, offset + 4
    return val, offset + 2


def parse_string_pool(chunk: bytes, offset: int = 0) -> list[str]:
    """Parse an Android `RES_STRING_POOL_TYPE` chunk into a list of strings."""
    if offset + 28 > len(chunk):
        return []
    ctype, header_size, chunk_size = struct.unpack_from("<HHI", chunk, offset)
    if ctype != _RES_STRING_POOL_TYPE or chunk_size < 28:
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", chunk, offset + 8
    )
    is_utf8 = bool(flags & _FLAG_UTF8)
    offsets_base = offset + header_size
    strings_base = offset + strings_start
    limit = min(len(chunk), offset + chunk_size)

    out: list[str] = []
    for i in range(string_count):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > limit:
            break
        str_off = struct.unpack_from("<I", chunk, off_pos)[0]
        pos = strings_base + str_off
        if pos >= limit:
            out.append("")
            continue
        try:
            if is_utf8:
                _, pos = _read_u8_len(chunk, pos)
                byte_len, pos = _read_u8_len(chunk, pos)
                raw = chunk[pos : min(limit, pos + byte_len)]
                out.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _read_u16_len(chunk, pos)
                raw = chunk[pos : min(limit, pos + char_len * 2)]
                out.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            out.append("")
    return out


def _config_priority(chunk: bytes, config_offset: int) -> int:
    """Rank a `ResTable_config` block: default locale (3) > English (2) > other (1)."""
    if config_offset + 12 > len(chunk):
        return 1
    config_size = struct.unpack_from("<I", chunk, config_offset)[0]
    if config_size < 12:
        return 1
    lang = chunk[config_offset + 8 : config_offset + 10]
    country = chunk[config_offset + 10 : config_offset + 12]
    if lang == b"\x00\x00" and country == b"\x00\x00":
        return 3
    if lang == b"en":
        return 2
    return 1


def resolve_resource_strings(arsc_bytes: bytes, res_ids: set[int]) -> dict[int, str]:
    """Resolve Android `0xPPTTEEEE` string resource IDs from `resources.arsc` bytes."""
    if not res_ids or len(arsc_bytes) < 12:
        return {}
    ctype, header_size, total_size = struct.unpack_from("<HHI", arsc_bytes, 0)
    if ctype != _RES_TABLE_TYPE:
        return {}

    global_strings: list[str] = []
    # Map (pkg_id, type_id, entry_id) -> (priority, (data_type, data))
    entries_by_id: dict[int, tuple[int, tuple[int, int]]] = {}

    # Track target (pkg_id, type_id) pairs so we can resolve references across hops
    pending_ids = set(res_ids)
    resolved: dict[int, str] = {}

    # First pass: locate global string pool and collect all simple string/ref entries for needed packages
    needed_pkgs = {(rid >> 24) & 0xFF for rid in pending_ids if rid}
    pos = header_size
    end = min(len(arsc_bytes), total_size)

    while pos + 8 <= end:
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", arsc_bytes, pos)
        if c_size < 8 or pos + c_size > end:
            break
        if c_type == _RES_STRING_POOL_TYPE and not global_strings:
            global_strings = parse_string_pool(arsc_bytes, pos)
        elif c_type == _RES_TABLE_PACKAGE_TYPE and c_hdr >= 12:
            pkg_id = struct.unpack_from("<I", arsc_bytes, pos + 8)[0] & 0xFF
            if pkg_id in needed_pkgs:
                sub = pos + c_hdr
                pkg_end = pos + c_size
                while sub + 8 <= pkg_end:
                    s_type, s_hdr, s_size = struct.unpack_from("<HHI", arsc_bytes, sub)
                    if s_size < 8 or sub + s_size > pkg_end:
                        break
                    if s_type == _RES_TABLE_TYPE_TYPE and s_hdr >= 24:
                        type_id, flags = struct.unpack_from("<BB", arsc_bytes, sub + 8)
                        entry_count, entries_start = struct.unpack_from("<II", arsc_bytes, sub + 12)
                        prio = _config_priority(arsc_bytes, sub + 20)
                        offsets_pos = sub + s_hdr
                        data_base = sub + entries_start

                        def _record(entry_idx: int, rel_off: int) -> None:
                            ent_pos = data_base + rel_off
                            if ent_pos + 16 > sub + s_size:
                                return
                            ent_size, ent_flags, _key = struct.unpack_from("<HHI", arsc_bytes, ent_pos)
                            if ent_flags & _FLAG_COMPLEX:
                                return
                            val_pos = ent_pos + ent_size
                            if val_pos + 8 > sub + s_size:
                                return
                            _vsize, _res0, data_type, data = struct.unpack_from("<HBBI", arsc_bytes, val_pos)
                            if data_type not in (_TYPE_STRING, _TYPE_REFERENCE):
                                return
                            rid = (pkg_id << 24) | (type_id << 16) | entry_idx
                            prev = entries_by_id.get(rid)
                            if prev is None or prio > prev[0]:
                                entries_by_id[rid] = (prio, (data_type, data))

                        if flags & _FLAG_SPARSE:
                            for idx in range(entry_count):
                                p = offsets_pos + idx * 4
                                if p + 4 > sub + s_size:
                                    break
                                e_idx, off16 = struct.unpack_from("<HH", arsc_bytes, p)
                                _record(e_idx, off16 * 4)
                        elif flags & _FLAG_OFFSET16:
                            for idx in range(entry_count):
                                p = offsets_pos + idx * 2
                                if p + 2 > sub + s_size:
                                    break
                                off16 = struct.unpack_from("<H", arsc_bytes, p)[0]
                                if off16 != _NO_ENTRY_16:
                                    _record(idx, off16 * 4)
                        else:
                            for idx in range(entry_count):
                                p = offsets_pos + idx * 4
                                if p + 4 > sub + s_size:
                                    break
                                off32 = struct.unpack_from("<I", arsc_bytes, p)[0]
                                if off32 != _NO_ENTRY:
                                    _record(idx, off32)

                    sub += s_size
        pos += c_size

    if not global_strings:
        return {}

    for rid in pending_ids:
        cur = rid
        for _ in range(5):
            item = entries_by_id.get(cur)
            if item is None:
                break
            dtype, data = item[1]
            if dtype == _TYPE_STRING:
                if 0 <= data < len(global_strings):
                    text = global_strings[data].strip()
                    if text:
                        resolved[rid] = text
                break
            if dtype == _TYPE_REFERENCE and data != cur:
                cur = data
            else:
                break

    return resolved


def parse_manifest_labels(manifest_bytes: bytes) -> tuple[tuple[str, int | str] | None, tuple[str, int | str] | None]:
    """Extract `(launcher_label_ref, app_label_ref)` from binary `AndroidManifest.xml`.

    Each item is `('string', text)` or `('res', res_id)` or `None`.
    """
    if len(manifest_bytes) < 8:
        return None, None
    ctype, header_size, total_size = struct.unpack_from("<HHI", manifest_bytes, 0)
    if ctype != _RES_XML_TYPE:
        return None, None

    strings: list[str] = []
    res_map: list[int] = []
    app_label: tuple[str, int | str] | None = None
    launcher_label: tuple[str, int | str] | None = None

    stack: list[str] = []
    in_activity = False
    activity_enabled = True
    activity_label: tuple[str, int | str] | None = None
    in_intent_filter = False
    has_main = False
    has_launcher = False

    def _str_at(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    def _attr_res_id(name_idx: int) -> int:
        return res_map[name_idx] if 0 <= name_idx < len(res_map) else 0

    def _extract_label_val(data_type: int, data: int, raw_idx: int) -> tuple[str, int | str] | None:
        if data_type == _TYPE_STRING:
            text = _str_at(data).strip() or _str_at(raw_idx).strip()
            return ("string", text) if text else None
        if data_type == _TYPE_REFERENCE and data:
            return ("res", data)
        raw = _str_at(raw_idx).strip()
        return ("string", raw) if raw else None

    pos = header_size
    end = min(len(manifest_bytes), total_size)
    while pos + 8 <= end:
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", manifest_bytes, pos)
        if c_size < 8 or pos + c_size > end:
            break

        if c_type == _RES_STRING_POOL_TYPE and not strings:
            strings = parse_string_pool(manifest_bytes, pos)
        elif c_type == _RES_XML_RESOURCE_MAP_TYPE:
            count = (c_size - c_hdr) // 4
            if count > 0:
                res_map = list(struct.unpack_from(f"<{count}I", manifest_bytes, pos + c_hdr))
        elif c_type == _RES_XML_START_ELEMENT_TYPE and pos + c_hdr + 20 <= end:
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<iiHHH", manifest_bytes, pos + c_hdr
            )
            tag = _str_at(name_idx)
            stack.append(tag)

            attrs_base = pos + c_hdr + attr_start
            cur_label: tuple[str, int | str] | None = None
            cur_name: str | None = None
            cur_enabled = True

            for i in range(attr_count):
                a_pos = attrs_base + i * attr_size
                if a_pos + 20 > pos + c_size:
                    break
                _a_ns, a_name_idx, a_raw_idx, _v_sz, _v_r0, v_type, v_data = struct.unpack_from(
                    "<iiiHBBI", manifest_bytes, a_pos
                )
                a_res = _attr_res_id(a_name_idx)
                a_name = _str_at(a_name_idx)
                if a_res == _ATTR_LABEL_RES_ID or (a_res == 0 and a_name == "label"):
                    cur_label = _extract_label_val(v_type, v_data, a_raw_idx)
                elif a_res == _ATTR_NAME_RES_ID or (a_res == 0 and a_name == "name"):
                    if v_type == _TYPE_STRING:
                        cur_name = _str_at(v_data)
                    elif a_raw_idx >= 0:
                        cur_name = _str_at(a_raw_idx)
                elif a_res == _ATTR_ENABLED_RES_ID or (a_res == 0 and a_name == "enabled"):
                    if v_type == _TYPE_INT_BOOLEAN and v_data == 0:
                        cur_enabled = False

            if tag == "application" and app_label is None and cur_label is not None:
                app_label = cur_label
            elif tag in ("activity", "activity-alias"):
                in_activity = True
                activity_enabled = cur_enabled
                activity_label = cur_label
                has_main = False
                has_launcher = False
            elif tag == "intent-filter" and in_activity:
                in_intent_filter = True
                has_main = False
                has_launcher = False
            elif tag == "action" and in_intent_filter and cur_name == "android.intent.action.MAIN":
                has_main = True
            elif tag == "category" and in_intent_filter and cur_name == "android.intent.category.LAUNCHER":
                has_launcher = True

        elif c_type == _RES_XML_END_ELEMENT_TYPE and pos + c_hdr + 8 <= end:
            _ns, name_idx = struct.unpack_from("<ii", manifest_bytes, pos + c_hdr)
            tag = _str_at(name_idx)
            if stack:
                stack.pop()
            if tag == "intent-filter" and in_intent_filter:
                if has_main and has_launcher and activity_enabled and activity_label is not None:
                    if launcher_label is None:
                        launcher_label = activity_label
                in_intent_filter = False
            elif tag in ("activity", "activity-alias"):
                in_activity = False
                activity_label = None
                activity_enabled = True

        pos += c_size

    return launcher_label, app_label


def parse_zip_central_directory(cd_bytes: bytes, target_names: set[str]) -> dict[str, ZipMemberInfo]:
    """Parse ZIP Central Directory entries matching `target_names`."""
    found: dict[str, ZipMemberInfo] = {}
    pos = 0
    length = len(cd_bytes)
    while pos + 46 <= length:
        if cd_bytes[pos : pos + 4] != _ZIP_CD_SIG:
            idx = cd_bytes.find(_ZIP_CD_SIG, pos + 1)
            if idx < 0:
                break
            pos = idx
            if pos + 46 > length:
                break
        (
            _ver_made,
            _ver_need,
            _flags,
            method,
            _mtime,
            _mdate,
            _crc,
            comp_sz,
            uncomp_sz,
            fname_len,
            extra_len,
            comment_len,
            _disk_start,
            _int_attr,
            _ext_attr,
            local_off,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd_bytes, pos + 4)
        total_rec = 46 + fname_len + extra_len + comment_len
        if pos + total_rec > length:
            break
        name = cd_bytes[pos + 46 : pos + 46 + fname_len].decode("utf-8", errors="replace")
        if name in target_names:
            found[name] = ZipMemberInfo(
                name=name,
                compress_method=method,
                compressed_size=comp_sz,
                uncompressed_size=uncomp_sz,
                local_header_offset=local_off,
            )
            if len(found) == len(target_names):
                break
        pos += total_rec
    return found


def find_eocd(tail_bytes: bytes) -> tuple[int, int, int] | None:
    """Locate ZIP End of Central Directory and return `(eocd_idx, cd_size, cd_offset)`."""
    idx = tail_bytes.rfind(_ZIP_EOCD_SIG)
    while idx >= 0:
        if idx + 22 <= len(tail_bytes):
            comment_len = struct.unpack_from("<H", tail_bytes, idx + 20)[0]
            if idx + 22 + comment_len == len(tail_bytes):
                cd_size, cd_offset = struct.unpack_from("<II", tail_bytes, idx + 12)
                return idx, cd_size, cd_offset
        idx = tail_bytes.rfind(_ZIP_EOCD_SIG, 0, idx)
    return None


def _decompress_zip_member(raw_blob: bytes, info: ZipMemberInfo) -> bytes | None:
    """Slice local file header from `raw_blob` and decompress member payload."""
    if len(raw_blob) < 30 or raw_blob[:4] != _ZIP_LFH_SIG:
        return None
    fname_len, extra_len = struct.unpack_from("<HH", raw_blob, 26)
    data_start = 30 + fname_len + extra_len
    data_end = data_start + info.compressed_size
    if data_end > len(raw_blob):
        return None
    payload = raw_blob[data_start:data_end]
    if info.compress_method == 0:
        return payload
    if info.compress_method == 8:
        try:
            return zlib.decompress(payload, -zlib.MAX_WBITS)
        except zlib.error:
            return None
    return None


def _adb_exec_out(
    adb_bin: str,
    shell_cmd: str,
    serial: str | None = None,
    timeout: float = 5.0,
) -> bytes | None:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["exec-out", "sh", "-c", shell_cmd])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def fetch_apk_members_via_adb(
    adb_bin: str,
    apk_path: str,
    member_names: set[str],
    serial: str | None = None,
    timeout: float = 6.0,
) -> dict[str, bytes]:
    """Fetch specific ZIP members (`resources.arsc`, `AndroidManifest.xml`) from an on-device APK."""
    if not apk_path or not member_names:
        return {}

    q_path = shlex.quote(apk_path)
    tail = _adb_exec_out(adb_bin, f"tail -c 65536 {q_path}", serial=serial, timeout=timeout)
    entries: dict[str, ZipMemberInfo] = {}

    if tail:
        eocd = find_eocd(tail)
        if eocd is not None:
            eocd_idx, cd_size, cd_offset = eocd
            if eocd_idx >= cd_size:
                cd_bytes = tail[eocd_idx - cd_size : eocd_idx]
                entries = parse_zip_central_directory(cd_bytes, member_names)
            elif cd_size < 16_000_000 and cd_offset != 0xFFFFFFFF:
                cd_bytes = _adb_exec_out(
                    adb_bin,
                    f"tail -c +{cd_offset + 1} {q_path} | head -c {cd_size}",
                    serial=serial,
                    timeout=timeout,
                )
                if cd_bytes:
                    entries = parse_zip_central_directory(cd_bytes, member_names)

    out: dict[str, bytes] = {}
    for name in member_names:
        info = entries.get(name)
        if info is None:
            continue
        read_len = 30 + len(name.encode("utf-8")) + 512 + info.compressed_size
        blob = _adb_exec_out(
            adb_bin,
            f"tail -c +{info.local_header_offset + 1} {q_path} | head -c {read_len}",
            serial=serial,
            timeout=timeout,
        )
        if blob and len(blob) >= 30 and blob[:4] == _ZIP_LFH_SIG:
            fname_len, extra_len = struct.unpack_from("<HH", blob, 26)
            needed = 30 + fname_len + extra_len + info.compressed_size
            if len(blob) < needed:
                blob = _adb_exec_out(
                    adb_bin,
                    f"tail -c +{info.local_header_offset + 1} {q_path} | head -c {needed}",
                    serial=serial,
                    timeout=timeout,
                )
            if blob:
                data = _decompress_zip_member(blob, info)
                if data is not None:
                    out[name] = data

    # Secondary fallback if tail/head wasn't supported on a legacy Android build
    missing = member_names - set(out.keys())
    if missing:
        for name in missing:
            data = _adb_exec_out(
                adb_bin,
                f"unzip -p {q_path} {shlex.quote(name)}",
                serial=serial,
                timeout=timeout,
            )
            if data:
                out[name] = data

    return out


def extract_app_label_from_remote_apk(
    adb_bin: str,
    apk_path: str,
    *,
    known_res_ids: tuple[int | None, int | None] = (None, None),
    serial: str | None = None,
    timeout: float = 6.0,
) -> str | None:
    """Resolve the exact launcher/application label from an APK on the connected Android device.

    Args:
        adb_bin: Path to `adb` executable.
        apk_path: On-device path to `base.apk`.
        known_res_ids: Optional `(launcher_res_id, app_res_id)` from `cmd package` / `dumpsys`.
        serial: Optional device serial.
        timeout: Timeout per adb exec-out call.
    """
    launcher_res, app_res = known_res_ids
    need_manifest = launcher_res is None and app_res is None
    wanted = {"resources.arsc"}
    if need_manifest:
        wanted.add("AndroidManifest.xml")

    members = fetch_apk_members_via_adb(adb_bin, apk_path, wanted, serial=serial, timeout=timeout)
    arsc_bytes = members.get("resources.arsc")

    candidate_res_ids: list[int] = []
    if launcher_res:
        candidate_res_ids.append(launcher_res)
    if app_res and app_res != launcher_res:
        candidate_res_ids.append(app_res)

    if need_manifest and "AndroidManifest.xml" in members:
        m_launcher, m_app = parse_manifest_labels(members["AndroidManifest.xml"])
        for ref in (m_launcher, m_app):
            if ref is None:
                continue
            kind, val = ref
            if kind == "string" and isinstance(val, str) and val:
                return val
            if kind == "res" and isinstance(val, int) and val not in candidate_res_ids:
                candidate_res_ids.append(val)

    if not candidate_res_ids or not arsc_bytes:
        return None

    resolved = resolve_resource_strings(arsc_bytes, set(candidate_res_ids))
    for rid in candidate_res_ids:
        val = resolved.get(rid)
        if val:
            return val
    return None
