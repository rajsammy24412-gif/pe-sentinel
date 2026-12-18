"""
Portable Executable analysis: headers, sections, imports, exports, resources,
TLS callbacks, overlay, signing status and packer detection.

Uses pefile when it is installed and falls back to a built-in struct parser so
the tool still works on a machine with no third-party packages.
"""

import datetime
import hashlib
import os
import struct

from .identify import shannon_entropy, entropy_verdict, human_size
from .signatures import (COMMON_SECTIONS, PACKER_EP_SIGNATURES, PACKER_SECTIONS,
                         SUSPICIOUS_EXPORTS, lookup_api)

try:
    import pefile
    HAVE_PEFILE = True
except ImportError:
    pefile = None
    HAVE_PEFILE = False

MACHINE_TYPES = {
    0x014c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0x01c0: "ARM",
    0xaa64: "ARM64", 0x01c4: "ARMv7 Thumb", 0x0200: "Itanium",
    0x01f0: "PowerPC", 0x0166: "MIPS", 0x5032: "RISC-V 32", 0x5064: "RISC-V 64",
}

SUBSYSTEMS = {
    1: "Native (driver)", 2: "Windows GUI", 3: "Windows console",
    5: "OS/2 console", 7: "POSIX console", 9: "Windows CE GUI",
    10: "EFI application", 11: "EFI boot service driver",
    12: "EFI runtime driver", 13: "EFI ROM", 14: "Xbox",
    16: "Windows boot application",
}

DLL_CHARACTERISTICS = {
    0x0020: "High-entropy ASLR", 0x0040: "ASLR (dynamic base)",
    0x0080: "Force integrity check", 0x0100: "DEP compatible",
    0x0200: "No isolation", 0x0400: "No SEH", 0x0800: "Do not bind",
    0x1000: "AppContainer", 0x2000: "WDM driver", 0x4000: "Control Flow Guard",
    0x8000: "Terminal server aware",
}


def _parse_hex_pattern(pattern):
    out = []
    for token in pattern.split():
        out.append(None if token == "??" else int(token, 16))
    return out


def _match_pattern(data, pattern):
    if len(data) < len(pattern):
        return False
    for i, expected in enumerate(pattern):
        if expected is not None and data[i] != expected:
            return False
    return True


def _timestamp_notes(ts):
    """Flag compile timestamps that cannot be genuine."""
    notes = []
    if ts == 0:
        return "Zero timestamp - stripped or crafted", None
    try:
        dt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "Invalid timestamp value (0x%08x)" % ts, None
    now = datetime.datetime.now(datetime.timezone.utc)
    if dt > now + datetime.timedelta(days=1):
        notes.append("Compile time is in the future - timestamp was forged")
    if dt.year < 1995:
        notes.append("Compile time predates the PE format in common use - forged")
    if ts == 0x5F5E0FF or dt.year > 2100:
        notes.append("Implausible timestamp")
    return ("; ".join(notes) if notes else None), dt


class PEReport(dict):
    """Plain dict with attribute access for convenience."""
    __getattr__ = dict.get


def analyse_pe(path, data):
    """Full static PE analysis. Returns a dict; never executes the sample."""
    report = {
        "parser": "pefile" if HAVE_PEFILE else "builtin",
        "errors": [],
        "findings": [],
    }
    if HAVE_PEFILE:
        try:
            return _analyse_with_pefile(path, data, report)
        except Exception as exc:  # malformed PEs are common in malware
            report["errors"].append("pefile failed: %s" % exc)
            report["parser"] = "builtin (pefile failed)"
    return _analyse_builtin(data, report)


def _analyse_with_pefile(path, data, report):
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    ])
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER

    is_dll = bool(fh.Characteristics & 0x2000)
    is_driver = oh.Subsystem == 1
    is_dotnet = False
    com = getattr(oh, "DATA_DIRECTORY", [None] * 16)[14] if len(oh.DATA_DIRECTORY) > 14 else None
    if com and com.VirtualAddress and com.Size:
        is_dotnet = True

    ts_note, ts_dt = _timestamp_notes(fh.TimeDateStamp)

    report.update({
        "format": "PE32+" if oh.Magic == 0x20b else "PE32",
        "machine": MACHINE_TYPES.get(fh.Machine, "Unknown (0x%04x)" % fh.Machine),
        "subsystem": SUBSYSTEMS.get(oh.Subsystem, "Unknown (%d)" % oh.Subsystem),
        "type": "Driver (.sys)" if is_driver else ("DLL" if is_dll else "Executable"),
        "dotnet": is_dotnet,
        "entry_point": hex(oh.AddressOfEntryPoint),
        "image_base": hex(oh.ImageBase),
        "section_count": fh.NumberOfSections,
        "timestamp": ts_dt.strftime("%Y-%m-%d %H:%M:%S UTC") if ts_dt else "invalid",
        "timestamp_raw": fh.TimeDateStamp,
        "timestamp_note": ts_note,
        "characteristics": _decode_characteristics(fh.Characteristics),
        "dll_characteristics": [v for k, v in DLL_CHARACTERISTICS.items()
                                if oh.DllCharacteristics & k],
        "checksum_declared": hex(oh.CheckSum),
    })

    report["aslr"] = bool(oh.DllCharacteristics & 0x0040)
    report["dep"] = bool(oh.DllCharacteristics & 0x0100)
    report["cfg"] = bool(oh.DllCharacteristics & 0x4000)

    try:
        actual = pe.generate_checksum()
        report["checksum_actual"] = hex(actual)
        if oh.CheckSum and actual != oh.CheckSum:
            report["findings"].append({
                "weight": 3, "attck": "T1036",
                "title": "PE checksum does not match the file contents",
                "detail": "Header declares %s, computed %s. The file was modified "
                          "after linking (patched, infected or packed)."
                          % (hex(oh.CheckSum), hex(actual)),
            })
    except Exception:
        pass

    try:
        report["imphash"] = pe.get_imphash() or None
    except Exception:
        report["imphash"] = None
    try:
        rich = pe.parse_rich_header()
        if rich and rich.get("clear_data"):
            report["rich_header_hash"] = hashlib.md5(rich["clear_data"]).hexdigest()
            report["rich_header_entries"] = len(rich.get("values", [])) // 2
        else:
            report["rich_header_hash"] = None
    except Exception:
        report["rich_header_hash"] = None

    sections, packer_names = [], set()
    ep = oh.AddressOfEntryPoint
    ep_section = None
    for idx, sec in enumerate(pe.sections):
        raw_name = sec.Name.rstrip(b"\x00")
        name = raw_name.decode("utf-8", "replace")
        body = sec.get_data() or b""
        ent = shannon_entropy(body) if body else 0.0
        chars = sec.Characteristics
        flags = []
        if chars & 0x20000000: flags.append("X")
        if chars & 0x40000000: flags.append("R")
        if chars & 0x80000000: flags.append("W")
        notes = []

        if name in PACKER_SECTIONS:
            packer_names.add(PACKER_SECTIONS[name])
            notes.append("packer section name (%s)" % PACKER_SECTIONS[name])
        elif name.lower() not in COMMON_SECTIONS and name:
            notes.append("non-standard name")
        if "W" in flags and "X" in flags:
            notes.append("writable AND executable")
        if sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 0:
            notes.append("no raw data but allocates memory (unpacked at runtime)")
        if sec.SizeOfRawData and sec.Misc_VirtualSize > sec.SizeOfRawData * 4:
            notes.append("virtual size far exceeds raw size (unpacking target)")
        if ent >= 7.2 and sec.SizeOfRawData > 512:
            notes.append("high entropy (%s)" % entropy_verdict(ent))
        if ent and ent <= 1.0 and sec.SizeOfRawData > 4096:
            notes.append("almost no variation - padding or placeholder")

        in_ep = sec.VirtualAddress <= ep < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if in_ep:
            ep_section = name
            if idx == len(pe.sections) - 1 and len(pe.sections) > 1:
                notes.append("contains the entry point in the LAST section (packer trait)")
            if "X" not in flags:
                notes.append("contains the entry point but is not marked executable")

        sections.append({
            "name": name, "index": idx,
            "virtual_address": hex(sec.VirtualAddress),
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": round(ent, 2),
            "entropy_note": entropy_verdict(ent),
            "flags": "".join(flags) or "-",
            "md5": hashlib.md5(body).hexdigest() if body else "",
            "notes": notes,
            "has_entry_point": in_ep,
        })
    report["sections"] = sections
    report["entry_point_section"] = ep_section
    if ep_section is None:
        report["findings"].append({
            "weight": 8, "attck": "T1027.002",
            "title": "Entry point lies outside every section",
            "detail": "AddressOfEntryPoint %s maps to no section. This is a hallmark of "
                      "a manually crafted or heavily packed binary." % hex(ep),
        })

    imports, suspicious, dll_list = {}, [], []
    total_imports = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = (entry.dll or b"").decode("utf-8", "replace")
        dll_list.append(dll)
        names = []
        for imp in entry.imports:
            if imp.name:
                fn = imp.name.decode("utf-8", "replace")
            else:
                fn = "ordinal_%s" % imp.ordinal
            names.append(fn)
            total_imports += 1
            hit = lookup_api(fn)
            if hit:
                cat, weight, attck, desc = hit
                suspicious.append({"api": fn, "dll": dll, "category": cat,
                                   "weight": weight, "attck": attck, "description": desc})
        imports[dll] = names

    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
        dll = (entry.dll or b"").decode("utf-8", "replace")
        names = imports.setdefault(dll + " (delay-loaded)", [])
        for imp in entry.imports:
            fn = imp.name.decode("utf-8", "replace") if imp.name else "ordinal_%s" % imp.ordinal
            names.append(fn)
            total_imports += 1
            hit = lookup_api(fn)
            if hit:
                cat, weight, attck, desc = hit
                suspicious.append({"api": fn, "dll": dll, "category": cat,
                                   "weight": weight, "attck": attck, "description": desc})

    report["imports"] = imports
    report["import_dlls"] = dll_list
    report["import_count"] = total_imports
    report["suspicious_imports"] = sorted(suspicious, key=lambda x: -x["weight"])

    if total_imports == 0 and not is_dotnet:
        report["findings"].append({
            "weight": 9, "attck": "T1027.002",
            "title": "No import table at all",
            "detail": "The binary imports nothing, so every API it uses must be resolved "
                      "at runtime. Typical of packed, encrypted or shellcode-style payloads.",
        })
    elif total_imports < 12 and not is_dotnet and not is_driver:
        report["findings"].append({
            "weight": 6, "attck": "T1027.002",
            "title": "Unusually small import table (%d functions)" % total_imports,
            "detail": "A functional Windows program normally imports dozens of APIs. "
                      "A handful of imports, usually LoadLibrary and GetProcAddress, "
                      "points to a packer or a runtime-resolving loader.",
        })

    exports = []
    for exp in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
        if exp.name:
            name = exp.name.decode("utf-8", "replace")
            exports.append(name)
            hit = SUSPICIOUS_EXPORTS.get(name.lower())
            if hit:
                weight, attck, desc = hit
                report["findings"].append({
                    "weight": weight, "attck": attck,
                    "title": "Notable export: %s" % name,
                    "detail": desc,
                })
    report["exports"] = exports[:200]
    report["export_count"] = len(exports)

    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    callbacks = []
    if tls and getattr(tls, "struct", None) and tls.struct.AddressOfCallBacks:
        try:
            ptr_size = 8 if oh.Magic == 0x20b else 4
            rva = tls.struct.AddressOfCallBacks - oh.ImageBase
            offset = pe.get_offset_from_rva(rva)
            while len(callbacks) < 16:
                raw = data[offset:offset + ptr_size]
                if len(raw) < ptr_size:
                    break
                value = int.from_bytes(raw, "little")
                if value == 0:
                    break
                callbacks.append(hex(value))
                offset += ptr_size
        except Exception:
            pass
    report["tls_callbacks"] = callbacks
    if callbacks:
        report["findings"].append({
            "weight": 7, "attck": "T1055",
            "title": "TLS callbacks present (%d)" % len(callbacks),
            "detail": "TLS callbacks run before the entry point. Malware uses them to "
                      "run anti-debug checks or unpack before a debugger reaches main().",
        })

    report["resources"] = _walk_resources(pe, data)

    sec_dir = oh.DATA_DIRECTORY[4] if len(oh.DATA_DIRECTORY) > 4 else None
    signed = bool(sec_dir and sec_dir.VirtualAddress and sec_dir.Size)
    report["signed"] = signed
    report["signature_size"] = sec_dir.Size if signed else 0
    if signed:
        report["signature_note"] = ("An Authenticode signature block is present. "
                                    "This tool does not validate the certificate chain - "
                                    "verify with signtool or Get-AuthenticodeSignature.")
    else:
        report["signature_note"] = "No Authenticode signature."

    pdb = None
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        entry = getattr(dbg, "entry", None)
        name = getattr(entry, "PdbFileName", None)
        if name:
            pdb = name.rstrip(b"\x00").decode("utf-8", "replace")
            break
    report["pdb_path"] = pdb

    report["version_info"] = _version_info(pe)
    report["overlay"] = _overlay(pe, data)

    report["packers"] = sorted(packer_names)
    ep_bytes = b""
    try:
        ep_bytes = pe.get_data(ep, 64) or b""
    except Exception:
        pass
    for pname, pattern in PACKER_EP_SIGNATURES:
        if _match_pattern(ep_bytes, _parse_hex_pattern(pattern)):
            if pname not in report["packers"]:
                report["packers"].append(pname)
            break
    report["entry_point_bytes"] = ep_bytes[:32].hex(" ") if ep_bytes else ""

    _packing_verdict(report, data)
    _manifest_check(report)
    pe.close()
    return report


def _decode_characteristics(value):
    table = {
        0x0001: "Relocations stripped", 0x0002: "Executable image",
        0x0004: "Line numbers stripped", 0x0008: "Local symbols stripped",
        0x0020: "Large address aware", 0x0100: "32-bit machine",
        0x0200: "Debug info stripped", 0x0400: "Removable run from swap",
        0x0800: "Net run from swap", 0x1000: "System file",
        0x2000: "DLL", 0x4000: "Uniprocessor only",
    }
    return [v for k, v in table.items() if value & k]


def _walk_resources(pe, data):
    out = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if not root:
        return out
    try:
        for rtype in root.entries:
            type_name = (rtype.name.decode("utf-8", "replace") if rtype.name
                         else pefile.RESOURCE_TYPE.get(rtype.struct.Id, "ID_%d" % rtype.struct.Id))
            for rid in getattr(rtype, "directory", type("x", (), {"entries": []})).entries:
                for lang in getattr(rid, "directory", type("x", (), {"entries": []})).entries:
                    d = lang.data.struct
                    try:
                        blob = pe.get_data(d.OffsetToData, min(d.Size, 1 << 20))
                    except Exception:
                        blob = b""
                    ent = shannon_entropy(blob) if blob else 0.0
                    note = []
                    if blob[:2] == b"MZ":
                        note.append("contains a PE executable")
                    elif blob[:4] == b"\x7fELF":
                        note.append("contains an ELF executable")
                    elif blob[:2] == b"PK":
                        note.append("contains a ZIP container")
                    elif blob[:4] == b"%PDF":
                        note.append("contains a PDF")
                    if ent >= 7.2 and d.Size > 1024:
                        note.append("high entropy (%s)" % entropy_verdict(ent))
                    out.append({
                        "type": str(type_name),
                        "id": getattr(rid.struct, "Id", None),
                        "size": d.Size,
                        "size_human": human_size(d.Size),
                        "entropy": round(ent, 2),
                        "notes": note,
                    })
                    if len(out) > 400:
                        return out
    except Exception:
        pass
    return out


def _version_info(pe):
    info = {}
    try:
        for fileinfo in getattr(pe, "FileInfo", []) or []:
            entries = fileinfo if isinstance(fileinfo, list) else [fileinfo]
            for item in entries:
                if getattr(item, "Key", b"") == b"StringFileInfo":
                    for st in item.StringTable:
                        for k, v in st.entries.items():
                            info[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    except Exception:
        pass
    return info


def _overlay(pe, data):
    try:
        offset = pe.get_overlay_data_start_offset()
    except Exception:
        offset = None
    if offset is None or offset >= len(data):
        return None
    blob = data[offset:]
    ent = shannon_entropy(blob[:1 << 20])
    kind = None
    if blob[:2] == b"MZ":
        kind = "PE executable appended"
    elif blob[:2] == b"PK":
        kind = "ZIP container appended"
    elif blob[:4] == b"%PDF":
        kind = "PDF appended"
    elif blob[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        kind = "OLE2 document appended"
    elif blob[:4] == b"Rar!":
        kind = "RAR archive appended"
    elif blob[:5] == b"7z\xbc\xaf\x27":
        kind = "7-Zip archive appended"
    return {
        "offset": offset, "offset_hex": hex(offset),
        "size": len(blob), "size_human": human_size(len(blob)),
        "entropy": round(ent, 2),
        "entropy_note": entropy_verdict(ent),
        "embedded_type": kind,
        "percent_of_file": round(100.0 * len(blob) / max(1, len(data)), 1),
    }


def _manifest_check(report):
    for res in report.get("resources", []):
        if str(res.get("type")) == "RT_MANIFEST":
            report["has_manifest"] = True
            return
    report["has_manifest"] = False


def _packing_verdict(report, data):
    """Combine the individual packing signals into one judgement."""
    signals, score = [], 0
    if report.get("packers"):
        signals.append("packer signature: %s" % ", ".join(report["packers"]))
        score += 40
    secs = report.get("sections", [])
    high = [s for s in secs if s["entropy"] >= 7.2 and s["raw_size"] > 4096]
    if high:
        signals.append("%d high-entropy section(s): %s"
                       % (len(high), ", ".join(s["name"] for s in high)))
        score += 20 + 5 * min(3, len(high))
    rwx = [s for s in secs if "W" in s["flags"] and "X" in s["flags"]]
    if rwx:
        signals.append("writable+executable section(s): %s"
                       % ", ".join(s["name"] for s in rwx))
        score += 20
    novirt = [s for s in secs if s["raw_size"] == 0 and s["virtual_size"] > 0]
    if novirt:
        signals.append("section(s) with no raw data: %s"
                       % ", ".join(s["name"] for s in novirt))
        score += 15
    if report.get("import_count", 99) < 12 and not report.get("dotnet"):
        signals.append("tiny import table (%d)" % report.get("import_count", 0))
        score += 20
    unusual = [s for s in secs if "non-standard name" in s["notes"]]
    if unusual:
        signals.append("non-standard section name(s): %s"
                       % ", ".join(s["name"] for s in unusual))
        score += 10
    last_ep = [s for s in secs if s.get("has_entry_point")
               and "contains the entry point in the LAST section (packer trait)" in s["notes"]]
    if last_ep:
        signals.append("entry point sits in the last section")
        score += 15

    report["packing"] = {
        "likely_packed": score >= 40,
        "confidence": min(100, score),
        "signals": signals,
    }
    if score >= 40:
        report["findings"].append({
            "weight": 7 if score < 70 else 9,
            "attck": "T1027.002",
            "title": "Binary appears packed or obfuscated (confidence %d%%)" % min(100, score),
            "detail": "; ".join(signals) or "multiple packing signals",
        })


def _analyse_builtin(data, report):
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            report["errors"].append("No PE signature at e_lfanew")
            return report
        machine, nsec, tstamp = struct.unpack_from("<HHI", data, pe_off + 4)
        opt_size, chars = struct.unpack_from("<HH", data, pe_off + 20)
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        pe32plus = magic == 0x20b
        aoe = struct.unpack_from("<I", data, opt_off + 16)[0]
        subsystem = struct.unpack_from("<H", data, opt_off + (68 if pe32plus else 68))[0]

        ts_note, ts_dt = _timestamp_notes(tstamp)
        report.update({
            "format": "PE32+" if pe32plus else "PE32",
            "machine": MACHINE_TYPES.get(machine, "Unknown (0x%04x)" % machine),
            "subsystem": SUBSYSTEMS.get(subsystem, "Unknown (%d)" % subsystem),
            "type": "DLL" if chars & 0x2000 else "Executable",
            "entry_point": hex(aoe),
            "section_count": nsec,
            "timestamp": ts_dt.strftime("%Y-%m-%d %H:%M:%S UTC") if ts_dt else "invalid",
            "timestamp_raw": tstamp,
            "timestamp_note": ts_note,
            "characteristics": _decode_characteristics(chars),
            "imports": {}, "import_count": 0, "suspicious_imports": [],
            "exports": [], "export_count": 0, "resources": [],
            "tls_callbacks": [], "version_info": {}, "overlay": None,
            "signed": False, "dotnet": False, "packers": [],
        })

        sec_off = opt_off + opt_size
        sections, packer_names = [], set()
        end_of_raw = 0
        for i in range(min(nsec, 96)):
            base = sec_off + i * 40
            raw = data[base:base + 40]
            if len(raw) < 40:
                break
            name = raw[:8].rstrip(b"\x00").decode("utf-8", "replace")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", raw, 8)
            scharacteristics = struct.unpack_from("<I", raw, 36)[0]
            body = data[raddr:raddr + rsize] if rsize else b""
            end_of_raw = max(end_of_raw, raddr + rsize)
            ent = shannon_entropy(body) if body else 0.0
            flags = []
            if scharacteristics & 0x20000000: flags.append("X")
            if scharacteristics & 0x40000000: flags.append("R")
            if scharacteristics & 0x80000000: flags.append("W")
            notes = []
            if name in PACKER_SECTIONS:
                packer_names.add(PACKER_SECTIONS[name])
                notes.append("packer section name (%s)" % PACKER_SECTIONS[name])
            elif name.lower() not in COMMON_SECTIONS and name:
                notes.append("non-standard name")
            if "W" in flags and "X" in flags:
                notes.append("writable AND executable")
            if rsize == 0 and vsize > 0:
                notes.append("no raw data but allocates memory (unpacked at runtime)")
            if ent >= 7.2 and rsize > 512:
                notes.append("high entropy (%s)" % entropy_verdict(ent))
            in_ep = vaddr <= aoe < vaddr + max(vsize, rsize)
            if in_ep and i == nsec - 1 and nsec > 1:
                notes.append("contains the entry point in the LAST section (packer trait)")
            sections.append({
                "name": name, "index": i, "virtual_address": hex(vaddr),
                "virtual_size": vsize, "raw_size": rsize,
                "entropy": round(ent, 2), "entropy_note": entropy_verdict(ent),
                "flags": "".join(flags) or "-", "md5": hashlib.md5(body).hexdigest() if body else "",
                "notes": notes, "has_entry_point": in_ep,
            })
        report["sections"] = sections
        report["packers"] = sorted(packer_names)
        if end_of_raw and len(data) > end_of_raw:
            blob = data[end_of_raw:]
            report["overlay"] = {
                "offset": end_of_raw, "offset_hex": hex(end_of_raw),
                "size": len(blob), "size_human": human_size(len(blob)),
                "entropy": round(shannon_entropy(blob[:1 << 20]), 2),
                "entropy_note": entropy_verdict(shannon_entropy(blob[:1 << 20])),
                "embedded_type": "PE executable appended" if blob[:2] == b"MZ" else None,
                "percent_of_file": round(100.0 * len(blob) / max(1, len(data)), 1),
            }
        _packing_verdict(report, data)
        report["findings"].append({
            "weight": 0, "attck": None,
            "title": "Analysed with the built-in parser",
            "detail": "pefile is not installed, so imports, resources and signature "
                      "details were not parsed. Install pefile for full coverage.",
        })
    except (struct.error, IndexError) as exc:
        report["errors"].append("Malformed PE: %s" % exc)
    return report
