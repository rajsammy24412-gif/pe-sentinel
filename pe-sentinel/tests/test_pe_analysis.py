import struct

from pe_sentinel import analyse_pe


def _minimal_pe32() -> bytes:
    """Construct a minimal synthetic PE32 header buffer for fallback parser tests."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    file_header = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 224, 0x0102)
    opt_header = bytearray(224)
    struct.pack_into("<H", opt_header, 0, 0x10B)  # PE32
    struct.pack_into("<I", opt_header, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<H", opt_header, 68, 3)  # Windows console

    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<IIII", section, 8, 0x1000, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", section, 36, 0x60000020)  # R|X|CODE

    buf = bytearray(0x400)
    buf[0:0x80] = dos_header
    cursor = 0x80
    buf[cursor : cursor + 4] = pe_sig
    cursor += 4
    buf[cursor : cursor + 20] = file_header
    cursor += 20
    buf[cursor : cursor + 224] = opt_header
    cursor += 224
    buf[cursor : cursor + 40] = section
    return bytes(buf)


def test_analyse_pe_handles_malformed_input() -> None:
    report = analyse_pe("bad.bin", b"not-a-pe")
    assert "errors" in report
    assert report["errors"]


def test_analyse_pe_parses_minimal_header() -> None:
    report = analyse_pe("sample.exe", _minimal_pe32())
    assert report["format"] == "PE32"
    assert report["section_count"] == 1
    assert report["sections"][0]["name"] == ".text"
