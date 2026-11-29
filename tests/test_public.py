"""Public contract tests for tar and PAX parsing."""

from __future__ import annotations

import pytest

from tarpax import entry_path, parse_header, parse_octal, parse_pax, verify_checksum


def octal_field(value: int, width: int) -> bytes:
    return ("%0*o" % (width - 1, value)).encode("ascii") + b"\x00"


def tar_header(
    name: bytes = b"a.txt",
    prefix: bytes = b"",
    linkname: bytes = b"",
    size: int = 0,
    typeflag: bytes = b"0",
    size_field: bytes | None = None,
    checksum_from_signed: bool = False,
) -> bytes:
    block = bytearray(512)
    block[0:len(name)] = name
    block[100:108] = octal_field(0o644, 8)
    block[108:116] = octal_field(1000, 8)
    block[116:124] = octal_field(1000, 8)
    block[124:136] = size_field if size_field is not None else octal_field(size, 12)
    block[136:148] = octal_field(0, 12)
    block[148:156] = b" " * 8
    block[156:157] = typeflag
    block[157:157 + len(linkname)] = linkname
    block[257:263] = b"ustar\x00"
    block[263:265] = b"00"
    block[345:345 + len(prefix)] = prefix
    unsigned = sum(block)
    signed = sum(byte - 256 if byte > 127 else byte for byte in block)
    chosen = signed if checksum_from_signed else unsigned
    block[148:156] = ("%06o" % chosen).encode("ascii") + b"\x00 "
    return bytes(block)


def pax_record(key: str, value: str) -> bytes:
    payload = (" %s=%s\n" % (key, value)).encode("utf-8")
    length = len(payload) + 1
    while True:
        digits = str(length).encode("ascii")
        if len(digits) + len(payload) == length:
            return digits + payload
        length = len(digits) + len(payload)


def test_octal_fields_may_be_nul_terminated() -> None:
    assert parse_octal(b"000644\x00") == 0o644
    assert parse_octal(b"000644 ") == 0o644


def test_high_bit_binary_fields_are_supported() -> None:
    assert parse_octal(b"\x80\x00\x00\x00\x00\x00\x00\x10") == 16


def test_checksum_is_verified_and_corruption_is_rejected() -> None:
    header = tar_header()
    assert verify_checksum(header) > 0
    broken = bytearray(header)
    broken[0] ^= 0x01
    with pytest.raises(ValueError):
        verify_checksum(bytes(broken))


def test_header_name_stops_at_the_first_nul() -> None:
    header = tar_header(name=b"a.txt")
    assert parse_header(header)["name"] == "a.txt"


def test_pax_path_overrides_the_header_name() -> None:
    header = parse_header(tar_header(name=b"old.txt"))
    pax = parse_pax(pax_record("path", "new/dir.txt"))
    assert entry_path(header, pax) == "new/dir.txt"