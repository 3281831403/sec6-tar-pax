"""POSIX tar header and PAX extended record parsing.

Backup tooling exchanges tar streams with GNU and BSD writers.  Numeric fields
may be NUL terminated, space padded or base-256; PAX records carry their own
byte length; a header is only accepted after its checksum is verified.
"""

from __future__ import annotations

BLOCK = 512


def parse_octal(field):
    """Return the integer stored in a tar numeric field."""
    if not isinstance(field, (bytes, bytearray)):
        raise ValueError("numeric field must be bytes")
    raw = bytes(field)
    if not raw:
        raise ValueError("empty numeric field")
    if raw[0] & 0x80:
        value = raw[0] & 0x7F
        for byte in raw[1:]:
            value = (value << 8) | byte
        return value
    text = raw.split(b"\x00", 1)[0].strip(b" ")
    if not text:
        return 0
    try:
        return int(text, 8)
    except ValueError:
        raise ValueError("invalid octal field")


def verify_checksum(header):
    """Return the stored checksum after checking both signed and unsigned sums."""
    if not isinstance(header, (bytes, bytearray)) or len(header) != BLOCK:
        raise ValueError("header must be one 512 byte block")
    raw = bytes(header)
    stored = parse_octal(raw[148:156])
    unsigned = sum(raw[:148]) + 8 * 32 + sum(raw[156:])
    signed = (
        sum(byte - 256 if byte > 127 else byte for byte in raw[:148])
        + 8 * 32
        + sum(byte - 256 if byte > 127 else byte for byte in raw[156:])
    )
    if stored not in (unsigned, signed):
        raise ValueError("bad header checksum")
    return stored


def parse_header(block):
    """Return the parsed fields of a ustar header block."""
    verify_checksum(block)
    raw = bytes(block)
    if raw[257:262] != b"ustar":
        raise ValueError("unsupported tar magic")
    name = raw[0:100].split(b"\x00", 1)[0].decode("utf-8", "surrogateescape")
    typeflag = raw[156:157].decode("ascii", "replace")
    if typeflag == "\x00":
        typeflag = "0"
    linkname = raw[157:257].split(b"\x00", 1)[0].decode("utf-8", "surrogateescape")
    prefix = raw[345:500].split(b"\x00", 1)[0].decode("utf-8", "surrogateescape")
    return {
        "name": name,
        "prefix": prefix,
        "mode": parse_octal(raw[100:108]),
        "uid": parse_octal(raw[108:116]),
        "gid": parse_octal(raw[116:124]),
        "size": parse_octal(raw[124:136]),
        "mtime": parse_octal(raw[136:148]),
        "typeflag": typeflag,
        "linkname": linkname,
    }


def parse_pax(data):
    """Return the key/value records of a PAX extended header payload."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("pax data must be bytes")
    raw = bytes(data)
    records = {}
    index = 0
    while index < len(raw):
        if raw[index] == 0:
            if raw[index:].strip(b"\x00"):
                raise ValueError("garbage after pax records")
            break
        space = raw.find(b" ", index)
        if space < 0:
            raise ValueError("pax record has no length")
        try:
            length = int(raw[index:space], 10)
        except ValueError:
            raise ValueError("bad pax record length")
        end = index + length
        if length <= 0 or end > len(raw) or end <= space + 1:
            raise ValueError("pax record length out of range")
        record = raw[space + 1:end]
        if not record.endswith(b"\n"):
            raise ValueError("pax record must end with a newline")
        record = record[:-1]
        key, sep, value = record.partition(b"=")
        if not sep or not key:
            raise ValueError("malformed pax record")
        try:
            key_text = key.decode("utf-8")
            value_text = value.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("pax record is not utf-8")
        records[key_text] = value_text
        index = end
    return records


def entry_path(header, pax=None):
    """Return the archive path of an entry after PAX overrides."""
    if pax and "path" in pax:
        path = pax["path"]
    else:
        name = header["name"]
        prefix = header.get("prefix", "")
        path = prefix + "/" + name if prefix else name
    if path.startswith("/"):
        raise ValueError("absolute path is not allowed")
    for segment in path.split("/"):
        if segment == "..":
            raise ValueError("parent segment is not allowed")
    return path


def apply_pax(header, pax):
    """Return a copy of ``header`` with PAX overrides applied."""
    if not isinstance(pax, dict):
        raise ValueError("pax must be a mapping")
    merged = dict(header)
    if "path" in pax:
        merged["name"] = pax["path"]
        merged["prefix"] = ""
    if "linkpath" in pax:
        merged["linkname"] = pax["linkpath"]
    if "size" in pax:
        merged["size"] = int(pax["size"], 10)
    if "mtime" in pax:
        merged["mtime"] = int(pax["mtime"])
    return merged
