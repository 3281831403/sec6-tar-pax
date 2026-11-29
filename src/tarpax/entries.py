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
    # Base-256 fields mark themselves with the high bit of the first byte;
    # a leading 0xFF stores a negative value in two's complement.
    if raw[0] == 0xFF:
        magnitude = 0
        for byte in raw[1:]:
            magnitude = (magnitude << 8) | byte
        return magnitude - (1 << (8 * (len(raw) - 1)))
    if raw[0] & 0x80:
        value = raw[0] & 0x7F
        for byte in raw[1:]:
            value = (value << 8) | byte
        return value
    # Octal fields are terminated by NUL and/or padded with spaces.
    text = raw.strip(b" \x00")
    if not text:
        return 0
    if any(byte not in b"01234567" for byte in text):
        raise ValueError("invalid octal field")
    return int(text, 8)


def verify_checksum(header):
    """Return the stored checksum after checking both signed and unsigned sums."""
    if not isinstance(header, (bytes, bytearray)) or len(header) != BLOCK:
        raise ValueError("header must be one 512 byte block")
    raw = bytes(header)
    stored = parse_octal(raw[148:156])
    # Both sums count the checksum field as eight spaces, as writers compute
    # it.  The signed sum treats bytes above 0x7F as negative, which old
    # writers produced for names that are not ASCII; the unsigned sum adds
    # them as-is.
    unsigned = sum(raw[:148]) + 8 * 32 + sum(raw[156:])
    signed = (
        sum(byte - 256 if byte > 127 else byte for byte in raw[:148])
        + 8 * 32
        + sum(byte - 256 if byte > 127 else byte for byte in raw[156:])
    )
    if stored != unsigned and stored != signed:
        raise ValueError("bad header checksum")
    return stored


def parse_header(block):
    """Return the parsed fields of a ustar header block."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != BLOCK:
        raise ValueError("header must be one 512 byte block")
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
    # Records are ``<length> <key>=<value>\n``; ``length`` counts the whole
    # record including its own digits, so each record is consumed on its own
    # declared size instead of the remaining payload.
    while index < len(raw):
        space = raw.find(b" ", index)
        if space < 0:
            if raw[index:].strip(b"\x00"):
                raise ValueError("pax record has no length")
            break
        digits = raw[index:space]
        if not digits or any(byte not in b"0123456789" for byte in digits):
            raise ValueError("bad pax record length")
        length = int(digits, 10)
        end = index + length
        if length <= space + 1 - index or end > len(raw):
            raise ValueError("pax record length out of range")
        record = raw[space + 1:end]
        if not record.endswith(b"\n"):
            raise ValueError("pax record must end with a newline")
        key, sep, value = record[:-1].partition(b"=")
        if not sep:
            raise ValueError("malformed pax record")
        try:
            key_text = key.decode("utf-8")
            value_text = value.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("pax record is not utf-8")
        records[key_text] = value_text
        index = end
        # The payload is block padded; stop at the first NUL and accept any
        # further NUL padding, but nothing else.
        if index < len(raw) and raw[index] == 0:
            if raw[index:].strip(b"\x00"):
                raise ValueError("garbage after pax records")
            break
    return records


def entry_path(header, pax=None):
    """Return the archive path of an entry after PAX overrides."""
    if pax is not None and not isinstance(pax, dict):
        raise ValueError("pax must be a mapping")
    if pax and "path" in pax:
        path = pax["path"]
    else:
        name = header["name"]
        prefix = header.get("prefix", "")
        path = prefix + "/" + name if prefix else name
    if not isinstance(path, str):
        raise ValueError("path must be text")
    if path.startswith("/"):
        raise ValueError("absolute path is not allowed")
    for segment in path.split("/"):
        if segment == "..":
            raise ValueError("parent segment is not allowed")
    return path


def _pax_int(value, key):
    """Parse a PAX decimal integer, rejecting anything that is not one."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise ValueError("pax %s must be a decimal integer" % key)
    text = value
    digits = text[1:] if text[:1] in ("+", "-") else text
    if not digits or any(char not in "0123456789" for char in digits):
        raise ValueError("pax %s must be a decimal integer" % key)
    return int(text, 10)


def _pax_mtime(value):
    """Parse a PAX mtime: decimal seconds, optionally with a fraction."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise ValueError("pax mtime must be a decimal number")
    body = value
    sign = ""
    if body[:1] in ("+", "-"):
        sign, body = body[:1], body[1:]
    whole, dot, fraction = body.partition(".")
    ascii_digits = "0123456789"
    if (
        not whole
        or any(char not in ascii_digits for char in whole)
        or (dot and (not fraction or any(char not in ascii_digits for char in fraction)))
    ):
        raise ValueError("pax mtime must be a decimal number")
    seconds = int(sign + whole, 10)
    if dot:
        return seconds + float(sign + "0." + fraction)
    return seconds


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
        merged["size"] = _pax_int(pax["size"], "size")
    if "mtime" in pax:
        merged["mtime"] = _pax_mtime(pax["mtime"])
    return merged
