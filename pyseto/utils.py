import base64
import os
import re
import sys
import warnings

_BASE64URL_CHARS = re.compile(r"[A-Za-z0-9_-]*")
_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__)) + os.sep


def _stacklevel_of_caller() -> int:
    """
    Returns the ``stacklevel`` for ``warnings.warn`` that points at the code calling into this package.

    A key is built through several paths of different depths (``Key.new``, ``Key.from_paserk`` with or without
    unwrapping, or a constructor), so a fixed number would blame a line of this package for most of them.
    """
    level = 1
    frame = sys._getframe(1).f_back  # The caller of the function which is about to warn.
    while frame is not None:
        level += 1
        if not os.path.abspath(frame.f_code.co_filename).startswith(_PACKAGE_DIR):
            break
        frame = frame.f_back
    return level


def check_local_key_length(version: int, key: bytes, max_length: int = 0) -> None:
    """
    Checks the length of a key for ``v1.local``, ``v3.local`` or ``v4.local``.

    The PASETO specification requires a 32-byte key, so a shorter key is rejected.
    A longer key has been accepted so far and is still accepted for the time being,
    with a warning, so that a key already in use keeps working until it is rotated.
    ``max_length`` is the upper limit of the underlying primitive, if it has one.
    """
    if len(key) < 32 or (max_length and len(key) > max_length):
        raise ValueError("key must be 32 bytes long.")
    if len(key) > 32:
        warnings.warn(
            f"A v{version}.local key longer than 32 bytes is deprecated and will be rejected in a future release. "
            "Rotate to a 32-byte key.",
            FutureWarning,
            stacklevel=_stacklevel_of_caller(),
        )


def i2osp(x: int, x_len: int) -> bytes:
    """
    Integer-to-Octet-String primitive
    """
    if x >= 256**x_len:
        raise ValueError("integer too large")
    digits = []
    while x:
        digits.append(int(x % 256))
        x //= 256
    for _ in range(x_len - len(digits)):
        digits.append(0)
    return bytes.fromhex("".join(f"{x:02x}" for x in digits[::-1]))


def os2ip(octet_string: bytes) -> int:
    """
    Octet-String-to-Integer primitive
    """
    x_len = len(octet_string)
    octet_string = octet_string[::-1]
    x = 0
    for i in range(x_len):
        x += octet_string[i] * 256**i
    return x


def base64url_decode(v: str) -> bytes:
    bv = v.encode("ascii")
    rem = len(bv) % 4
    if rem > 0:
        bv += b"=" * (4 - rem)
    return base64.urlsafe_b64decode(bv)


def base64url_decode_strict(v: str) -> bytes:
    """
    Decodes an unpadded Base64url string, accepting only its canonical encoding.

    Unlike :func:`base64url_decode`, this rejects ``=`` padding, characters
    outside the Base64url alphabet (which the standard library silently
    discards) and non-zero trailing bits, as the PASETO specification requires.
    Without those checks a token or a PASERK has more than one textual form.
    """
    if not _BASE64URL_CHARS.fullmatch(v) or len(v) % 4 == 1:
        raise ValueError("Invalid Base64url encoding.")
    decoded = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    if base64url_encode(decoded).decode("ascii") != v:
        raise ValueError("Invalid Base64url encoding.")
    return decoded


def base64url_encode(input: bytes) -> bytes:
    return base64.urlsafe_b64encode(input).replace(b"=", b"")


def parse_paserk(
    paserk: str,
    version: int,
    wrapping_key: bytes = b"",
    password: bytes = b"",
    unsealing_key: bytes = b"",
) -> tuple[str, str, str]:
    """
    Splits a PASERK of the given version into its type, header and data.

    This is the strict parser for the versions (v5 and later) whose PASERK
    payloads have a fixed layout. It checks that the PASERK has exactly the
    components its type calls for and that the caller supplied the secret the
    type needs to be unwrapped, and no other one.
    """
    frags = paserk.split(".")
    if frags[0] != f"k{version}":
        raise ValueError(f"Invalid PASERK version: {frags[0]}.")
    if len(frags) < 3:
        raise ValueError("Invalid PASERK format.")

    ptype = frags[1]
    required = ""
    if ptype in ("local-wrap", "secret-wrap"):
        if len(frags) != 4:
            raise ValueError("Invalid PASERK format.")
        if frags[2] != "pie":
            raise ValueError(f"Unknown wrapping algorithm: {frags[2]}.")
        required = "wrapping_key"
    else:
        if len(frags) != 3:
            raise ValueError("Invalid PASERK format.")
        if ptype in ("local-pw", "secret-pw"):
            required = "password"
        elif ptype == "seal":
            required = "unsealing_key"

    secrets = {"wrapping_key": wrapping_key, "password": password, "unsealing_key": unsealing_key}
    for name, value in secrets.items():
        if name == required and not value:
            raise ValueError(f"{ptype} needs {name}.")
        if name != required and value:
            raise ValueError(f"{name} cannot be used for {ptype}.")
    return ptype, ".".join(frags[:-1]) + ".", frags[-1]


def decode_paserk_data(data: str, size: int) -> bytes:
    """
    Decodes the data part of a PASERK whose decoded length is fixed.
    """
    try:
        decoded = base64url_decode_strict(data)
    except ValueError as err:
        raise ValueError("Invalid PASERK format.") from err
    if len(decoded) != size:
        raise ValueError("Invalid PASERK format.")
    return decoded


def _le64(n: int) -> bytes:
    s = bytearray(8)
    for i in range(8):
        if i == 7:
            n = n & 127
        s[i] = n & 255
        n = n >> 8
    return bytes(s)


def pae(pieces: list[bytes]) -> bytes:
    output = _le64(len(pieces))
    for i in range(len(pieces)):
        output += _le64(len(pieces[i]))
        output += pieces[i]
    return output


def ec_public_key_compress(x: int, y: int) -> bytes:
    bx = x.to_bytes(48, byteorder="big")
    by = y.to_bytes((y.bit_length() + 7) // 8, byteorder="big")
    s = bytearray(1)
    s[0] = 0x02 + (by[len(by) - 1] & 1)
    return bytes(s) + bx
