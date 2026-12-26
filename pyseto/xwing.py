"""
X-Wing, the hybrid post-quantum KEM (ML-KEM-768 + X25519) which PASERK
``k6.seal`` relies on.

pyca/cryptography offers X-Wing only as a part of HPKE, which does not expose
the KEM shared secret. This module therefore composes it from the ML-KEM-768
and X25519 implementations of pyca/cryptography, as specified in
`draft-connolly-cfrg-xwing-kem-11 <https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html>`_.
"""

import hashlib
from secrets import token_bytes
from typing import Any, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .exceptions import NotSupportedError

DECAPSULATION_KEY_SIZE = 32
ENCAPSULATION_KEY_SIZE = 1216
CIPHERTEXT_SIZE = 1120
SHARED_SECRET_SIZE = 32

_MLKEM768_PUBLIC_KEY_SIZE = 1184
_MLKEM768_CIPHERTEXT_SIZE = 1088
_LABEL = b"\\.//^\\"
_NOT_SUPPORTED = "ML-KEM-768 is not supported by the cryptography backend."


def generate_key_pair() -> tuple[bytes, bytes]:
    """
    Generates an X-Wing key pair.

    Returns:
        tuple[bytes, bytes]: The 32-byte decapsulation (secret) key and the
            1216-byte encapsulation (public) key. They can be passed to
            ``from_paserk()`` as ``unsealing_key`` and to ``to_paserk()`` as
            ``sealing_key`` respectively, to seal a ``v6.local`` key.
    """
    decapsulation_key = token_bytes(DECAPSULATION_KEY_SIZE)
    return decapsulation_key, public_key(decapsulation_key)


def public_key(decapsulation_key: bytes) -> bytes:
    """
    Derives the encapsulation (public) key from a decapsulation (secret) key.

    Args:
        decapsulation_key (bytes): A 32-byte X-Wing decapsulation key.
    Returns:
        bytes: The 1216-byte X-Wing encapsulation key.
    Raise:
        ValueError: Invalid arguments.
    """
    _, _, pk_m, pk_x = _expand(decapsulation_key)
    return pk_m + pk_x


def encapsulate(encapsulation_key: bytes) -> tuple[bytes, bytes]:
    """
    Generates a shared secret and encapsulates it for an encapsulation key.

    Args:
        encapsulation_key (bytes): A 1216-byte X-Wing encapsulation key.
    Returns:
        tuple[bytes, bytes]: The 32-byte shared secret and the 1120-byte
            ciphertext.
    Raise:
        ValueError: Invalid arguments.
        NotSupportedError: ML-KEM is not supported by the cryptography backend.
    """
    if len(encapsulation_key) != ENCAPSULATION_KEY_SIZE:
        raise ValueError(f"An X-Wing encapsulation key is {ENCAPSULATION_KEY_SIZE} bytes long.")
    pk_m: Any
    try:
        pk_m = MLKEM768PublicKey.from_public_bytes(encapsulation_key[:_MLKEM768_PUBLIC_KEY_SIZE])
    except UnsupportedAlgorithm as err:
        raise NotSupportedError(_NOT_SUPPORTED) from err
    pk_x = encapsulation_key[_MLKEM768_PUBLIC_KEY_SIZE:]

    ek_x = X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = ek_x.exchange(X25519PublicKey.from_public_bytes(pk_x))
    ss_m, ct_m = pk_m.encapsulate()
    return _combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decapsulate(ciphertext: bytes, decapsulation_key: bytes) -> bytes:
    """
    Recovers the shared secret from a ciphertext.

    Args:
        ciphertext (bytes): A 1120-byte X-Wing ciphertext.
        decapsulation_key (bytes): A 32-byte X-Wing decapsulation key.
    Returns:
        bytes: The 32-byte shared secret.
    Raise:
        ValueError: Invalid arguments.
    """
    if len(ciphertext) != CIPHERTEXT_SIZE:
        raise ValueError(f"An X-Wing ciphertext is {CIPHERTEXT_SIZE} bytes long.")
    sk_m, sk_x, _, pk_x = _expand(decapsulation_key)
    ct_x = ciphertext[_MLKEM768_CIPHERTEXT_SIZE:]

    ss_m = sk_m.decapsulate(ciphertext[:_MLKEM768_CIPHERTEXT_SIZE])
    ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    return _combine(ss_m, ss_x, ct_x, pk_x)


def _expand(decapsulation_key: bytes) -> tuple[Any, Any, bytes, bytes]:
    if len(decapsulation_key) != DECAPSULATION_KEY_SIZE:
        raise ValueError(f"An X-Wing decapsulation key is {DECAPSULATION_KEY_SIZE} bytes long.")
    expanded = hashlib.shake_256(decapsulation_key).digest(96)
    sk_m: Any
    try:
        sk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[0:64])
    except UnsupportedAlgorithm as err:
        raise NotSupportedError(_NOT_SUPPORTED) from err
    sk_x: Any = X25519PrivateKey.from_private_bytes(expanded[64:96])
    pk_m = cast(bytes, sk_m.public_key().public_bytes_raw())
    pk_x = cast(bytes, sk_x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    return sk_m, sk_x, pk_m, pk_x


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _LABEL).digest()
