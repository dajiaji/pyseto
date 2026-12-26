import hashlib
import hmac
from secrets import token_bytes
from typing import Any, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
)

from .. import xwing
from ..exceptions import DecryptError, NotSupportedError, SignError, VerifyError
from ..key_interface import KeyInterface
from ..key_sodium import SodiumKey
from ..utils import base64url_encode, decode_paserk_data, pae, parse_paserk

_KEY_SIZE = 32
_NONCE_SIZE = 32
_TAG_SIZE = 32

# ML-DSA-44
_SEED_SIZE = 32
_PUBLIC_KEY_SIZE = 1312
_SIG_SIZE = 2420

# The decoded length of the data part of each PASERK type.
_PIE_SIZE = _TAG_SIZE + 32 + _KEY_SIZE  # t || n || c
_PBKW_SIZE = 16 + 8 + 4 + 4 + 24 + _KEY_SIZE + _TAG_SIZE  # s || mem || time || para || n || edk || t
_SEAL_SIZE = _TAG_SIZE + xwing.CIPHERTEXT_SIZE + _KEY_SIZE  # t || xc || edk


class V6Key(SodiumKey):
    """
    The base class of the v6 keys, which implements the PASERK operations
    they share.
    """

    _VERSION = 6

    @classmethod
    def _encode_pie(cls, header: str, wrapping_key: bytes, ptk: bytes) -> str:
        cls._check_wrapping_key(wrapping_key)
        return super()._encode_pie(header, wrapping_key, ptk)

    @classmethod
    def _decode_pie(cls, header: str, wrapping_key: bytes, data: str) -> bytes:
        cls._check_wrapping_key(wrapping_key)
        decode_paserk_data(data, _PIE_SIZE)
        return super()._decode_pie(header, wrapping_key, data)

    @classmethod
    def _decode_pbkw(cls, header: str, password: bytes, data: str) -> bytes:
        # Validate the payload before running the costly key derivation.
        decode_paserk_data(data, _PBKW_SIZE)
        return super()._decode_pbkw(header, password, data)

    @staticmethod
    def _check_wrapping_key(wrapping_key: bytes) -> None:
        if len(wrapping_key) != _KEY_SIZE:
            raise ValueError("wrapping_key must be 32 bytes long.")

    @staticmethod
    def _to_paserk_id(header: str, paserk: str) -> str:
        d = hashlib.blake2b((header + paserk).encode("utf-8"), digest_size=33).digest()
        return header + base64url_encode(d).decode("utf-8")


class V6Local(V6Key):
    """
    The key object for v6.local.
    """

    _TYPE = "local"

    def __init__(self, key: str | bytes):
        super().__init__(key if isinstance(key, bytes) else key.encode("utf-8"))
        if len(self._key) != _KEY_SIZE:
            raise ValueError("key length must be 32 bytes.")
        return

    @classmethod
    def from_paserk(
        cls,
        paserk: str,
        wrapping_key: bytes = b"",
        password: bytes = b"",
        unsealing_key: bytes = b"",
    ) -> KeyInterface:
        ptype, h, data = parse_paserk(paserk, cls._VERSION, wrapping_key, password, unsealing_key)
        if ptype == "local":
            return cls(decode_paserk_data(data, _KEY_SIZE))
        if ptype == "local-wrap":
            return cls(cls._decode_pie(h, wrapping_key, data))
        if ptype == "local-pw":
            return cls(cls._decode_pbkw(h, password, data))
        if ptype == "seal":
            return cls(cls._decode_pke(h, unsealing_key, data))
        raise ValueError(f"Invalid PASERK type: {ptype}.")

    def to_paserk(
        self,
        wrapping_key: bytes | str = b"",
        password: bytes | str = b"",
        sealing_key: bytes | str = b"",
        iteration: int = 100000,  # noqa: ARG002
        memory_cost: int = 15 * 1024,
        time_cost: int = 2,
        parallelism: int = 1,
    ) -> str:
        # iteration is the PBKDF2 parameter of the other versions. It is
        # accepted, and ignored, so that the same arguments can be passed to a
        # key of any version.
        if wrapping_key and password:
            raise ValueError("Only one of wrapping_key or password should be specified.")
        if sealing_key and (wrapping_key or password):
            raise ValueError("Only one of wrapping_key, password or sealing_key should be specified.")

        # local-wrap
        if wrapping_key:
            bkey = wrapping_key if isinstance(wrapping_key, bytes) else wrapping_key.encode("utf-8")
            h = "k6.local-wrap.pie."
            return h + self._encode_pie(h, bkey, self._key)

        # local-pw
        if password:
            bpw = password if isinstance(password, bytes) else password.encode("utf-8")
            h = "k6.local-pw."
            return h + self._encode_pbkw(h, bpw, self._key, memory_cost, time_cost, parallelism)

        # seal
        if sealing_key:
            bkey = sealing_key if isinstance(sealing_key, bytes) else sealing_key.encode("utf-8")
            h = "k6.seal."
            return h + self._encode_pke(h, bkey, self._key)

        # local
        return "k6.local." + base64url_encode(self._key).decode("utf-8")

    def to_paserk_id(self) -> str:
        return self._to_paserk_id("k6.lid.", self.to_paserk())

    def encrypt(
        self,
        payload: bytes,
        footer: bytes = b"",
        implicit_assertion: bytes = b"",
        nonce: bytes = b"",
    ) -> bytes:
        if nonce:
            if len(nonce) != _NONCE_SIZE:
                raise ValueError("nonce must be 32 bytes long.")
        else:
            nonce = token_bytes(_NONCE_SIZE)
        ek, n2, ak = self._derive_keys(nonce)
        c = self._encrypt(ek, n2, payload)
        pre_auth = pae([self.header, nonce, c, footer, implicit_assertion])
        t = self._generate_hash(ak, pre_auth, _TAG_SIZE)
        token = self._header + base64url_encode(nonce + c + t)
        if footer:
            token += b"." + base64url_encode(footer)
        return token

    def decrypt(self, payload: bytes, footer: bytes = b"", implicit_assertion: bytes = b"") -> bytes:
        if len(payload) < _NONCE_SIZE + _TAG_SIZE:
            raise ValueError("Invalid payload.")
        n = payload[0:_NONCE_SIZE]
        c = payload[_NONCE_SIZE : len(payload) - _TAG_SIZE]
        t = payload[len(payload) - _TAG_SIZE :]
        ek, n2, ak = self._derive_keys(n)
        pre_auth = pae([self.header, n, c, footer, implicit_assertion])
        t2 = self._generate_hash(ak, pre_auth, _TAG_SIZE)
        if not hmac.compare_digest(t, t2):
            raise DecryptError("Failed to decrypt.")
        return self._decrypt(ek, n2, c)

    def _derive_keys(self, nonce: bytes) -> tuple[bytes, bytes, bytes]:
        tmp = self._generate_hash(self._key, b"paseto-encryption-key" + nonce, 56)
        ak = self._generate_hash(self._key, b"paseto-auth-key-for-aead" + nonce, 32)
        return tmp[0:32], tmp[32:], ak

    @classmethod
    def _encode_pke(cls, header: str, sealing_key: bytes, ptk: bytes) -> str:
        """
        Seals a key with X-Wing. The sealing key is a raw 1216-byte X-Wing
        encapsulation key.
        """
        h = header.encode("utf-8")
        try:
            xk, xc = xwing.encapsulate(sealing_key)
        except ValueError as err:
            raise ValueError("Invalid sealing key.") from err
        ek = cls._digest(b"\x03" + h + xk + xc + sealing_key, 32)
        ak = cls._digest(b"\x04" + h + xk + xc + sealing_key, 32)
        n = cls._digest(b"\xff" + xc + sealing_key, 24)
        edk = cls._encrypt(ek, n, ptk)
        t = cls._generate_hash(ak, h + xc + edk, _TAG_SIZE)
        return base64url_encode(t + xc + edk).decode("utf-8")

    @classmethod
    def _decode_pke(cls, header: str, unsealing_key: bytes, data: str) -> bytes:
        """
        Unseals a key with X-Wing. The unsealing key is a raw 32-byte X-Wing
        decapsulation key.
        """
        h = header.encode("utf-8")
        d = decode_paserk_data(data, _SEAL_SIZE)
        t = d[0:_TAG_SIZE]
        xc = d[_TAG_SIZE : _TAG_SIZE + xwing.CIPHERTEXT_SIZE]
        edk = d[_TAG_SIZE + xwing.CIPHERTEXT_SIZE :]

        try:
            pk = xwing.public_key(unsealing_key)
        except ValueError as err:
            raise ValueError("Invalid unsealing key.") from err
        try:
            # The key is valid at this point, so that a failure is caused by the
            # ciphertext: pyca/cryptography refuses an X25519 share of low order.
            xk = xwing.decapsulate(xc, unsealing_key)
        except ValueError as err:
            raise DecryptError("Failed to unseal a key.") from err
        ak = cls._digest(b"\x04" + h + xk + xc + pk, 32)
        t2 = cls._generate_hash(ak, h + xc + edk, _TAG_SIZE)
        if not hmac.compare_digest(t, t2):
            raise DecryptError("Failed to unseal a key.")

        ek = cls._digest(b"\x03" + h + xk + xc + pk, 32)
        n = cls._digest(b"\xff" + xc + pk, 24)
        return cls._decrypt(ek, n, edk)


class V6Public(V6Key):
    """
    The key object for v6.public.
    """

    _TYPE = "public"

    def __init__(self, key: Any):
        super().__init__(key)
        self._sig_size = _SIG_SIZE

        if isinstance(self._key, MLDSA44PublicKey):
            self._is_secret = False
        elif not isinstance(self._key, MLDSA44PrivateKey):
            raise ValueError("The key is not ML-DSA-44 key.")

        self._public_key: Any = self._key.public_key() if self._is_secret else self._key
        self._public_bytes = cast(bytes, self._public_key.public_bytes_raw())
        return

    @classmethod
    def from_public_bytes(cls, key: bytes) -> "V6Public":
        """
        Creates a v6.public key for verification from a raw ML-DSA-44 public key.
        """
        try:
            k = MLDSA44PublicKey.from_public_bytes(key)
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-DSA-44 is not supported by the cryptography backend.") from err
        except ValueError as err:
            raise ValueError("Invalid bytes for the key.") from err
        return cls(k)

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> "V6Public":
        """
        Creates a v6.public key for signing from a 32-byte ML-DSA-44 seed.
        """
        try:
            k = MLDSA44PrivateKey.from_seed_bytes(seed)
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-DSA-44 is not supported by the cryptography backend.") from err
        except ValueError as err:
            raise ValueError("Invalid bytes for the key.") from err
        return cls(k)

    @classmethod
    def from_paserk(
        cls,
        paserk: str,
        wrapping_key: bytes = b"",
        password: bytes = b"",
        unsealing_key: bytes = b"",
    ) -> KeyInterface:
        ptype, h, data = parse_paserk(paserk, cls._VERSION, wrapping_key, password, unsealing_key)
        if ptype == "public":
            return cls.from_public_bytes(decode_paserk_data(data, _PUBLIC_KEY_SIZE))
        if ptype == "secret":
            return cls.from_seed_bytes(decode_paserk_data(data, _SEED_SIZE))
        if ptype == "secret-wrap":
            return cls.from_seed_bytes(cls._decode_pie(h, wrapping_key, data))
        if ptype == "secret-pw":
            return cls.from_seed_bytes(cls._decode_pbkw(h, password, data))
        raise ValueError(f"Invalid PASERK type: {ptype}.")

    def to_paserk(
        self,
        wrapping_key: bytes | str = b"",
        password: bytes | str = b"",
        sealing_key: bytes | str = b"",
        iteration: int = 100000,  # noqa: ARG002
        memory_cost: int = 15 * 1024,
        time_cost: int = 2,
        parallelism: int = 1,
    ) -> str:
        # iteration is the PBKDF2 parameter of the other versions. It is
        # accepted, and ignored, so that the same arguments can be passed to a
        # key of any version.
        if wrapping_key and password:
            raise ValueError("Only one of wrapping_key or password should be specified.")
        if sealing_key:
            raise ValueError("Key sealing can only be used for local key.")

        # secret-wrap
        if wrapping_key:
            bkey = wrapping_key if isinstance(wrapping_key, bytes) else wrapping_key.encode("utf-8")
            h = "k6.secret-wrap.pie."
            return h + self._encode_pie(h, bkey, self._seed())

        # secret-pw
        if password:
            bpw = password if isinstance(password, bytes) else password.encode("utf-8")
            h = "k6.secret-pw."
            return h + self._encode_pbkw(h, bpw, self._seed(), memory_cost, time_cost, parallelism)

        # public
        if not self._is_secret:
            return self._to_public_paserk()

        # secret
        return "k6.secret." + base64url_encode(self._seed()).decode("utf-8")

    def to_paserk_id(self) -> str:
        h = "k6.sid." if self._is_secret else "k6.pid."
        return self._to_paserk_id(h, self.to_paserk())

    def to_peer_paserk_id(self) -> str:
        if not self._is_secret:
            return ""
        return self._to_paserk_id("k6.pid.", self._to_public_paserk())

    def sign(self, payload: bytes, footer: bytes = b"", implicit_assertion: bytes = b"") -> bytes:
        if not self._is_secret:
            raise ValueError("A public key cannot be used for signing.")

        m2 = pae([self._public_bytes, self.header, payload, footer, implicit_assertion])
        try:
            # Pure ML-DSA with an empty context string (the default).
            return cast(bytes, self._key.sign(m2))
        except Exception as err:
            raise SignError("Failed to sign.") from err

    def verify(self, payload: bytes, footer: bytes = b"", implicit_assertion: bytes = b"") -> bytes:
        if len(payload) < self._sig_size:
            raise ValueError("Invalid payload.")

        sig = payload[len(payload) - self._sig_size :]
        m = payload[: len(payload) - self._sig_size]
        m2 = pae([self._public_bytes, self.header, m, footer, implicit_assertion])
        try:
            self._public_key.verify(sig, m2)
        except Exception as err:
            raise VerifyError("Failed to verify.") from err
        return m

    def _seed(self) -> bytes:
        if not self._is_secret:
            raise ValueError("Public key cannot be wrapped.")
        return cast(bytes, self._key.private_bytes_raw())

    def _to_public_paserk(self) -> str:
        return "k6.public." + base64url_encode(self._public_bytes).decode("utf-8")
