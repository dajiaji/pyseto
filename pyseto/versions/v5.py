import hashlib
import hmac
from secrets import token_bytes
from typing import Any, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from ..exceptions import DecryptError, NotSupportedError, SignError, VerifyError
from ..key_interface import KeyInterface
from ..key_nist import NISTKey
from ..utils import base64url_encode, decode_paserk_data, pae, parse_paserk

_KEY_SIZE = 32
_NONCE_SIZE = 32
_TAG_SIZE = 48

# ML-DSA-87
_SEED_SIZE = 32
_PUBLIC_KEY_SIZE = 2592
_SIG_SIZE = 4627

# ML-KEM-1024
_KEM_SEED_SIZE = 64
_KEM_PUBLIC_KEY_SIZE = 1568
_KEM_CIPHERTEXT_SIZE = 1568

# The decoded length of the data part of each PASERK type.
_PIE_SIZE = _TAG_SIZE + 32 + _KEY_SIZE  # t || n || c
_PBKW_SIZE = 32 + 4 + 16 + _KEY_SIZE + _TAG_SIZE  # s || i || n || edk || t
_SEAL_SIZE = _TAG_SIZE + _KEM_CIPHERTEXT_SIZE + _KEY_SIZE  # t || xc || edk


class V5Key(NISTKey):
    """
    The base class of the v5 keys, which implements the PASERK operations
    they share.
    """

    _VERSION = 5

    @classmethod
    def _encode_pie(cls, header: str, wrapping_key: bytes, ptk: bytes) -> str:
        cls._check_wrapping_key(wrapping_key)
        h = header.encode("utf-8")
        n = token_bytes(32)
        x = cls._generate_hash(wrapping_key, b"\x80" + n)
        # Unlike k1 and k3, which truncate it to 32 bytes, k5 uses the whole
        # HMAC-SHA384 output as the authentication key.
        ak = cls._generate_hash(wrapping_key, b"\x81" + n)
        c = cls._encrypt(x[0:32], x[32:], ptk)
        t = cls._generate_hash(ak, h + n + c)
        return base64url_encode(t + n + c).decode("utf-8")

    @classmethod
    def _decode_pie(cls, header: str, wrapping_key: bytes, data: str) -> bytes:
        cls._check_wrapping_key(wrapping_key)
        h = header.encode("utf-8")
        d = decode_paserk_data(data, _PIE_SIZE)
        t = d[0:_TAG_SIZE]
        n = d[_TAG_SIZE : _TAG_SIZE + 32]
        c = d[_TAG_SIZE + 32 :]
        ak = cls._generate_hash(wrapping_key, b"\x81" + n)
        t2 = cls._generate_hash(ak, h + n + c)
        if not hmac.compare_digest(t, t2):
            raise DecryptError("Failed to unwrap a key.")
        x = cls._generate_hash(wrapping_key, b"\x80" + n)
        return cls._decrypt(x[0:32], x[32:], c)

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
        d = hashlib.sha384((header + paserk).encode("utf-8")).digest()
        return header + base64url_encode(d[0:33]).decode("utf-8")


class V5Local(V5Key):
    """
    The key object for v5.local.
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
            return cls(cls._decode_pke(h, cls._load_unsealing_key(unsealing_key), data))
        raise ValueError(f"Invalid PASERK type: {ptype}.")

    def to_paserk(
        self,
        wrapping_key: bytes | str = b"",
        password: bytes | str = b"",
        sealing_key: bytes | str = b"",
        iteration: int = 100000,
        memory_cost: int = 15 * 1024,  # noqa: ARG002
        time_cost: int = 2,  # noqa: ARG002
        parallelism: int = 1,  # noqa: ARG002
    ) -> str:
        # memory_cost, time_cost and parallelism are the Argon2 parameters of
        # the other versions. They are accepted, and ignored, so that the same
        # arguments can be passed to a key of any version.
        if wrapping_key and password:
            raise ValueError("Only one of wrapping_key or password should be specified.")
        if sealing_key and (wrapping_key or password):
            raise ValueError("Only one of wrapping_key, password or sealing_key should be specified.")

        # local-wrap
        if wrapping_key:
            bkey = wrapping_key if isinstance(wrapping_key, bytes) else wrapping_key.encode("utf-8")
            h = "k5.local-wrap.pie."
            return h + self._encode_pie(h, bkey, self._key)

        # local-pw
        if password:
            bpw = password if isinstance(password, bytes) else password.encode("utf-8")
            h = "k5.local-pw."
            return h + self._encode_pbkw(h, bpw, self._key, iteration)

        # seal
        if sealing_key:
            bkey = sealing_key if isinstance(sealing_key, bytes) else sealing_key.encode("utf-8")
            h = "k5.seal."
            return h + self._encode_pke(h, self._load_sealing_key(bkey), self._key)

        # local
        return "k5.local." + base64url_encode(self._key).decode("utf-8")

    def to_paserk_id(self) -> str:
        return self._to_paserk_id("k5.lid.", self.to_paserk())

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
        t = self._generate_hash(ak, pre_auth)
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
        t2 = self._generate_hash(ak, pre_auth)
        if not hmac.compare_digest(t, t2):
            raise DecryptError("Failed to decrypt.")
        return self._decrypt(ek, n2, c)

    def _derive_keys(self, nonce: bytes) -> tuple[bytes, bytes, bytes]:
        tmp = HKDF(
            algorithm=hashes.SHA384(),
            length=48,
            salt=None,
            info=b"paseto-encryption-key" + nonce,
        ).derive(self._key)
        ak = HKDF(
            algorithm=hashes.SHA384(),
            length=48,
            salt=None,
            info=b"paseto-auth-key-for-aead" + nonce,
        ).derive(self._key)
        return tmp[0:32], tmp[32:], ak

    @staticmethod
    def _load_sealing_key(key: bytes) -> Any:
        """
        Loads an ML-KEM-1024 encapsulation key, which is either the raw
        1568-byte key or a PEM-formatted SubjectPublicKeyInfo.
        """
        try:
            pk: Any = (
                MLKEM1024PublicKey.from_public_bytes(key) if len(key) == _KEM_PUBLIC_KEY_SIZE else load_pem_public_key(key)
            )
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-KEM-1024 is not supported by the cryptography backend.") from err
        except (TypeError, ValueError) as err:
            raise ValueError("Invalid sealing key.") from err
        if not isinstance(pk, MLKEM1024PublicKey):
            raise ValueError("The sealing key is not ML-KEM-1024 key.")
        return pk

    @staticmethod
    def _load_unsealing_key(key: bytes) -> Any:
        """
        Loads an ML-KEM-1024 decapsulation key, which is either the raw
        64-byte seed (``d || z``) or a PEM-formatted PKCS #8 key.
        """
        try:
            sk: Any = (
                MLKEM1024PrivateKey.from_seed_bytes(key)
                if len(key) == _KEM_SEED_SIZE
                else load_pem_private_key(key, password=None)
            )
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-KEM-1024 is not supported by the cryptography backend.") from err
        except (TypeError, ValueError) as err:
            raise ValueError("Invalid unsealing key.") from err
        if not isinstance(sk, MLKEM1024PrivateKey):
            raise ValueError("The unsealing key is not ML-KEM-1024 key.")
        return sk

    @classmethod
    def _encode_pke(cls, header: str, sealing_key: Any, ptk: bytes) -> str:
        h = header.encode("utf-8")
        pk = cast(bytes, sealing_key.public_bytes_raw())
        xk, xc = sealing_key.encapsulate()
        tmp = cls._digest(b"\x01" + h + xk + xc + pk)
        ak = cls._digest(b"\x02" + h + xk + xc + pk)
        edk = cls._encrypt(tmp[0:32], tmp[32:], ptk)
        t = cls._generate_hash(ak, h + xc + edk)
        return base64url_encode(t + xc + edk).decode("utf-8")

    @classmethod
    def _decode_pke(cls, header: str, unsealing_key: Any, data: str) -> bytes:
        h = header.encode("utf-8")
        d = decode_paserk_data(data, _SEAL_SIZE)
        t = d[0:_TAG_SIZE]
        xc = d[_TAG_SIZE : _TAG_SIZE + _KEM_CIPHERTEXT_SIZE]
        edk = d[_TAG_SIZE + _KEM_CIPHERTEXT_SIZE :]

        pk = cast(bytes, unsealing_key.public_key().public_bytes_raw())
        xk = cast(bytes, unsealing_key.decapsulate(xc))
        ak = cls._digest(b"\x02" + h + xk + xc + pk)
        t2 = cls._generate_hash(ak, h + xc + edk)
        if not hmac.compare_digest(t, t2):
            raise DecryptError("Failed to unseal a key.")

        tmp = cls._digest(b"\x01" + h + xk + xc + pk)
        return cls._decrypt(tmp[0:32], tmp[32:], edk)


class V5Public(V5Key):
    """
    The key object for v5.public.
    """

    _TYPE = "public"

    def __init__(self, key: Any):
        super().__init__(key)
        self._sig_size = _SIG_SIZE

        if isinstance(self._key, MLDSA87PublicKey):
            self._is_secret = False
        elif not isinstance(self._key, MLDSA87PrivateKey):
            raise ValueError("The key is not ML-DSA-87 key.")

        self._public_key: Any = self._key.public_key() if self._is_secret else self._key
        self._public_bytes = cast(bytes, self._public_key.public_bytes_raw())
        return

    @classmethod
    def from_public_bytes(cls, key: bytes) -> "V5Public":
        """
        Creates a v5.public key for verification from a raw ML-DSA-87 public key.
        """
        try:
            k = MLDSA87PublicKey.from_public_bytes(key)
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-DSA-87 is not supported by the cryptography backend.") from err
        except ValueError as err:
            raise ValueError("Invalid bytes for the key.") from err
        return cls(k)

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> "V5Public":
        """
        Creates a v5.public key for signing from a 32-byte ML-DSA-87 seed.
        """
        try:
            k = MLDSA87PrivateKey.from_seed_bytes(seed)
        except UnsupportedAlgorithm as err:
            raise NotSupportedError("ML-DSA-87 is not supported by the cryptography backend.") from err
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
        iteration: int = 100000,
        memory_cost: int = 15 * 1024,  # noqa: ARG002
        time_cost: int = 2,  # noqa: ARG002
        parallelism: int = 1,  # noqa: ARG002
    ) -> str:
        # memory_cost, time_cost and parallelism are the Argon2 parameters of
        # the other versions. They are accepted, and ignored, so that the same
        # arguments can be passed to a key of any version.
        if wrapping_key and password:
            raise ValueError("Only one of wrapping_key or password should be specified.")
        if sealing_key:
            raise ValueError("Key sealing can only be used for local key.")

        # secret-wrap
        if wrapping_key:
            bkey = wrapping_key if isinstance(wrapping_key, bytes) else wrapping_key.encode("utf-8")
            h = "k5.secret-wrap.pie."
            return h + self._encode_pie(h, bkey, self._seed())

        # secret-pw
        if password:
            bpw = password if isinstance(password, bytes) else password.encode("utf-8")
            h = "k5.secret-pw."
            return h + self._encode_pbkw(h, bpw, self._seed(), iteration)

        # public
        if not self._is_secret:
            return self._to_public_paserk()

        # secret
        return "k5.secret." + base64url_encode(self._seed()).decode("utf-8")

    def to_paserk_id(self) -> str:
        h = "k5.sid." if self._is_secret else "k5.pid."
        return self._to_paserk_id(h, self.to_paserk())

    def to_peer_paserk_id(self) -> str:
        if not self._is_secret:
            return ""
        return self._to_paserk_id("k5.pid.", self._to_public_paserk())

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
        return "k5.public." + base64url_encode(self._public_bytes).decode("utf-8")
