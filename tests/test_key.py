from secrets import token_bytes

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from pyseto import DecryptError, Key, NotSupportedError
from pyseto.key_interface import KeyInterface
from pyseto.key_nist import _MAX_PBKDF2_ITERATIONS as _MAX_PBKDF2
from pyseto.utils import base64url_decode, base64url_encode
from pyseto.versions.v1 import V1Local
from pyseto.versions.v3 import V3Local
from pyseto.versions.v4 import V4Local

from .utils import load_jwk, load_key


class TestKey:
    """
    Tests for Key.
    """

    @pytest.mark.parametrize(
        "version, purpose, key",
        [
            (1, "local", token_bytes(32)),
            (2, "local", token_bytes(32)),
            (3, "local", token_bytes(32)),
            (4, "local", token_bytes(32)),
            (5, "local", token_bytes(32)),
            (6, "local", token_bytes(32)),
        ],
    )
    def test_key_new_local(self, version, purpose, key):
        k = Key.new(version, purpose, key)
        assert isinstance(k, KeyInterface)
        assert k.version == version
        assert k.purpose == purpose
        with pytest.raises(NotSupportedError) as err:
            k.sign(b"Hello world!")
            pytest.fail("Key.sign() should fail.")
        assert "A key for local does not have sign()." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            k.verify(b"xxxxxx")
            pytest.fail("Key.verify() should fail.")
        assert "A key for local does not have verify()." in str(err.value)

    @pytest.mark.parametrize(
        "version, purpose, key",
        [
            (1, "public", load_key("keys/private_key_rsa.pem")),
            (1, "public", load_key("keys/public_key_rsa.pem")),
            (2, "public", load_key("keys/private_key_ed25519.pem")),
            (2, "public", load_key("keys/public_key_ed25519.pem")),
            (3, "public", load_key("keys/private_key_ecdsa_p384.pem")),
            (3, "public", load_key("keys/public_key_ecdsa_p384.pem")),
            (4, "public", load_key("keys/private_key_ed25519.pem")),
            (4, "public", load_key("keys/public_key_ed25519.pem")),
        ],
    )
    def test_key_new_public(self, version, purpose, key):
        k = Key.new(version, purpose, key)
        assert isinstance(k, KeyInterface)
        assert k.version == version
        assert k.purpose == purpose
        with pytest.raises(NotSupportedError) as err:
            k.encrypt(b"Hello world!")
            pytest.fail("Key.sign() should fail.")
        assert "A key for public does not have encrypt()." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            k.decrypt(b"xxxxxx")
            pytest.fail("Key.verify() should fail.")
        assert "A key for public does not have decrypt()." in str(err.value)

    @pytest.mark.parametrize(
        "version, key, msg",
        [
            (1, load_key("keys/private_key_ed25519.pem"), "The key is not RSA key."),
            (1, load_key("keys/public_key_ed25519.pem"), "The key is not RSA key."),
            (
                1,
                load_key("keys/private_key_ecdsa_p384.pem"),
                "The key is not RSA key.",
            ),
            (
                1,
                load_key("keys/public_key_ecdsa_p384.pem"),
                "The key is not RSA key.",
            ),
            (2, load_key("keys/private_key_rsa.pem"), "The key is not Ed25519 key."),
            (2, load_key("keys/public_key_rsa.pem"), "The key is not Ed25519 key."),
            (
                2,
                load_key("keys/private_key_ecdsa_p384.pem"),
                "The key is not Ed25519 key.",
            ),
            (
                2,
                load_key("keys/public_key_ecdsa_p384.pem"),
                "The key is not Ed25519 key.",
            ),
            (
                3,
                load_key("keys/private_key_ed25519.pem"),
                "The key is not ECDSA key.",
            ),
            (
                3,
                load_key("keys/public_key_ed25519.pem"),
                "The key is not ECDSA key.",
            ),
            (3, load_key("keys/private_key_rsa.pem"), "The key is not ECDSA key."),
            (3, load_key("keys/public_key_rsa.pem"), "The key is not ECDSA key."),
            (4, load_key("keys/private_key_rsa.pem"), "The key is not Ed25519 key."),
            (4, load_key("keys/public_key_rsa.pem"), "The key is not Ed25519 key."),
            (
                4,
                load_key("keys/private_key_ecdsa_p384.pem"),
                "The key is not Ed25519 key.",
            ),
            (
                4,
                load_key("keys/public_key_ecdsa_p384.pem"),
                "The key is not Ed25519 key.",
            ),
        ],
    )
    def test_key_new_public_with_wrong_key(self, version, key, msg):
        with pytest.raises(ValueError) as err:
            Key.new(version, "public", key)
            pytest.fail("Key.new should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "key",
        [
            load_key("keys/private_key_rsa_4096.pem"),
            load_key("keys/public_key_rsa_4096.pem"),
        ],
    )
    def test_key_new_v1_public_with_non_2048_rsa_key(self, key):
        # PASETO v1.public mandates a 2048-bit RSA key; _sig_size is fixed at 256
        # bytes accordingly, so other sizes must be rejected up front.
        with pytest.raises(ValueError) as err:
            Key.new(1, "public", key)
            pytest.fail("Key.new should fail.")
        assert "The RSA key size must be 2048 bits." in str(err.value)

    @pytest.mark.parametrize(
        "curve",
        [
            ec.SECP256R1(),
            ec.SECP521R1(),
        ],
    )
    def test_key_new_v3_public_with_non_p384_key(self, curve):
        # PASETO v3.public mandates curve P-384; _sig_size is fixed at 96 bytes
        # accordingly, so keys on other curves must be rejected up front.
        sk = ec.generate_private_key(curve)
        for pem in (
            sk.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            sk.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        ):
            with pytest.raises(ValueError) as err:
                Key.new(3, "public", pem)
                pytest.fail("Key.new should fail.")
            assert "The key is not on curve P-384." in str(err.value)

    def test_key_new_v1_public_with_non_65537_exponent(self):
        # PASETO v1.public mandates RSASSA-PSS with public exponent 65537. A
        # 2048-bit key with a different exponent (here e=3) otherwise passes the
        # size check and produces a 256-byte signature, so it must be rejected up
        # front -- for both the private and the public half of the key.
        sk = rsa.generate_private_key(public_exponent=3, key_size=2048)
        for pem in (
            sk.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            sk.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        ):
            with pytest.raises(ValueError) as err:
                Key.new(1, "public", pem)
                pytest.fail("Key.new should fail.")
            assert "The RSA public exponent must be 65537." in str(err.value)

    @pytest.mark.parametrize(
        "version, purpose, key, msg",
        [
            ("v*", "local", token_bytes(32), "Invalid version: v*."),
            ("v0", "local", token_bytes(32), "Invalid version: v0."),
            (0, "local", token_bytes(32), "Invalid version: 0."),
            (
                "v*",
                "public",
                load_key("keys/private_key_rsa.pem"),
                "Invalid version: v*.",
            ),
            (
                "v0",
                "public",
                load_key("keys/private_key_rsa.pem"),
                "Invalid version: v0.",
            ),
            (
                0,
                "public",
                load_key("keys/private_key_rsa.pem"),
                "Invalid version: 0.",
            ),
            (1, "xxx", token_bytes(32), "Invalid purpose: xxx."),
            (1, "public", "-----BEGIN BAD", "Invalid or unsupported PEM format."),
        ],
    )
    def test_key_new_with_invalid_arg(self, version, purpose, key, msg):
        with pytest.raises(ValueError) as err:
            Key.new(version, purpose, key)
            pytest.fail("Key.new should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize("version", [5, 6])
    @pytest.mark.parametrize("key", ["keys/private_key_ed25519.pem", "keys/public_key_ed25519.pem"])
    def test_key_new_v5_v6_public_without_backend_support(self, version, key, monkeypatch):
        # A backend without ML-DSA cannot load an ML-DSA key, which
        # pyca/cryptography reports as UnsupportedAlgorithm.
        def _unsupported(*_args, **_kwargs):
            raise UnsupportedAlgorithm("Not supported by this backend.")

        monkeypatch.setattr("pyseto.key.load_pem_private_key", _unsupported)
        monkeypatch.setattr("pyseto.key.load_pem_public_key", _unsupported)
        with pytest.raises(NotSupportedError) as err:
            Key.new(version, "public", load_key(key))
        assert "ML-DSA is not supported by the cryptography backend." in str(err.value)

    @pytest.mark.parametrize("version", [1, 2, 3, 4])
    def test_key_new_v1_to_v4_public_with_unsupported_key(self, version, monkeypatch):
        # The conversion above is limited to v5 and v6.
        def _unsupported(*_args, **_kwargs):
            raise UnsupportedAlgorithm("Not supported by this backend.")

        monkeypatch.setattr("pyseto.key.load_pem_private_key", _unsupported)
        with pytest.raises(UnsupportedAlgorithm):
            Key.new(version, "public", load_key("keys/private_key_ed25519.pem"))

    @pytest.mark.parametrize(
        "version, key",
        [
            # (1, load_jwk("keys/private_key_rsa.json")),
            # (1, load_jwk("keys/public_key_rsa.json")),
            (2, load_jwk("keys/private_key_ed25519.json")),
            (2, load_jwk("keys/public_key_ed25519.json")),
            (3, load_jwk("keys/private_key_ecdsa_p384.json")),
            (3, load_jwk("keys/public_key_ecdsa_p384.json")),
            (4, load_jwk("keys/private_key_ed25519.json")),
            (4, load_jwk("keys/public_key_ed25519.json")),
        ],
    )
    def test_key_from_asymmetric_params(self, version, key):
        k = Key.from_asymmetric_key_params(version, x=key["x"], y=key["y"], d=key["d"])
        assert isinstance(k, KeyInterface)
        assert k.version == version
        assert k.purpose == "public"

    @pytest.mark.parametrize(
        "paserk",
        [
            "k1.local.AAAAAAAAAAAAAAAA",
            "k1.public.AAAAAAAAAAAAAAAA",
            "k2.local.AAAAAAAAAAAAAAAA",
            "k2.public.AAAAAAAAAAAAAAAA",
            "k3.local.AAAAAAAAAAAAAAAA",
            "k3.public.AAAAAAAAAAAAAAAA",
            "k4.local.AAAAAAAAAAAAAAAA",
            "k4.public.AAAAAAAAAAAAAAAA",
        ],
    )
    def test_key_from_paserk_with_wrapping_key_and_password(self, paserk):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(paserk, wrapping_key="xxx", password="yyy")
            pytest.fail("Key.from_paserk should fail.")
        assert "Only one of wrapping_key or password should be specified." in str(err.value)

    @pytest.mark.parametrize(
        "paserk, msg",
        [
            ("k1.local.AAAAAAAAAAAAAAAA", "Invalid PASERK type: local."),
            ("k1.public.AAAAAAAAAAAAAAAA", "Invalid PASERK type: public."),
            ("k2.local.AAAAAAAAAAAAAAAA", "Invalid PASERK type: local."),
            ("k2.public.AAAAAAAAAAAAAAAA", "Invalid PASERK type: public."),
            ("k3.local.AAAAAAAAAAAAAAAA", "Invalid PASERK type: local."),
            ("k3.public.AAAAAAAAAAAAAAAA", "Invalid PASERK type: public."),
            ("k4.local.AAAAAAAAAAAAAAAA", "Invalid PASERK type: local."),
            ("k4.public.AAAAAAAAAAAAAAAA", "Invalid PASERK type: public."),
        ],
    )
    def test_key_from_paserk_with_password_for_wrong_paserk(self, paserk, msg):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(paserk, password="yyy")
            pytest.fail("Key.from_paserk should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "paserk, msg",
        [
            ("v1.local.AAAAAAAAAAAAAAAA", "Invalid PASERK version: v1."),
            ("*.local.AAAAAAAAAAAAAAAA", "Invalid PASERK version: *."),
            ("k1.xxx.AAAAAAAAAAAAAAAA", "Invalid PASERK key type: xxx."),
            ("k5.xxx.AAAAAAAAAAAAAAAA", "Invalid PASERK key type: xxx."),
            ("k7.local.AAAAAAAAAAAAAAAA", "Invalid PASERK version: k7."),
            ("", "Invalid PASERK format."),
            ("k5", "Invalid PASERK format."),
        ],
    )
    def test_key_from_paserk_with_invalid_args(self, paserk, msg):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(paserk)
            pytest.fail("Key.from_paserk should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            1,
            2,
            3,
            4,
        ],
    )
    def test_key_from_paserk_for_local_with_wrong_wrapping_key(self, version):
        k = Key.new(version, "local", token_bytes(32))
        wk1 = token_bytes(32)
        wk2 = token_bytes(32)
        wpk = k.to_paserk(wrapping_key=wk1)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wpk, wrapping_key=wk2)
            pytest.fail("Key.from_paserk() should fail.")
        assert "Failed to unwrap a key." in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            1,
            2,
            3,
            4,
        ],
    )
    def test_key_from_paserk_for_local_with_wrong_password(self, version):
        k = Key.new(version, "local", token_bytes(32))
        wk1 = token_bytes(32)
        wk2 = token_bytes(32)
        wpk = k.to_paserk(password=wk1)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wpk, password=wk2)
            pytest.fail("Key.from_paserk() should fail.")
        assert "Failed to unwrap a key." in str(err.value)

    @staticmethod
    def _tamper_pw_paserk(wpk, patches):
        # Rewrite the cost-parameter bytes of a `local-pw`/`secret-pw` PASERK in
        # place. `patches` maps a byte slice (start, stop) to its replacement.
        h, _, body = wpk.rpartition(".")
        d = bytearray(base64url_decode(body))
        for (start, stop), value in patches.items():
            d[start:stop] = value
        return h + "." + base64url_encode(bytes(d)).decode("utf-8")

    @pytest.mark.parametrize(
        "version, iterations",
        [
            # Values that stay well under the 4-byte format maximum (~4.3e9) but
            # exceed the conservative _MAX_PBKDF2_ITERATIONS budget, i.e. the
            # dangerous-but-plausible range a real attacker would use.
            (1, 1_000_001),
            (1, 50_000_000),
            (3, 1_000_001),
            (3, 50_000_000),
            (5, 1_000_001),
            (5, 50_000_000),
        ],
    )
    def test_key_from_paserk_for_local_pw_rejects_excessive_pbkdf2(self, version, iterations, monkeypatch):
        # A `local-pw` PASERK carries the PBKDF2 iteration count (4 bytes at
        # offset 32) in the clear, and it is consumed before the MAC is checked.
        # An over-budget count must be rejected *without* ever running the KDF.
        import pyseto.key_nist as key_nist

        k = Key.new(version, "local", token_bytes(32))
        wpk = k.to_paserk(password="correct horse battery staple")
        tampered = self._tamper_pw_paserk(wpk, {(32, 36): iterations.to_bytes(4, "big")})

        def _boom(*_args, **_kwargs):
            raise AssertionError("PBKDF2 must not be invoked for over-budget parameters.")

        monkeypatch.setattr(key_nist, "PBKDF2HMAC", _boom)
        with pytest.raises(ValueError) as err:
            Key.from_paserk(tampered, password="correct horse battery staple")
        assert "PBKDF2 iteration count" in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            2,
            4,
            6,
        ],
    )
    @pytest.mark.parametrize(
        "patches, msg",
        [
            # 1 GiB of memory: under the 8-byte format max but over the 256 MiB budget.
            ({(16, 24): (1024 * 1024 * 1024).to_bytes(8, "big")}, "Argon2 memory cost"),
            # 1000 passes.
            ({(24, 28): (1000).to_bytes(4, "big")}, "Argon2 time cost"),
            # 256-way parallelism.
            ({(28, 32): (256).to_bytes(4, "big")}, "Argon2 parallelism"),
        ],
    )
    def test_key_from_paserk_for_local_pw_rejects_excessive_argon2(self, version, patches, msg, monkeypatch):
        # The Argon2 cost parameters (memory/time/parallelism) are likewise
        # consumed before the MAC is checked. Each over-budget value must be
        # rejected *without* ever running the KDF.
        import pyseto.key_sodium as key_sodium

        k = Key.new(version, "local", token_bytes(32))
        wpk = k.to_paserk(password="correct horse battery staple")
        tampered = self._tamper_pw_paserk(wpk, patches)

        def _boom(*_args, **_kwargs):
            raise AssertionError("Argon2 must not be invoked for over-budget parameters.")

        monkeypatch.setattr(key_sodium, "PasswordHasher", _boom)
        with pytest.raises(ValueError) as err:
            Key.from_paserk(tampered, password="correct horse battery staple")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            2,
            4,
            6,
        ],
    )
    def test_key_from_paserk_for_local_pw_rejects_undersized_argon2_memory(self, version):
        # Argon2 requires memory_cost >= 8 * parallelism. A blob that satisfies
        # each individual bound but violates the combination (8 KiB memory with
        # 4-way parallelism) must be rejected with a ValueError before the KDF,
        # not leak argon2's HashingError.
        k = Key.new(version, "local", token_bytes(32))
        wpk = k.to_paserk(password="correct horse battery staple")
        tampered = self._tamper_pw_paserk(
            wpk,
            {
                (16, 24): (8 * 1024).to_bytes(8, "big"),  # 8 KiB memory
                (28, 32): (4).to_bytes(4, "big"),  # parallelism 4
            },
        )
        with pytest.raises(ValueError) as err:
            Key.from_paserk(tampered, password="correct horse battery staple")
        assert "Argon2 memory cost" in str(err.value)

    @pytest.mark.parametrize(
        "version, kwargs, msg",
        [
            # NIST (PBKDF2) over-budget iteration count.
            (1, {"iteration": _MAX_PBKDF2 + 1}, "PBKDF2 iteration count"),
            (3, {"iteration": _MAX_PBKDF2 + 1}, "PBKDF2 iteration count"),
            (5, {"iteration": _MAX_PBKDF2 + 1}, "PBKDF2 iteration count"),
            # Sodium (Argon2) over-budget parameters.
            (2, {"time_cost": 5}, "Argon2 time cost"),
            (4, {"time_cost": 5}, "Argon2 time cost"),
            (6, {"time_cost": 5}, "Argon2 time cost"),
            (2, {"parallelism": 5}, "Argon2 parallelism"),
            (4, {"parallelism": 5}, "Argon2 parallelism"),
            (6, {"parallelism": 5}, "Argon2 parallelism"),
            (2, {"memory_cost": 512 * 1024}, "Argon2 memory cost"),
            (4, {"memory_cost": 512 * 1024}, "Argon2 memory cost"),
            (6, {"memory_cost": 512 * 1024}, "Argon2 memory cost"),
        ],
    )
    def test_key_to_paserk_local_pw_rejects_over_budget_params(self, version, kwargs, msg):
        # Symmetry: the encode side enforces the same budget as decode, so
        # to_paserk() can never emit a PASERK that from_paserk() would reject.
        k = Key.new(version, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(password="correct horse battery staple", **kwargs)
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "version, key",
        [
            (1, load_key("keys/private_key_rsa.pem")),
            (2, load_key("keys/private_key_ed25519.pem")),
            (3, load_key("keys/private_key_ecdsa_p384.pem")),
            (4, load_key("keys/private_key_ed25519.pem")),
        ],
    )
    def test_key_from_paserk_for_private_key_with_wrong_wrapping_key(self, version, key):
        k = Key.new(version, "public", key)
        wk1 = token_bytes(32)
        wk2 = token_bytes(32)
        wpk = k.to_paserk(wrapping_key=wk1)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wpk, wrapping_key=wk2)
            pytest.fail("Key.from_paserk() should fail.")
        assert "Failed to unwrap a key." in str(err.value)

    @pytest.mark.parametrize(
        "version, key",
        [
            (1, load_key("keys/public_key_rsa.pem")),
            (2, load_key("keys/public_key_ed25519.pem")),
            (3, load_key("keys/public_key_ecdsa_p384.pem")),
            (4, load_key("keys/public_key_ed25519.pem")),
        ],
    )
    def test_key_from_paserk_for_public_key_with_wrapping_key(self, version, key):
        k = Key.new(version, "public", key)
        wk = token_bytes(32)
        with pytest.raises(ValueError) as err:
            k.to_paserk(wrapping_key=wk)
            pytest.fail("to_paserk() should fail.")
        assert "Public key cannot be wrapped." in str(err.value)

    @pytest.mark.parametrize(
        "version, key",
        [
            (1, load_key("keys/public_key_rsa.pem")),
            (2, load_key("keys/public_key_ed25519.pem")),
            (3, load_key("keys/public_key_ecdsa_p384.pem")),
            (4, load_key("keys/public_key_ed25519.pem")),
        ],
    )
    def test_key_from_paserk_for_public_key_with_password(self, version, key):
        k = Key.new(version, "public", key)
        wk = token_bytes(32)
        with pytest.raises(ValueError) as err:
            k.to_paserk(password=wk)
            pytest.fail("to_paserk() should fail.")
        assert "Public key cannot be wrapped." in str(err.value)

    @pytest.mark.parametrize(
        "version, pub, priv",
        [
            (1, "keys/public_key_rsa_4096.pem", "keys/private_key_rsa_4096.pem"),
            (3, "keys/public_key_ecdsa_p384.pem", "keys/private_key_ecdsa_p384.pem"),
        ],
    )
    def test_key_to_paserk_seal_roundtrip(self, version, pub, priv):
        k = Key.new(version, "local", token_bytes(32))
        sealed = k.to_paserk(sealing_key=load_key(pub))
        assert sealed.startswith(f"k{version}.seal.")
        unsealed = Key.from_paserk(sealed, unsealing_key=load_key(priv))
        assert k._key == unsealed._key

    @pytest.mark.parametrize(
        "version, pub",
        [
            (1, "keys/public_key_rsa_4096.pem"),
            (2, "keys/public_key_x25519.pem"),
            (3, "keys/public_key_ecdsa_p384.pem"),
            (4, "keys/public_key_x25519.pem"),
        ],
    )
    def test_key_to_paserk_with_password_and_sealing_key(self, version, pub):
        k = Key.new(version, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(password="password", sealing_key=load_key(pub))
            pytest.fail("to_paserk() should fail.")
        assert "Only one of wrapping_key, password or sealing_key should be specified." in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            1,
            2,
            3,
            4,
        ],
    )
    def test_key_from_paserk_for_seal_without_unsealing_key(self, version):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(f"k{version}.seal.AAAAAAAAAAAAAAAA")
            pytest.fail("Key.from_paserk should fail.")
        assert "seal needs unsealing_key." in str(err.value)

    @pytest.mark.parametrize(
        "version, priv",
        [
            (1, "keys/private_key_rsa_4096.pem"),
            (3, "keys/private_key_ecdsa_p384.pem"),
        ],
    )
    def test_key_from_paserk_with_unsealing_key_for_wrong_paserk_type(self, version, priv):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(f"k{version}.local.AAAAAAAAAAAAAAAA", unsealing_key=load_key(priv))
            pytest.fail("Key.from_paserk should fail.")
        assert "Invalid PASERK type: local." in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            1,
            3,
        ],
    )
    @pytest.mark.parametrize(
        "unsealing_key",
        [
            b"not-pem",
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        ],
    )
    def test_key_from_paserk_seal_with_invalid_pem(self, version, unsealing_key):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(f"k{version}.seal.AAAAAAAAAAAAAAAA", unsealing_key=unsealing_key)
            pytest.fail("Key.from_paserk should fail.")
        assert "Invalid or unsupported PEM format." in str(err.value)

    @pytest.mark.parametrize(
        "version, priv, msg",
        [
            (1, "keys/private_key_ecdsa_p384.pem", "The unsealing key is not RSA key."),
            (1, "keys/private_key_rsa.pem", "The unsealing key must be 4096-bit RSA key."),
            (3, "keys/private_key_rsa_4096.pem", "The unsealing key is not P-384 key."),
        ],
    )
    def test_key_from_paserk_seal_with_wrong_unsealing_key(self, version, priv, msg):
        with pytest.raises(ValueError) as err:
            Key.from_paserk(f"k{version}.seal.AAAAAAAAAAAAAAAA", unsealing_key=load_key(priv))
            pytest.fail("Key.from_paserk should fail.")
        assert msg in str(err.value)

    def test_key_from_paserk_seal_v3_with_wrong_curve_unsealing_key(self):
        sk = ec.generate_private_key(ec.SECP256R1())
        pem = sk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with pytest.raises(ValueError) as err:
            Key.from_paserk("k3.seal.AAAAAAAAAAAAAAAA", unsealing_key=pem)
            pytest.fail("Key.from_paserk should fail.")
        assert "The unsealing key is not P-384 key." in str(err.value)

    @pytest.mark.parametrize(
        "version, priv",
        [
            (1, "keys/private_key_rsa_4096.pem"),
            (3, "keys/private_key_ecdsa_p384.pem"),
        ],
    )
    def test_key_from_paserk_seal_with_invalid_payload_length(self, version, priv):
        paserk = f"k{version}.seal." + base64url_encode(b"0" * 64).decode("utf-8")
        with pytest.raises(ValueError) as err:
            Key.from_paserk(paserk, unsealing_key=load_key(priv))
            pytest.fail("Key.from_paserk should fail.")
        assert "Invalid PASERK format." in str(err.value)

    def test_key_from_paserk_seal_v1_with_out_of_range_ciphertext(self):
        private_key = serialization.load_pem_private_key(
            load_key("keys/private_key_rsa_4096.pem").encode("utf-8"),
            password=None,
        )
        n = private_key.private_numbers().public_numbers.n
        payload = b"0" * 48 + b"0" * 32 + n.to_bytes(512, byteorder="big")
        paserk = "k1.seal." + base64url_encode(payload).decode("utf-8")
        with pytest.raises(ValueError) as err:
            Key.from_paserk(paserk, unsealing_key=load_key("keys/private_key_rsa_4096.pem"))
            pytest.fail("Key.from_paserk should fail.")
        assert "Invalid PASERK format." in str(err.value)

    @pytest.mark.parametrize(
        "version, pub, msg",
        [
            (1, "keys/public_key_ecdsa_p384.pem", "The sealing key is not RSA key."),
            (1, "keys/public_key_rsa.pem", "The sealing key must be 4096-bit RSA key."),
            (3, "keys/public_key_rsa_4096.pem", "The sealing key is not P-384 key."),
        ],
    )
    def test_key_to_paserk_seal_with_wrong_sealing_key(self, version, pub, msg):
        k = Key.new(version, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=load_key(pub))
            pytest.fail("to_paserk() should fail.")
        assert msg in str(err.value)

    def test_key_to_paserk_seal_v1_with_wrong_public_exponent(self):
        public_key = serialization.load_pem_public_key(load_key("keys/public_key_rsa_4096.pem").encode("utf-8"))
        bad_public_key = RSAPublicNumbers(3, public_key.public_numbers().n).public_key()
        pem = bad_public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        k = Key.new(1, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=pem)
            pytest.fail("to_paserk() should fail.")
        assert "The RSA public exponent must be 65537." in str(err.value)

    def test_key_to_paserk_seal_v3_with_wrong_curve_sealing_key(self):
        pk = ec.generate_private_key(ec.SECP256R1()).public_key()
        pem = pk.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        k = Key.new(3, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=pem)
            pytest.fail("to_paserk() should fail.")
        assert "The sealing key is not P-384 key." in str(err.value)

    @pytest.mark.parametrize(
        "version",
        [
            1,
            3,
        ],
    )
    @pytest.mark.parametrize(
        "sealing_key",
        [
            "not-pem",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
        ],
    )
    def test_key_to_paserk_seal_with_invalid_pem(self, version, sealing_key):
        k = Key.new(version, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=sealing_key)
            pytest.fail("to_paserk() should fail.")
        assert "Invalid or unsupported PEM format." in str(err.value)

    @pytest.mark.parametrize(
        "version, key",
        [
            (1, load_key("keys/public_key_rsa.pem")),
            (2, load_key("keys/public_key_ed25519.pem")),
            (3, load_key("keys/public_key_ecdsa_p384.pem")),
            (4, load_key("keys/public_key_ed25519.pem")),
        ],
    )
    def test_key_to_paserk_seal_for_public_key(self, version, key):
        k = Key.new(version, "public", key)
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key="xxx")
            pytest.fail("to_paserk() should fail.")
        assert "Key sealing can only be used for local key." in str(err.value)

    @pytest.mark.parametrize(
        "version, key, msg",
        [
            (
                1,
                load_jwk("keys/private_key_rsa.json"),
                "v1.public is not supported on from_key_parameters.",
            ),
            (999, load_jwk("keys/private_key_ed25519.json"), "Invalid version: 999."),
            (0, load_jwk("keys/private_key_ed25519.json"), "Invalid version: 0."),
            (
                2,
                {"x": b"xxx", "y": b"", "d": b"ddd"},
                "Only one of x or d should be set for v2.public.",
            ),
            (2, {"x": b"xxx", "y": b"", "d": b""}, "Failed to load key."),
            (2, {"x": b"", "y": b"", "d": b"ddd"}, "Failed to load key."),
            (
                2,
                {"x": b"", "y": b"", "d": b""},
                "x or d should be set for v2.public.",
            ),
            (
                3,
                {"x": b"xxx", "y": b"", "d": b"ddd"},
                "x and y (and d) should be set for v3.public.",
            ),
            (
                3,
                {"x": b"", "y": b"yyy", "d": b"ddd"},
                "x and y (and d) should be set for v3.public.",
            ),
            (3, {"x": b"xxx", "y": b"yyy", "d": b""}, "Failed to load key."),
            (
                3,
                {
                    "x": base64url_decode("_XyN9woHaS0mPimSW-etwJMEDSzxIMjp4PjezavU8SHJoClz1bQrcmPb1ZJxHxhI"),
                    "y": base64url_decode("GCNfc32p9sRotx7u2oDGJ3Eqz6q5zPHLdizNn83oRsUTN31eCWfGLHWRury3xF50"),
                    "d": b"ddd",
                },
                "Failed to load key.",
            ),
            (
                4,
                {"x": b"xxx", "y": b"", "d": b"ddd"},
                "Only one of x or d should be set for v4.public.",
            ),
            (4, {"x": b"xxx", "y": b"", "d": b""}, "Failed to load key."),
            (4, {"x": b"", "y": b"", "d": b"ddd"}, "Failed to load key."),
            (
                4,
                {"x": b"", "y": b"", "d": b""},
                "x or d should be set for v4.public.",
            ),
        ],
    )
    def test_key_from_asymmetric_params_with_invalid_arg(self, version, key, msg):
        with pytest.raises(ValueError) as err:
            Key.from_asymmetric_key_params(version, x=key["x"], y=key["y"], d=key["d"])
            pytest.fail("Key.from_asymmetric_key_params() should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "version, purpose, key",
        [
            (1, "public", load_key("keys/public_key_rsa.pem")),
            (2, "public", load_key("keys/public_key_ed25519.pem")),
            (3, "public", load_key("keys/public_key_ecdsa_p384.pem")),
            (4, "public", load_key("keys/public_key_ed25519.pem")),
        ],
    )
    def test_key_to_paserk_public(self, version, purpose, key):
        k = Key.new(version, purpose, key)
        assert k.to_paserk().startswith(f"k{k.version}.public.")

    @pytest.mark.parametrize(
        "version, purpose, key",
        [
            (1, "public", load_key("keys/private_key_rsa.pem")),
            (2, "public", load_key("keys/private_key_ed25519.pem")),
            (3, "public", load_key("keys/private_key_ecdsa_p384.pem")),
            (4, "public", load_key("keys/private_key_ed25519.pem")),
        ],
    )
    def test_key_to_paserk_secret(self, version, purpose, key):
        k = Key.new(version, purpose, key)
        assert k.to_paserk().startswith(f"k{k.version}.secret.")

    @pytest.mark.parametrize(
        "version, purpose, key",
        [
            (1, "local", token_bytes(32)),
            (2, "local", token_bytes(32)),
            (3, "local", token_bytes(32)),
            (4, "local", token_bytes(32)),
            (1, "public", load_key("keys/private_key_rsa.pem")),
            (2, "public", load_key("keys/private_key_ed25519.pem")),
            (3, "public", load_key("keys/private_key_ecdsa_p384.pem")),
            (4, "public", load_key("keys/private_key_ed25519.pem")),
        ],
    )
    def test_key_to_paserk_secret_with_wrapping_key_and_password(self, version, purpose, key):
        k = Key.new(version, purpose, key)
        with pytest.raises(ValueError) as err:
            k.to_paserk(wrapping_key="xxx", password="yyy")
            pytest.fail("to_paserk() should fail.")
        assert "Only one of wrapping_key or password should be specified." in str(err.value)

    @pytest.mark.parametrize("version", [1, 3, 4])
    def test_key_local_longer_than_32_bytes_warns_at_the_caller(self, version):
        # The warning must name the line of the application which built the key, whichever path it took.
        local = {1: V1Local, 3: V3Local, 4: V4Local}[version]
        key = token_bytes(48)
        wrapping_key = token_bytes(32)
        with pytest.warns(FutureWarning):
            k = Key.new(version, "local", key)
        paserks = [
            (k.to_paserk(), {}),
            (k.to_paserk(wrapping_key=wrapping_key), {"wrapping_key": wrapping_key}),
            (k.to_paserk(password="our-secret"), {"password": "our-secret"}),
        ]

        with pytest.warns(FutureWarning) as record:
            Key.new(version, "local", key)
            local(key)
            for paserk, kwargs in paserks:
                Key.from_paserk(paserk, **kwargs)

        assert len(record) == 5
        for w in record:
            assert w.filename == __file__
