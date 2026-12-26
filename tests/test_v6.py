from secrets import token_bytes

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA87PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

import pyseto
from pyseto import DecryptError, EncryptError, Key, NotSupportedError, SignError, VerifyError, xwing
from pyseto.utils import base64url_decode, base64url_encode
from pyseto.versions.v6 import V6Local, V6Public

from .utils import load_key, requires_mldsa, requires_mlkem


def _private_pem(sk) -> bytes:
    return sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def _public_pem(sk) -> bytes:
    return sk.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _unsupported(*_args, **_kwargs):
    raise UnsupportedAlgorithm("Not supported by this backend.")


@pytest.fixture(scope="module")
def signing_key():
    return MLDSA44PrivateKey.generate()


class TestV6Local:
    """
    Tests for v6.local.
    """

    @pytest.mark.parametrize(
        "key, msg",
        [
            (b"", "key must be specified."),
            (b"our-secret", "key length must be 32 bytes."),
            (token_bytes(31), "key length must be 32 bytes."),
            (token_bytes(33), "key length must be 32 bytes."),
            (token_bytes(64), "key length must be 32 bytes."),
        ],
    )
    def test_v6_local_new_with_invalid_arg(self, key, msg):
        with pytest.raises(ValueError) as err:
            Key.new(6, "local", key)
        assert msg in str(err.value)

    def test_v6_local_new_with_str(self):
        k = V6Local("0123456789abcdef0123456789abcdef")
        assert k.to_paserk() == Key.new(6, "local", b"0123456789abcdef0123456789abcdef").to_paserk()

    def test_v6_local_properties(self):
        k = Key.new(6, "local", token_bytes(32))
        assert k.version == 6
        assert k.purpose == "local"
        assert k.header == b"v6.local."
        assert k.is_secret is True
        assert k.to_peer_paserk_id() == ""

    def test_v6_local_encode_decode(self):
        k = Key.new(6, "local", token_bytes(32))
        token = pyseto.encode(k, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        assert token.startswith(b"v6.local.")
        decoded = pyseto.decode(k, token, implicit_assertion=b"xyz")
        assert decoded.payload == b"Hello world!"
        assert decoded.footer == b"This is a footer"

    def test_v6_local_encode_decode_with_empty_payload(self):
        k = Key.new(6, "local", token_bytes(32))
        assert pyseto.decode(k, pyseto.encode(k, b"")).payload == b""

    def test_v6_local_decrypt_via_decode_with_wrong_key(self):
        k1 = Key.new(6, "local", token_bytes(32))
        k2 = Key.new(6, "local", token_bytes(32))
        token = pyseto.encode(k1, b"Hello world!")
        with pytest.raises(DecryptError) as err:
            pyseto.decode(k2, token)
        assert "Failed to decrypt." in str(err.value)

    def test_v6_local_decrypt_via_decode_with_v4_key(self):
        key = token_bytes(32)
        token = pyseto.encode(Key.new(6, "local", key), b"Hello world!")
        with pytest.raises(ValueError) as err:
            pyseto.decode(Key.new(4, "local", key), token)
        assert "key is not found for verifying the token." in str(err.value)

    def test_v6_local_is_not_interchangeable_with_v4_local(self):
        # v6.local uses the same algorithms as v4.local. Only the header, which
        # is authenticated, tells them apart.
        key = token_bytes(32)
        token = pyseto.encode(Key.new(4, "local", key), b"Hello world!")
        with pytest.raises(DecryptError) as err:
            pyseto.decode(Key.new(6, "local", key), token.replace(b"v4.", b"v6.", 1))
        assert "Failed to decrypt." in str(err.value)

    def test_v6_local_encrypt_with_invalid_arg(self):
        k = Key.new(6, "local", token_bytes(32))
        with pytest.raises(EncryptError) as err:
            k.encrypt(None)
        assert "Failed to encrypt." in str(err.value)

    @pytest.mark.parametrize("nonce", [token_bytes(1), token_bytes(31), token_bytes(33)])
    def test_v6_local_encrypt_via_encode_with_wrong_nonce(self, nonce):
        k = Key.new(6, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            pyseto.encode(k, b"Hello world!", nonce=nonce)
        assert "nonce must be 32 bytes long." in str(err.value)

    @pytest.mark.parametrize("size", [1, 32, 63])
    def test_v6_local_decrypt_with_too_short_payload(self, size):
        k = Key.new(6, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.decrypt(token_bytes(size))
        assert "Invalid payload." in str(err.value)

    @pytest.mark.parametrize(
        "token, msg",
        [
            ("v6.local.{payload}.", "Empty footer."),
            ("v6.local.{payload}.Zm9vdGVy.AA", "token is invalid."),
            ("v6.local.{payload}=", "token is invalid."),
            ("v6.local.{payload}.Zm9vdGVy=", "token is invalid."),
            ("v6.local.{payload}.Zm9vdGV*", "token is invalid."),
            # "Zm9vdGVy" + a non-canonical encoding of 0x00, whose trailing bits are not zero.
            ("v6.local.{payload}.Zm9vdGVyAB", "token is invalid."),
            ("v6.local.{payload}.Zm9vdGVyA", "token is invalid."),
            ("v6.local..Zm9vdGVy", "Empty payload."),
        ],
    )
    def test_v6_local_decode_with_malformed_token(self, token, msg):
        k = Key.new(6, "local", token_bytes(32))
        payload = pyseto.encode(k, b"Hello world!").decode("utf-8").split(".")[2]
        with pytest.raises(ValueError) as err:
            pyseto.decode(k, token.format(payload=payload))
        assert msg in str(err.value)

    def test_v6_local_to_paserk_id(self):
        k = Key.new(6, "local", token_bytes(32))
        assert k.to_paserk_id().startswith("k6.lid.")
        assert len(k.to_paserk_id()) == len("k6.lid.") + 44
        assert k.to_paserk_id() != Key.new(6, "local", token_bytes(32)).to_paserk_id()

    @pytest.mark.parametrize(
        "paserk, kwargs, msg",
        [
            ("xx.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: xx."),
            ("k4.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: k4."),
            ("k6", {}, "Invalid PASERK format."),
            ("k6.local", {}, "Invalid PASERK format."),
            ("k6.local.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k6.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k6.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: xxx."),
            ("k6.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: public."),
            ("k6.local-wrap.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Invalid PASERK format."),
            ("k6.local-wrap.xxx.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Unknown wrapping algorithm: xxx."),
            ("k6.local-wrap.pie.AAAAAAAAAAAAAAAA", {}, "local-wrap needs wrapping_key."),
            ("k6.local-wrap.pie.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 16}, "wrapping_key must be 32 bytes long."),
            ("k6.local-wrap.pie.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Invalid PASERK format."),
            ("k6.local-wrap.pie.AAAAAAAAAAAAAAAA", {"password": b"x"}, "local-wrap needs wrapping_key."),
            (
                "k6.local-wrap.pie.AAAAAAAAAAAAAAAA",
                {"wrapping_key": b"x" * 32, "password": b"x"},
                "password cannot be used for local-wrap.",
            ),
            ("k6.local-pw.AAAAAAAAAAAAAAAA", {}, "local-pw needs password."),
            ("k6.local-pw.AAAAAAAAAAAAAAAA", {"password": b"x"}, "Invalid PASERK format."),
            ("k6.local-pw.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for local-pw."),
            ("k6.seal.AAAAAAAAAAAAAAAA", {}, "seal needs unsealing_key."),
            ("k6.seal.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x" * 32}, "Invalid PASERK format."),
            ("k6.local.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for local."),
            ("k6.local.AAAAAAAAAAAAAAAA", {"password": b"x"}, "password cannot be used for local."),
            ("k6.local.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "unsealing_key cannot be used for local."),
        ],
    )
    def test_v6_local_from_paserk_with_invalid_args(self, paserk, kwargs, msg):
        with pytest.raises(ValueError) as err:
            V6Local.from_paserk(paserk, **kwargs)
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "kwargs, msg",
        [
            ({"wrapping_key": b"x" * 32, "password": b"x"}, "Only one of wrapping_key or password should be specified."),
            (
                {"wrapping_key": b"x" * 32, "sealing_key": b"x"},
                "Only one of wrapping_key, password or sealing_key should be specified.",
            ),
            (
                {"password": b"x", "sealing_key": b"x"},
                "Only one of wrapping_key, password or sealing_key should be specified.",
            ),
            ({"wrapping_key": b"x" * 31}, "wrapping_key must be 32 bytes long."),
            ({"password": b"x", "time_cost": 0}, "Invalid or unsupported Argon2 time cost."),
            ({"sealing_key": b"x"}, "Invalid sealing key."),
            ({"sealing_key": b"x" * 32}, "Invalid sealing key."),
            # An encapsulation key whose ML-KEM-768 coefficients are not reduced modulo q.
            pytest.param({"sealing_key": b"\xff" * 1216}, "Invalid sealing key.", marks=requires_mlkem),
        ],
    )
    def test_v6_local_to_paserk_with_invalid_args(self, kwargs, msg):
        k = Key.new(6, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(**kwargs)
        assert msg in str(err.value)

    def test_v6_local_wrap_and_unwrap(self):
        k = Key.new(6, "local", token_bytes(32))
        wrapping_key = token_bytes(32)
        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert wrapped.startswith("k6.local-wrap.pie.")
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == k.to_paserk()
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped, wrapping_key=token_bytes(32))
        assert "Failed to unwrap a key." in str(err.value)

    def test_v6_local_wrap_and_unwrap_with_str_wrapping_key(self):
        k = Key.new(6, "local", token_bytes(32))
        wrapping_key = "0123456789abcdef0123456789abcdef"
        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == k.to_paserk()

    def test_v6_local_wrap_is_not_interchangeable_with_v4(self):
        key = token_bytes(32)
        wrapping_key = token_bytes(32)
        wrapped = Key.new(4, "local", key).to_paserk(wrapping_key=wrapping_key)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped.replace("k4.", "k6.", 1), wrapping_key=wrapping_key)
        assert "Failed to unwrap a key." in str(err.value)

    def test_v6_local_password_wrap_and_unwrap(self):
        k = Key.new(6, "local", token_bytes(32))
        wrapped = k.to_paserk(password="our-secret", memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k6.local-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == k.to_paserk()
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped, password="their-secret")
        assert "Failed to unwrap a key." in str(err.value)

    def test_v6_local_to_paserk_with_parameters_of_other_versions(self):
        # to_paserk() takes the arguments which KeyInterface defines, including
        # the ones which only the other versions use.
        k = Key.new(6, "local", token_bytes(32))
        wrapped = k.to_paserk(password="our-secret", iteration=1000, memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k6.local-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == k.to_paserk()

    @requires_mlkem
    def test_v6_local_seal_and_unseal(self):
        k = Key.new(6, "local", token_bytes(32))
        unsealing_key, sealing_key = xwing.generate_key_pair()
        sealed = k.to_paserk(sealing_key=sealing_key)
        assert sealed.startswith("k6.seal.")
        assert Key.from_paserk(sealed, unsealing_key=unsealing_key).to_paserk() == k.to_paserk()

        with pytest.raises(DecryptError) as err:
            Key.from_paserk(sealed, unsealing_key=token_bytes(32))
        assert "Failed to unseal a key." in str(err.value)

    @requires_mlkem
    def test_v6_local_unseal_with_low_order_x25519_share(self):
        # pyca/cryptography refuses an X25519 share of low order. It is the
        # ciphertext which is wrong then, not the unsealing key.
        k = Key.new(6, "local", token_bytes(32))
        unsealing_key, sealing_key = xwing.generate_key_pair()
        sealed = bytearray(base64url_decode(k.to_paserk(sealing_key=sealing_key).split(".")[2]))
        sealed[32 + 1088 : 32 + 1120] = bytes(32)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk("k6.seal." + base64url_encode(bytes(sealed)).decode("utf-8"), unsealing_key=unsealing_key)
        assert "Failed to unseal a key." in str(err.value)

    @pytest.mark.parametrize("unsealing_key", [b"x", b"x" * 31, b"x" * 33, b"x" * 64])
    @requires_mlkem
    def test_v6_local_unseal_with_invalid_unsealing_key(self, unsealing_key):
        k = Key.new(6, "local", token_bytes(32))
        _, sealing_key = xwing.generate_key_pair()
        sealed = k.to_paserk(sealing_key=sealing_key)
        with pytest.raises(ValueError) as err:
            Key.from_paserk(sealed, unsealing_key=unsealing_key)
        assert "Invalid unsealing key." in str(err.value)

    @requires_mlkem
    def test_v6_local_seal_without_backend_support(self, monkeypatch):
        k = Key.new(6, "local", token_bytes(32))
        unsealing_key, sealing_key = xwing.generate_key_pair()
        sealed = k.to_paserk(sealing_key=sealing_key)
        monkeypatch.setattr("pyseto.xwing.MLKEM768PublicKey.from_public_bytes", _unsupported)
        monkeypatch.setattr("pyseto.xwing.MLKEM768PrivateKey.from_seed_bytes", _unsupported)
        with pytest.raises(NotSupportedError) as err:
            k.to_paserk(sealing_key=sealing_key)
        assert "ML-KEM-768 is not supported by the cryptography backend." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            Key.from_paserk(sealed, unsealing_key=unsealing_key)
        assert "ML-KEM-768 is not supported by the cryptography backend." in str(err.value)


@requires_mldsa
class TestV6Public:
    """
    Tests for v6.public.
    """

    def test_v6_public_new(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        pk = Key.new(6, "public", _public_pem(signing_key))
        assert sk.version == pk.version == 6
        assert sk.purpose == pk.purpose == "public"
        assert sk.header == pk.header == b"v6.public."
        assert sk.is_secret is True
        assert pk.is_secret is False

    @pytest.mark.parametrize(
        "key, msg",
        [
            (lambda: load_key("keys/private_key_ed25519.pem"), "The key is not ML-DSA-44 key."),
            (lambda: load_key("keys/public_key_ed25519.pem"), "The key is not ML-DSA-44 key."),
            (lambda: _private_pem(MLDSA87PrivateKey.generate()), "The key is not ML-DSA-44 key."),
            (lambda: _public_pem(MLDSA87PrivateKey.generate()), "The key is not ML-DSA-44 key."),
            (lambda: b"x" * 32, "Invalid or unsupported PEM format."),
        ],
    )
    def test_v6_public_new_with_invalid_arg(self, key, msg):
        # The keys are made here, not in the parameter list above, so that this
        # module can be collected even if the backend does not support ML-DSA.
        with pytest.raises(ValueError) as err:
            Key.new(6, "public", key())
        assert msg in str(err.value)

    def test_v6_public_encode_decode(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        pk = Key.new(6, "public", _public_pem(signing_key))
        token = pyseto.encode(sk, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        assert token.startswith(b"v6.public.")
        for k in [sk, pk]:
            decoded = pyseto.decode(k, token, implicit_assertion=b"xyz")
            assert decoded.payload == b"Hello world!"
            assert decoded.footer == b"This is a footer"

    def test_v6_public_encode_decode_with_empty_payload(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        assert pyseto.decode(sk, pyseto.encode(sk, b"")).payload == b""

    def test_v6_public_signature_is_hedged(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        assert pyseto.encode(sk, b"Hello world!") != pyseto.encode(sk, b"Hello world!")

    def test_v6_public_verify_via_decode_with_wrong_key(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        pk = Key.new(6, "public", _public_pem(MLDSA44PrivateKey.generate()))
        token = pyseto.encode(sk, b"Hello world!")
        with pytest.raises(VerifyError) as err:
            pyseto.decode(pk, token)
        assert "Failed to verify." in str(err.value)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"footer": b"This is another footer", "implicit_assertion": b"xyz"},
            {"footer": b"", "implicit_assertion": b"xyz"},
            {"footer": b"This is a footer", "implicit_assertion": b""},
            {"footer": b"This is a footer", "implicit_assertion": b"abc"},
        ],
    )
    def test_v6_public_verify_with_wrong_footer_or_implicit_assertion(self, signing_key, kwargs):
        sk = Key.new(6, "public", _private_pem(signing_key))
        token = pyseto.encode(sk, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        payload = pyseto.Token.new(token).payload
        with pytest.raises(VerifyError) as err:
            sk.verify(payload, **kwargs)
        assert "Failed to verify." in str(err.value)

    def test_v6_public_verify_with_too_short_payload(self, signing_key):
        pk = Key.new(6, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.verify(token_bytes(2419))
        assert "Invalid payload." in str(err.value)

    def test_v6_public_sign_with_public_key(self, signing_key):
        pk = Key.new(6, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.sign(b"Hello world!")
        assert "A public key cannot be used for signing." in str(err.value)

    def test_v6_public_sign_with_broken_key(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        sk._key = object()
        with pytest.raises(SignError) as err:
            sk.sign(b"Hello world!")
        assert "Failed to sign." in str(err.value)

    def test_v6_public_to_paserk_with_parameters_of_other_versions(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        wrapped = sk.to_paserk(password="our-secret", iteration=1000, memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k6.secret-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == sk.to_paserk()

    def test_v6_public_to_paserk_id(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        pk = Key.new(6, "public", _public_pem(signing_key))
        assert sk.to_paserk_id().startswith("k6.sid.")
        assert pk.to_paserk_id().startswith("k6.pid.")
        assert sk.to_peer_paserk_id() == pk.to_paserk_id()
        assert pk.to_peer_paserk_id() == ""

    def test_v6_public_to_paserk(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        pk = Key.new(6, "public", _public_pem(signing_key))
        assert sk.to_paserk() == "k6.secret." + base64url_encode(signing_key.private_bytes_raw()).decode("utf-8")
        assert pk.to_paserk() == "k6.public." + base64url_encode(signing_key.public_key().public_bytes_raw()).decode("utf-8")
        assert Key.from_paserk(sk.to_paserk()).to_paserk() == sk.to_paserk()
        assert Key.from_paserk(pk.to_paserk()).to_paserk() == pk.to_paserk()

    def test_v6_public_wrap_and_unwrap(self, signing_key):
        sk = Key.new(6, "public", _private_pem(signing_key))
        wrapping_key = token_bytes(32)
        wrapped = sk.to_paserk(wrapping_key=wrapping_key)
        assert wrapped.startswith("k6.secret-wrap.pie.")
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == sk.to_paserk()

        wrapped = sk.to_paserk(password="our-secret", memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k6.secret-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == sk.to_paserk()

    @pytest.mark.parametrize(
        "kwargs, msg",
        [
            ({"wrapping_key": b"x" * 32, "password": b"x"}, "Only one of wrapping_key or password should be specified."),
            ({"sealing_key": b"x"}, "Key sealing can only be used for local key."),
            ({"wrapping_key": b"x" * 31}, "wrapping_key must be 32 bytes long."),
        ],
    )
    def test_v6_public_to_paserk_with_invalid_args(self, signing_key, kwargs, msg):
        sk = Key.new(6, "public", _private_pem(signing_key))
        with pytest.raises(ValueError) as err:
            sk.to_paserk(**kwargs)
        assert msg in str(err.value)

    @pytest.mark.parametrize("kwargs", [{"wrapping_key": b"x" * 32}, {"password": b"x"}])
    def test_v6_public_to_paserk_with_public_key(self, signing_key, kwargs):
        pk = Key.new(6, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.to_paserk(**kwargs)
        assert "Public key cannot be wrapped." in str(err.value)

    @pytest.mark.parametrize(
        "paserk, kwargs, msg",
        [
            ("xx.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: xx."),
            ("k4.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: k4."),
            ("k6.public.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k6.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k6.secret.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k6.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: xxx."),
            ("k6.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: local."),
            ("k6.seal.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "Invalid PASERK type: seal."),
            ("k6.secret-wrap.pie.AAAAAAAAAAAAAAAA", {}, "secret-wrap needs wrapping_key."),
            ("k6.secret-wrap.xxx.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Unknown wrapping algorithm: xxx."),
            ("k6.secret-pw.AAAAAAAAAAAAAAAA", {}, "secret-pw needs password."),
            ("k6.public.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for public."),
            ("k6.secret.AAAAAAAAAAAAAAAA", {"password": b"x"}, "password cannot be used for secret."),
            ("k6.public.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "unsealing_key cannot be used for public."),
        ],
    )
    def test_v6_public_from_paserk_with_invalid_args(self, paserk, kwargs, msg):
        with pytest.raises(ValueError) as err:
            V6Public.from_paserk(paserk, **kwargs)
        assert msg in str(err.value)

    def test_v6_public_from_asymmetric_key_params(self, signing_key):
        seed = signing_key.private_bytes_raw()
        public_key = signing_key.public_key().public_bytes_raw()
        sk = Key.from_asymmetric_key_params(6, d=seed)
        pk = Key.from_asymmetric_key_params(6, x=public_key)
        assert sk.is_secret is True
        assert pk.is_secret is False
        assert pyseto.decode(pk, pyseto.encode(sk, b"Hello world!")).payload == b"Hello world!"
        assert Key.from_asymmetric_key_params(6, x=public_key, d=seed).to_paserk() == sk.to_paserk()

    @pytest.mark.parametrize(
        "kwargs, msg",
        [
            ({}, "x or d should be set for v6.public."),
            ({"x": b"x" * 1312, "y": b"y"}, "y should not be set for v6.public."),
            ({"x": b"x" * 2592}, "Failed to load key."),
            ({"d": b"d" * 31}, "Failed to load key."),
            ({"d": b"d" * 33}, "Failed to load key."),
            ({"x": b"x" * 1312, "d": b"d" * 32}, "x is not the public key of d."),
        ],
    )
    def test_v6_public_from_asymmetric_key_params_with_invalid_args(self, kwargs, msg):
        with pytest.raises(ValueError) as err:
            Key.from_asymmetric_key_params(6, **kwargs)
        assert msg in str(err.value)

    def test_v6_public_without_backend_support(self, signing_key, monkeypatch):
        monkeypatch.setattr("pyseto.versions.v6.MLDSA44PrivateKey.from_seed_bytes", _unsupported)
        monkeypatch.setattr("pyseto.versions.v6.MLDSA44PublicKey.from_public_bytes", _unsupported)
        with pytest.raises(NotSupportedError) as err:
            Key.from_asymmetric_key_params(6, d=signing_key.private_bytes_raw())
        assert "ML-DSA-44 is not supported by the cryptography backend." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            Key.from_asymmetric_key_params(6, x=signing_key.public_key().public_bytes_raw())
        assert "ML-DSA-44 is not supported by the cryptography backend." in str(err.value)
