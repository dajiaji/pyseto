from secrets import token_bytes

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA87PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM1024PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

import pyseto
from pyseto import DecryptError, EncryptError, Key, NotSupportedError, SignError, VerifyError
from pyseto.utils import base64url_encode
from pyseto.versions.v5 import V5Local, V5Public

from .utils import load_key, requires_mldsa, requires_mlkem


def _private_pem(sk) -> bytes:
    return sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def _public_pem(sk) -> bytes:
    return sk.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _unsupported(*_args, **_kwargs):
    raise UnsupportedAlgorithm("Not supported by this backend.")


@pytest.fixture(scope="module")
def signing_key():
    return MLDSA87PrivateKey.generate()


@pytest.fixture(scope="module")
def sealing_key():
    return MLKEM1024PrivateKey.generate()


class TestV5Local:
    """
    Tests for v5.local.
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
    def test_v5_local_new_with_invalid_arg(self, key, msg):
        with pytest.raises(ValueError) as err:
            Key.new(5, "local", key)
        assert msg in str(err.value)

    def test_v5_local_new_with_str(self):
        k = V5Local("0123456789abcdef0123456789abcdef")
        assert k.to_paserk() == Key.new(5, "local", b"0123456789abcdef0123456789abcdef").to_paserk()

    def test_v5_local_properties(self):
        k = Key.new(5, "local", token_bytes(32))
        assert k.version == 5
        assert k.purpose == "local"
        assert k.header == b"v5.local."
        assert k.is_secret is True
        assert k.to_peer_paserk_id() == ""

    def test_v5_local_encode_decode(self):
        k = Key.new(5, "local", token_bytes(32))
        token = pyseto.encode(k, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        assert token.startswith(b"v5.local.")
        decoded = pyseto.decode(k, token, implicit_assertion=b"xyz")
        assert decoded.payload == b"Hello world!"
        assert decoded.footer == b"This is a footer"

    def test_v5_local_encode_decode_with_empty_payload(self):
        k = Key.new(5, "local", token_bytes(32))
        assert pyseto.decode(k, pyseto.encode(k, b"")).payload == b""

    def test_v5_local_decrypt_via_decode_with_wrong_key(self):
        k1 = Key.new(5, "local", token_bytes(32))
        k2 = Key.new(5, "local", token_bytes(32))
        token = pyseto.encode(k1, b"Hello world!")
        with pytest.raises(DecryptError) as err:
            pyseto.decode(k2, token)
        assert "Failed to decrypt." in str(err.value)

    def test_v5_local_decrypt_via_decode_with_v3_key(self):
        key = token_bytes(32)
        token = pyseto.encode(Key.new(5, "local", key), b"Hello world!")
        with pytest.raises(ValueError) as err:
            pyseto.decode(Key.new(3, "local", key), token)
        assert "key is not found for verifying the token." in str(err.value)

    def test_v5_local_is_not_interchangeable_with_v3_local(self):
        # v5.local uses the same algorithms as v3.local. Only the header, which
        # is authenticated, tells them apart.
        key = token_bytes(32)
        token = pyseto.encode(Key.new(3, "local", key), b"Hello world!")
        with pytest.raises(DecryptError) as err:
            pyseto.decode(Key.new(5, "local", key), token.replace(b"v3.", b"v5.", 1))
        assert "Failed to decrypt." in str(err.value)

    def test_v5_local_encrypt_with_invalid_arg(self):
        k = Key.new(5, "local", token_bytes(32))
        with pytest.raises(EncryptError) as err:
            k.encrypt(None)
        assert "Failed to encrypt." in str(err.value)

    @pytest.mark.parametrize("nonce", [token_bytes(1), token_bytes(31), token_bytes(33)])
    def test_v5_local_encrypt_via_encode_with_wrong_nonce(self, nonce):
        k = Key.new(5, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            pyseto.encode(k, b"Hello world!", nonce=nonce)
        assert "nonce must be 32 bytes long." in str(err.value)

    @pytest.mark.parametrize("size", [1, 32, 79])
    def test_v5_local_decrypt_with_too_short_payload(self, size):
        k = Key.new(5, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.decrypt(token_bytes(size))
        assert "Invalid payload." in str(err.value)

    @pytest.mark.parametrize(
        "token, msg",
        [
            ("v5.local.{payload}.", "Empty footer."),
            ("v5.local.{payload}.Zm9vdGVy.AA", "token is invalid."),
            ("v5.local.{payload}=", "token is invalid."),
            ("v5.local.{payload}.Zm9vdGVy=", "token is invalid."),
            ("v5.local.{payload}.Zm9vdGV*", "token is invalid."),
            # "Zm9vdGVy" + a non-canonical encoding of 0x00, whose trailing bits are not zero.
            ("v5.local.{payload}.Zm9vdGVyAB", "token is invalid."),
            ("v5.local.{payload}.Zm9vdGVyA", "token is invalid."),
            ("v5.local..Zm9vdGVy", "Empty payload."),
        ],
    )
    def test_v5_local_decode_with_malformed_token(self, token, msg):
        k = Key.new(5, "local", token_bytes(32))
        payload = pyseto.encode(k, b"Hello world!").decode("utf-8").split(".")[2]
        with pytest.raises(ValueError) as err:
            pyseto.decode(k, token.format(payload=payload))
        assert msg in str(err.value)

    def test_v5_local_to_paserk_id(self):
        k = Key.new(5, "local", token_bytes(32))
        assert k.to_paserk_id().startswith("k5.lid.")
        assert len(k.to_paserk_id()) == len("k5.lid.") + 44
        assert k.to_paserk_id() != Key.new(5, "local", token_bytes(32)).to_paserk_id()

    @pytest.mark.parametrize(
        "paserk, kwargs, msg",
        [
            ("xx.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: xx."),
            ("k3.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: k3."),
            ("k5", {}, "Invalid PASERK format."),
            ("k5.local", {}, "Invalid PASERK format."),
            ("k5.local.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k5.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k5.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: xxx."),
            ("k5.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: public."),
            ("k5.local-wrap.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Invalid PASERK format."),
            ("k5.local-wrap.xxx.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Unknown wrapping algorithm: xxx."),
            ("k5.local-wrap.pie.AAAAAAAAAAAAAAAA", {}, "local-wrap needs wrapping_key."),
            ("k5.local-wrap.pie.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 16}, "wrapping_key must be 32 bytes long."),
            ("k5.local-wrap.pie.AAAAAAAAAAAAAAAA", {"password": b"x"}, "local-wrap needs wrapping_key."),
            (
                "k5.local-wrap.pie.AAAAAAAAAAAAAAAA",
                {"wrapping_key": b"x" * 32, "password": b"x"},
                "password cannot be used for local-wrap.",
            ),
            ("k5.local-pw.AAAAAAAAAAAAAAAA", {}, "local-pw needs password."),
            ("k5.local-pw.AAAAAAAAAAAAAAAA", {"password": b"x"}, "Invalid PASERK format."),
            ("k5.local-pw.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for local-pw."),
            ("k5.seal.AAAAAAAAAAAAAAAA", {}, "seal needs unsealing_key."),
            ("k5.seal.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "Invalid unsealing key."),
            ("k5.local.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for local."),
            ("k5.local.AAAAAAAAAAAAAAAA", {"password": b"x"}, "password cannot be used for local."),
            ("k5.local.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "unsealing_key cannot be used for local."),
        ],
    )
    def test_v5_local_from_paserk_with_invalid_args(self, paserk, kwargs, msg):
        with pytest.raises(ValueError) as err:
            V5Local.from_paserk(paserk, **kwargs)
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
            ({"password": b"x", "iteration": 0}, "Invalid or unsupported PBKDF2 iteration count."),
            ({"sealing_key": b"x"}, "Invalid sealing key."),
            # An encapsulation key whose coefficients are not reduced modulo q.
            pytest.param({"sealing_key": b"\xff" * 1568}, "Invalid sealing key.", marks=requires_mlkem),
        ],
    )
    def test_v5_local_to_paserk_with_invalid_args(self, kwargs, msg):
        k = Key.new(5, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(**kwargs)
        assert msg in str(err.value)

    def test_v5_local_wrap_and_unwrap(self):
        k = Key.new(5, "local", token_bytes(32))
        wrapping_key = token_bytes(32)
        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert wrapped.startswith("k5.local-wrap.pie.")
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == k.to_paserk()
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped, wrapping_key=token_bytes(32))
        assert "Failed to unwrap a key." in str(err.value)

    def test_v5_local_wrap_and_unwrap_with_str_wrapping_key(self):
        k = Key.new(5, "local", token_bytes(32))
        wrapping_key = "0123456789abcdef0123456789abcdef"
        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == k.to_paserk()

    def test_v5_local_wrap_is_not_compatible_with_v3(self):
        # k5 uses the whole HMAC-SHA384 output as the authentication key while
        # k1 and k3 truncate it to 32 bytes.
        key = token_bytes(32)
        wrapping_key = token_bytes(32)
        wrapped = Key.new(3, "local", key).to_paserk(wrapping_key=wrapping_key)
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped.replace("k3.", "k5.", 1), wrapping_key=wrapping_key)
        assert "Failed to unwrap a key." in str(err.value)

    def test_v5_local_password_wrap_and_unwrap(self):
        k = Key.new(5, "local", token_bytes(32))
        wrapped = k.to_paserk(password="our-secret", iteration=1000)
        assert wrapped.startswith("k5.local-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == k.to_paserk()
        with pytest.raises(DecryptError) as err:
            Key.from_paserk(wrapped, password="their-secret")
        assert "Failed to unwrap a key." in str(err.value)

    def test_v5_local_to_paserk_with_parameters_of_other_versions(self):
        # to_paserk() takes the arguments which KeyInterface defines, including
        # the ones which only the other versions use.
        k = Key.new(5, "local", token_bytes(32))
        wrapped = k.to_paserk(password="our-secret", iteration=1000, memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k5.local-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == k.to_paserk()

    @requires_mlkem
    def test_v5_local_seal_and_unseal(self, sealing_key):
        k = Key.new(5, "local", token_bytes(32))
        seed = sealing_key.private_bytes_raw()
        for pk in [
            sealing_key.public_key().public_bytes_raw(),
            _public_pem(sealing_key),
            _public_pem(sealing_key).decode("utf-8"),
        ]:
            sealed = k.to_paserk(sealing_key=pk)
            assert sealed.startswith("k5.seal.")
            assert Key.from_paserk(sealed, unsealing_key=seed).to_paserk() == k.to_paserk()
            assert Key.from_paserk(sealed, unsealing_key=_private_pem(sealing_key)).to_paserk() == k.to_paserk()

        with pytest.raises(DecryptError) as err:
            Key.from_paserk(sealed, unsealing_key=MLKEM1024PrivateKey.generate().private_bytes_raw())
        assert "Failed to unseal a key." in str(err.value)

    @requires_mlkem
    def test_v5_local_seal_with_invalid_sealing_key(self, sealing_key):
        k = Key.new(5, "local", token_bytes(32))
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=_public_pem(MLKEM768PrivateKey.generate()))
        assert "The sealing key is not ML-KEM-1024 key." in str(err.value)
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=load_key("keys/public_key_x25519.pem"))
        assert "The sealing key is not ML-KEM-1024 key." in str(err.value)
        with pytest.raises(ValueError) as err:
            k.to_paserk(sealing_key=_private_pem(sealing_key))
        assert "Invalid sealing key." in str(err.value)

    @requires_mlkem
    def test_v5_local_unseal_with_invalid_unsealing_key(self, sealing_key):
        k = Key.new(5, "local", token_bytes(32))
        sealed = k.to_paserk(sealing_key=_public_pem(sealing_key))
        with pytest.raises(ValueError) as err:
            Key.from_paserk(sealed, unsealing_key=_private_pem(MLKEM768PrivateKey.generate()))
        assert "The unsealing key is not ML-KEM-1024 key." in str(err.value)
        with pytest.raises(ValueError) as err:
            Key.from_paserk(sealed, unsealing_key=load_key("keys/private_key_x25519.pem"))
        assert "The unsealing key is not ML-KEM-1024 key." in str(err.value)
        with pytest.raises(ValueError) as err:
            Key.from_paserk(sealed, unsealing_key=_public_pem(sealing_key))
        assert "Invalid unsealing key." in str(err.value)

    @requires_mlkem
    def test_v5_local_seal_without_backend_support(self, sealing_key, monkeypatch):
        k = Key.new(5, "local", token_bytes(32))
        sealed = k.to_paserk(sealing_key=_public_pem(sealing_key))
        monkeypatch.setattr("pyseto.versions.v5.load_pem_public_key", _unsupported)
        monkeypatch.setattr("pyseto.versions.v5.load_pem_private_key", _unsupported)
        with pytest.raises(NotSupportedError) as err:
            k.to_paserk(sealing_key=_public_pem(sealing_key))
        assert "ML-KEM-1024 is not supported by the cryptography backend." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            Key.from_paserk(sealed, unsealing_key=_private_pem(sealing_key))
        assert "ML-KEM-1024 is not supported by the cryptography backend." in str(err.value)


@requires_mldsa
class TestV5Public:
    """
    Tests for v5.public.
    """

    def test_v5_public_new(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        pk = Key.new(5, "public", _public_pem(signing_key))
        assert sk.version == pk.version == 5
        assert sk.purpose == pk.purpose == "public"
        assert sk.header == pk.header == b"v5.public."
        assert sk.is_secret is True
        assert pk.is_secret is False

    @pytest.mark.parametrize(
        "key, msg",
        [
            (lambda: load_key("keys/private_key_ed25519.pem"), "The key is not ML-DSA-87 key."),
            (lambda: load_key("keys/public_key_ed25519.pem"), "The key is not ML-DSA-87 key."),
            (lambda: _private_pem(MLDSA44PrivateKey.generate()), "The key is not ML-DSA-87 key."),
            (lambda: _public_pem(MLDSA44PrivateKey.generate()), "The key is not ML-DSA-87 key."),
            (lambda: b"x" * 32, "Invalid or unsupported PEM format."),
        ],
    )
    def test_v5_public_new_with_invalid_arg(self, key, msg):
        # The keys are made here, not in the parameter list above, so that this
        # module can be collected even if the backend does not support ML-DSA.
        with pytest.raises(ValueError) as err:
            Key.new(5, "public", key())
        assert msg in str(err.value)

    def test_v5_public_encode_decode(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        pk = Key.new(5, "public", _public_pem(signing_key))
        token = pyseto.encode(sk, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        assert token.startswith(b"v5.public.")
        for k in [sk, pk]:
            decoded = pyseto.decode(k, token, implicit_assertion=b"xyz")
            assert decoded.payload == b"Hello world!"
            assert decoded.footer == b"This is a footer"

    def test_v5_public_encode_decode_with_empty_payload(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        assert pyseto.decode(sk, pyseto.encode(sk, b"")).payload == b""

    def test_v5_public_signature_is_hedged(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        assert pyseto.encode(sk, b"Hello world!") != pyseto.encode(sk, b"Hello world!")

    def test_v5_public_verify_via_decode_with_wrong_key(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        pk = Key.new(5, "public", _public_pem(MLDSA87PrivateKey.generate()))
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
    def test_v5_public_verify_with_wrong_footer_or_implicit_assertion(self, signing_key, kwargs):
        sk = Key.new(5, "public", _private_pem(signing_key))
        token = pyseto.encode(sk, b"Hello world!", footer=b"This is a footer", implicit_assertion=b"xyz")
        payload = pyseto.Token.new(token).payload
        with pytest.raises(VerifyError) as err:
            sk.verify(payload, **kwargs)
        assert "Failed to verify." in str(err.value)

    def test_v5_public_verify_with_too_short_payload(self, signing_key):
        pk = Key.new(5, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.verify(token_bytes(4626))
        assert "Invalid payload." in str(err.value)

    def test_v5_public_sign_with_public_key(self, signing_key):
        pk = Key.new(5, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.sign(b"Hello world!")
        assert "A public key cannot be used for signing." in str(err.value)

    def test_v5_public_sign_with_broken_key(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        sk._key = object()
        with pytest.raises(SignError) as err:
            sk.sign(b"Hello world!")
        assert "Failed to sign." in str(err.value)

    def test_v5_public_to_paserk_with_parameters_of_other_versions(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        wrapped = sk.to_paserk(password="our-secret", iteration=1000, memory_cost=8, time_cost=1, parallelism=1)
        assert wrapped.startswith("k5.secret-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == sk.to_paserk()

    def test_v5_public_to_paserk_id(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        pk = Key.new(5, "public", _public_pem(signing_key))
        assert sk.to_paserk_id().startswith("k5.sid.")
        assert pk.to_paserk_id().startswith("k5.pid.")
        assert sk.to_peer_paserk_id() == pk.to_paserk_id()
        assert pk.to_peer_paserk_id() == ""

    def test_v5_public_to_paserk(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        pk = Key.new(5, "public", _public_pem(signing_key))
        assert sk.to_paserk() == "k5.secret." + base64url_encode(signing_key.private_bytes_raw()).decode("utf-8")
        assert pk.to_paserk() == "k5.public." + base64url_encode(signing_key.public_key().public_bytes_raw()).decode("utf-8")
        assert Key.from_paserk(sk.to_paserk()).to_paserk() == sk.to_paserk()
        assert Key.from_paserk(pk.to_paserk()).to_paserk() == pk.to_paserk()

    def test_v5_public_wrap_and_unwrap(self, signing_key):
        sk = Key.new(5, "public", _private_pem(signing_key))
        wrapping_key = token_bytes(32)
        wrapped = sk.to_paserk(wrapping_key=wrapping_key)
        assert wrapped.startswith("k5.secret-wrap.pie.")
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == sk.to_paserk()

        wrapped = sk.to_paserk(password="our-secret", iteration=1000)
        assert wrapped.startswith("k5.secret-pw.")
        assert Key.from_paserk(wrapped, password="our-secret").to_paserk() == sk.to_paserk()

    @pytest.mark.parametrize(
        "kwargs, msg",
        [
            ({"wrapping_key": b"x" * 32, "password": b"x"}, "Only one of wrapping_key or password should be specified."),
            ({"sealing_key": b"x"}, "Key sealing can only be used for local key."),
            ({"wrapping_key": b"x" * 31}, "wrapping_key must be 32 bytes long."),
        ],
    )
    def test_v5_public_to_paserk_with_invalid_args(self, signing_key, kwargs, msg):
        sk = Key.new(5, "public", _private_pem(signing_key))
        with pytest.raises(ValueError) as err:
            sk.to_paserk(**kwargs)
        assert msg in str(err.value)

    @pytest.mark.parametrize("kwargs", [{"wrapping_key": b"x" * 32}, {"password": b"x"}])
    def test_v5_public_to_paserk_with_public_key(self, signing_key, kwargs):
        pk = Key.new(5, "public", _public_pem(signing_key))
        with pytest.raises(ValueError) as err:
            pk.to_paserk(**kwargs)
        assert "Public key cannot be wrapped." in str(err.value)

    @pytest.mark.parametrize(
        "paserk, kwargs, msg",
        [
            ("xx.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: xx."),
            ("k3.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK version: k3."),
            ("k5.public.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k5.public.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k5.secret.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK format."),
            ("k5.xxx.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: xxx."),
            ("k5.local.AAAAAAAAAAAAAAAA", {}, "Invalid PASERK type: local."),
            ("k5.seal.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "Invalid PASERK type: seal."),
            ("k5.secret-wrap.pie.AAAAAAAAAAAAAAAA", {}, "secret-wrap needs wrapping_key."),
            ("k5.secret-wrap.xxx.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "Unknown wrapping algorithm: xxx."),
            ("k5.secret-pw.AAAAAAAAAAAAAAAA", {}, "secret-pw needs password."),
            ("k5.public.AAAAAAAAAAAAAAAA", {"wrapping_key": b"x" * 32}, "wrapping_key cannot be used for public."),
            ("k5.secret.AAAAAAAAAAAAAAAA", {"password": b"x"}, "password cannot be used for secret."),
            ("k5.public.AAAAAAAAAAAAAAAA", {"unsealing_key": b"x"}, "unsealing_key cannot be used for public."),
        ],
    )
    def test_v5_public_from_paserk_with_invalid_args(self, paserk, kwargs, msg):
        with pytest.raises(ValueError) as err:
            V5Public.from_paserk(paserk, **kwargs)
        assert msg in str(err.value)

    def test_v5_public_from_asymmetric_key_params(self, signing_key):
        seed = signing_key.private_bytes_raw()
        public_key = signing_key.public_key().public_bytes_raw()
        sk = Key.from_asymmetric_key_params(5, d=seed)
        pk = Key.from_asymmetric_key_params(5, x=public_key)
        assert sk.is_secret is True
        assert pk.is_secret is False
        assert pyseto.decode(pk, pyseto.encode(sk, b"Hello world!")).payload == b"Hello world!"
        assert Key.from_asymmetric_key_params(5, x=public_key, d=seed).to_paserk() == sk.to_paserk()

    @pytest.mark.parametrize(
        "kwargs, msg",
        [
            ({}, "x or d should be set for v5.public."),
            ({"x": b"x" * 2592, "y": b"y"}, "y should not be set for v5.public."),
            ({"x": b"x" * 1312}, "Failed to load key."),
            ({"d": b"d" * 31}, "Failed to load key."),
            ({"d": b"d" * 33}, "Failed to load key."),
            ({"x": b"x" * 2592, "d": b"d" * 32}, "x is not the public key of d."),
        ],
    )
    def test_v5_public_from_asymmetric_key_params_with_invalid_args(self, kwargs, msg):
        with pytest.raises(ValueError) as err:
            Key.from_asymmetric_key_params(5, **kwargs)
        assert msg in str(err.value)

    def test_v5_public_without_backend_support(self, signing_key, monkeypatch):
        monkeypatch.setattr("pyseto.versions.v5.MLDSA87PrivateKey.from_seed_bytes", _unsupported)
        monkeypatch.setattr("pyseto.versions.v5.MLDSA87PublicKey.from_public_bytes", _unsupported)
        with pytest.raises(NotSupportedError) as err:
            Key.from_asymmetric_key_params(5, d=signing_key.private_bytes_raw())
        assert "ML-DSA-87 is not supported by the cryptography backend." in str(err.value)
        with pytest.raises(NotSupportedError) as err:
            Key.from_asymmetric_key_params(5, x=signing_key.public_key().public_bytes_raw())
        assert "ML-DSA-87 is not supported by the cryptography backend." in str(err.value)
