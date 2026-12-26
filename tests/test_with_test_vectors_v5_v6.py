import json

import pytest

import pyseto
from pyseto import DecryptError, Key, VerifyError, xwing
from pyseto.utils import base64url_encode
from pyseto.versions.v5 import V5Local, V5Public
from pyseto.versions.v6 import V6Local, V6Public

from .utils import MLDSA_SUPPORTED, get_path, requires_mldsa, requires_mlkem

_VERSIONS = [5, 6]
_LOCAL_KEY_CLASSES = {5: V5Local, 6: V6Local}
_PUBLIC_KEY_CLASSES = {5: V5Public, 6: V6Public}

# The reason why each kind of the failure test vectors has to be rejected:
# whether the token is refused as malformed before any key is used, or it is
# well-formed but fails to be authenticated.
_MALFORMED = [
    "Wrong version header.",
    "Extra token component.",
    "Empty footer component.",
    "Truncated body.",
    "Padded Base64url.",
]
_UNAUTHENTICATED = [
    "Modified authentication tag or signature.",
    "Removed footer.",
    "Modified footer.",
    "Wrong implicit assertion.",
    "Wrong verification or decryption key.",
]


def _load(path: str) -> list:
    with open(get_path(path)) as tv_file:
        tv = json.loads(tv_file.read())
    return [pytest.param(t, id=t["name"]) for t in tv["tests"]]


def _load_paserk(ptype: str) -> list:
    tests: list = []
    for version in _VERSIONS:
        tests += _load(f"vectors/PASERK/k{version}.{ptype}.json")
    return tests


def _version(v: dict) -> int:
    return int(v["name"][1])


def _fixed_token_bytes(*values: bytes):
    """
    Returns a replacement of secrets.token_bytes() which gives back the random
    values of a test vector, so that the encoded PASERK can be compared to it.
    """
    by_size = {len(value): value for value in values}
    assert len(by_size) == len(values)
    return lambda size: by_size[size]


def _local_paserk(version: int, key: bytes) -> str:
    return f"k{version}.local." + base64url_encode(key).decode("utf-8")


def _secret_paserk(version: int, seed: bytes) -> str:
    return f"k{version}.secret." + base64url_encode(seed).decode("utf-8")


def _load_public(version: int, paserk: str, **kwargs):
    k = _PUBLIC_KEY_CLASSES[version].from_paserk(paserk, **kwargs)
    if k.is_secret:
        raise ValueError("The PASERK is not a public key.")
    return k


def _load_secret(version: int, paserk: str, **kwargs):
    k = _PUBLIC_KEY_CLASSES[version].from_paserk(paserk, **kwargs)
    if not k.is_secret:
        raise ValueError("The PASERK is not a secret key.")
    return k


class TestWithTestVectorsV5V6:
    """
    Tests with the v5/v6 test vectors defined in https://github.com/paseto-standard/test-vectors.
    """

    @pytest.mark.parametrize("v", _load("vectors/v5.json") + _load("vectors/v6.json"))
    def test_paseto(self, v):
        version = int(v["name"].split("-")[0])
        implicit_assertion = v["implicit-assertion"].encode("utf-8")
        footer = v["footer"].encode("utf-8")
        is_local = "key" in v
        if not is_local and not MLDSA_SUPPORTED:
            pytest.skip("ML-DSA is not supported by the cryptography backend.")
        if is_local:
            k = Key.new(version, "local", bytes.fromhex(v["key"]))
        else:
            k = Key.from_asymmetric_key_params(version, x=bytes.fromhex(v["public-key"]))

        if v["expect-fail"]:
            assert v["payload"] is None
            if v["comment"] in _MALFORMED:
                expected = ValueError
            else:
                assert v["comment"] in _UNAUTHENTICATED
                expected = DecryptError if is_local else VerifyError
            with pytest.raises(expected):
                pyseto.decode(k, v["token"], implicit_assertion)
            return

        payload = v["payload"].encode("utf-8")
        decoded = pyseto.decode(k, v["token"], implicit_assertion)
        assert decoded.payload == payload
        assert decoded.footer == footer

        if is_local:
            nonce = bytes.fromhex(v["nonce"])
            token = pyseto.encode(k, payload, footer, implicit_assertion, nonce=nonce)
            assert token == v["token"].encode("utf-8")
            return

        # The vectors are signed deterministically while pyca/cryptography only
        # offers the hedged variant of ML-DSA, so that the signature cannot be
        # reproduced. Check that a signature of our own is verified instead.
        sk = Key.from_asymmetric_key_params(version, d=bytes.fromhex(v["secret-key"]))
        assert sk.to_peer_paserk_id() == k.to_paserk_id()
        token = pyseto.encode(sk, payload, footer, implicit_assertion)
        assert token != v["token"].encode("utf-8")
        decoded = pyseto.decode(k, token, implicit_assertion)
        assert decoded.payload == payload
        assert decoded.footer == footer

    @pytest.mark.parametrize("v", _load_paserk("local"))
    def test_paserk_local(self, v):
        version = _version(v)
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                _LOCAL_KEY_CLASSES[version].from_paserk(v["paserk"])
            return

        k = Key.new(version, "local", bytes.fromhex(v["key"]))
        assert k.to_paserk() == v["paserk"]
        k = Key.from_paserk(v["paserk"])
        assert k.version == version
        assert k.purpose == "local"
        assert k.to_paserk() == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("public"))
    @requires_mldsa
    def test_paserk_public(self, v):
        version = _version(v)
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                _load_public(version, v["paserk"])
            return

        k = Key.from_asymmetric_key_params(version, x=bytes.fromhex(v["key"]))
        assert k.to_paserk() == v["paserk"]
        k = Key.from_paserk(v["paserk"])
        assert k.version == version
        assert k.purpose == "public"
        assert k.is_secret is False
        assert k.to_paserk() == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("secret"))
    @requires_mldsa
    def test_paserk_secret(self, v):
        version = _version(v)
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                _load_secret(version, v["paserk"])
            return

        assert v["key"] == v["seed"]
        seed = bytes.fromhex(v["seed"])
        public_key = bytes.fromhex(v["public-key"])
        pk = Key.from_asymmetric_key_params(version, x=public_key)
        k = Key.from_asymmetric_key_params(version, x=public_key, d=seed)
        assert k.to_paserk() == v["paserk"]
        assert k.to_peer_paserk_id() == pk.to_paserk_id()
        k = Key.from_paserk(v["paserk"])
        assert k.version == version
        assert k.purpose == "public"
        assert k.is_secret is True
        assert k.to_paserk() == v["paserk"]
        assert k.to_peer_paserk_id() == pk.to_paserk_id()

    @pytest.mark.parametrize("v", _load_paserk("lid"))
    def test_paserk_lid(self, v):
        version = _version(v)
        key = bytes.fromhex(v["key"])
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                Key.new(version, "local", key)
            return

        assert Key.new(version, "local", key).to_paserk_id() == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("pid"))
    @requires_mldsa
    def test_paserk_pid(self, v):
        version = _version(v)
        key = bytes.fromhex(v["key"])
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                Key.from_asymmetric_key_params(version, x=key)
            return

        assert Key.from_asymmetric_key_params(version, x=key).to_paserk_id() == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("sid"))
    @requires_mldsa
    def test_paserk_sid(self, v):
        version = _version(v)
        key = bytes.fromhex(v["key"])
        if v["expect-fail"]:
            with pytest.raises(ValueError):
                Key.from_asymmetric_key_params(version, d=key)
            return

        pk = Key.from_asymmetric_key_params(version, x=bytes.fromhex(v["public-key"]))
        k = Key.from_asymmetric_key_params(version, d=key)
        assert k.to_paserk_id() == v["paserk"]
        assert k.to_peer_paserk_id() == pk.to_paserk_id()

    @pytest.mark.parametrize("v", _load_paserk("local-wrap.pie"))
    def test_paserk_local_wrap_pie(self, v, monkeypatch):
        version = _version(v)
        wrapping_key = bytes.fromhex(v["wrapping-key"])
        if v["expect-fail"]:
            with pytest.raises((ValueError, DecryptError)):
                _LOCAL_KEY_CLASSES[version].from_paserk(v["paserk"], wrapping_key=wrapping_key)
            return

        unwrapped = _local_paserk(version, bytes.fromhex(v["unwrapped"]))
        k = Key.from_paserk(v["paserk"], wrapping_key=wrapping_key)
        assert k.purpose == "local"
        assert k.to_paserk() == unwrapped

        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert wrapped != v["paserk"]
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == unwrapped

        token_bytes = _fixed_token_bytes(bytes.fromhex(v["nonce"]))
        monkeypatch.setattr("pyseto.versions.v5.token_bytes", token_bytes)
        monkeypatch.setattr("pyseto.key_sodium.token_bytes", token_bytes)
        assert k.to_paserk(wrapping_key=wrapping_key) == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("secret-wrap.pie"))
    @requires_mldsa
    def test_paserk_secret_wrap_pie(self, v, monkeypatch):
        version = _version(v)
        wrapping_key = bytes.fromhex(v["wrapping-key"])
        if v["expect-fail"]:
            with pytest.raises((ValueError, DecryptError)):
                _PUBLIC_KEY_CLASSES[version].from_paserk(v["paserk"], wrapping_key=wrapping_key)
            return

        unwrapped = _secret_paserk(version, bytes.fromhex(v["unwrapped"]))
        k = Key.from_paserk(v["paserk"], wrapping_key=wrapping_key)
        assert k.purpose == "public"
        assert k.is_secret is True
        assert k.to_paserk() == unwrapped

        wrapped = k.to_paserk(wrapping_key=wrapping_key)
        assert wrapped != v["paserk"]
        assert Key.from_paserk(wrapped, wrapping_key=wrapping_key).to_paserk() == unwrapped

        token_bytes = _fixed_token_bytes(bytes.fromhex(v["nonce"]))
        monkeypatch.setattr("pyseto.versions.v5.token_bytes", token_bytes)
        monkeypatch.setattr("pyseto.key_sodium.token_bytes", token_bytes)
        assert k.to_paserk(wrapping_key=wrapping_key) == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("local-pw") + _load_paserk("secret-pw"))
    def test_paserk_pw(self, v, monkeypatch):
        version = _version(v)
        is_local = v["name"].split(".")[1].startswith("local")
        if not is_local and not MLDSA_SUPPORTED:
            pytest.skip("ML-DSA is not supported by the cryptography backend.")
        password = v["password"].encode("utf-8")
        if v["expect-fail"]:
            classes = _LOCAL_KEY_CLASSES if is_local else _PUBLIC_KEY_CLASSES
            with pytest.raises((ValueError, DecryptError)):
                classes[version].from_paserk(v["paserk"], password=password)
            return

        unwrapped = bytes.fromhex(v["unwrapped"])
        expected = _local_paserk(version, unwrapped) if is_local else _secret_paserk(version, unwrapped)
        k = Key.from_paserk(v["paserk"], password=password)
        assert k.purpose == ("local" if is_local else "public")
        assert k.is_secret is True
        assert k.to_paserk() == expected

        if version == 5:
            options = {"iteration": v["options"]["iterations"]}
        else:
            assert v["options"]["memlimit"] % 1024 == 0
            options = {
                "memory_cost": v["options"]["memlimit"] // 1024,
                "time_cost": v["options"]["opslimit"],
                "parallelism": v["options"]["parallelism"],
            }
        wrapped = k.to_paserk(password=password, **options)
        assert wrapped != v["paserk"]
        assert Key.from_paserk(wrapped, password=password).to_paserk() == expected

        token_bytes = _fixed_token_bytes(bytes.fromhex(v["salt"]), bytes.fromhex(v["nonce"]))
        monkeypatch.setattr("pyseto.key_nist.token_bytes", token_bytes)
        monkeypatch.setattr("pyseto.key_sodium.token_bytes", token_bytes)
        assert k.to_paserk(password=password, **options) == v["paserk"]

    @pytest.mark.parametrize("v", _load_paserk("seal"))
    @requires_mlkem
    def test_paserk_seal(self, v):
        version = _version(v)
        unsealing_key = bytes.fromhex(v["sealing-secret-key"])
        sealing_key = bytes.fromhex(v["sealing-public-key"])
        if v["expect-fail"]:
            with pytest.raises((ValueError, DecryptError)):
                _LOCAL_KEY_CLASSES[version].from_paserk(v["paserk"], unsealing_key=unsealing_key)
            return

        unsealed = _local_paserk(version, bytes.fromhex(v["unsealed"]))
        k = Key.from_paserk(v["paserk"], unsealing_key=unsealing_key)
        assert k.version == version
        assert k.purpose == "local"
        assert k.to_paserk() == unsealed

        # Encapsulation is randomized, so that the vector cannot be reproduced.
        sealed = k.to_paserk(sealing_key=sealing_key)
        assert sealed.startswith(f"k{version}.seal.")
        assert len(sealed) == len(v["paserk"])
        assert sealed != v["paserk"]
        assert Key.from_paserk(sealed, unsealing_key=unsealing_key).to_paserk() == unsealed

    @pytest.mark.parametrize("v", _load("vectors/xwing.json"))
    @requires_mlkem
    def test_xwing(self, v):
        sk = bytes.fromhex(v["sk"])
        pk = bytes.fromhex(v["pk"])
        assert xwing.public_key(sk) == pk
        assert xwing.decapsulate(bytes.fromhex(v["ct"]), sk) == bytes.fromhex(v["ss"])

        ss, ct = xwing.encapsulate(pk)
        assert xwing.decapsulate(ct, sk) == ss

    def test_failure_test_vectors_are_all_classified(self):
        comments = set()
        for path in ["vectors/v5.json", "vectors/v6.json"]:
            with open(get_path(path)) as tv_file:
                tv = json.loads(tv_file.read())
            comments |= {t["comment"] for t in tv["tests"] if t["expect-fail"]}
        assert comments == set(_MALFORMED + _UNAUTHENTICATED)
