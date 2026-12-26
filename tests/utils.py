import json
import os
from typing import Any

import pytest
from cryptography.hazmat.backends.openssl.backend import backend

from pyseto.utils import base64url_decode

# ML-DSA and ML-KEM are only available when pyca/cryptography is built against
# OpenSSL 3.5 or later, AWS-LC or BoringSSL. The tests which need them are
# skipped elsewhere.
MLDSA_SUPPORTED = backend.mldsa_supported()
MLKEM_SUPPORTED = backend.mlkem_supported()
requires_mldsa = pytest.mark.skipif(not MLDSA_SUPPORTED, reason="ML-DSA is not supported by the cryptography backend.")
requires_mlkem = pytest.mark.skipif(not MLKEM_SUPPORTED, reason="ML-KEM is not supported by the cryptography backend.")


def get_path(name: str) -> str:
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), name)


def load_key(name: str) -> str:
    with open(get_path(name)) as key_file:
        k = key_file.read()
    return k


def load_jwk(name: str) -> dict[str, Any]:
    with open(get_path(name)) as key_file:
        jwk = json.loads(key_file.read())
    res = {}
    res["d"] = base64url_decode(jwk["d"]) if "d" in jwk else b""
    res["x"] = base64url_decode(jwk["x"]) if "x" in jwk else b""
    res["y"] = base64url_decode(jwk["y"]) if "y" in jwk else b""

    if "d" in jwk and "x" in jwk and "y" not in jwk:
        res["x"] = b""
    return res
