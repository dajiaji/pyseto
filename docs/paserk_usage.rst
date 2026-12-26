PASERK Usage Examples
=====================

`PASERK (Platform-Agnostic Serialized Keys)`_ is an extension to PASETO that provides key-wrapping and serialization.

This page shows various examples to use PySETO with PASERK.

.. contents::
   :local:

Serializing/Deserializing PASERK
--------------------------------

``pyseto.Key`` used for encryption and signature can be generated from PASERK or converted to PASERK as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    # pyseto.Key can be generated from PASERK.
    symmetric_key = Key.new(version=4, purpose="local", key=b"our-secret")
    private_key = Key.from_paserk(
        "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    public_key = Key.from_paserk("k4.public.Hrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI")

    token = pyseto.encode(
        private_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )
    decoded = pyseto.decode(public_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

    # PASERK can be derived from pyseto.Key.
    assert symmetric_key.to_paserk() == "k4.local.b3VyLXNlY3JldA"
    assert (
        private_key.to_paserk()
        == "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    assert public_key.to_paserk() == "k4.public.Hrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI"

Serializing PASERK ID
---------------------

``pyseto.Key`` can also be converted to PASERK ID as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    # pyseto.Key can be generated from PASERK.
    symmetric_key = Key.new(version=4, purpose="local", key=b"our-secret")
    private_key = Key.from_paserk(
        "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    public_key = Key.from_paserk("k4.public.Hrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI")

    # PASERK ID can be derived from pyseto.Key.
    assert (
        symmetric_key.to_paserk_id()
        == "k4.lid._D6kgTzxgiPGk35gMj9bukgj4En2H94u22wVX9zaoh05"
    )
    assert (
        private_key.to_paserk()
        == "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    assert (
        public_key.to_paserk_id() == "k4.pid.yh4-bJYjOYAG6CWy0zsfPmpKylxS7uAWrxqVmBN2KAiJ"
    )

Key Wrapping
------------

If you call ``to_paserk`` with ``wrapping_key``, you can get a wrapped (encrypted) PASERK with the wrapping key.
The wrapped PASERK can be decrypted by calling ``from_paserk`` with ``wrapping key``.

In case of ``local-wrap.pie``:

.. code-block:: python

    import pyseto
    from pyseto import Key

    raw_key = Key.new(version=4, purpose="local", key=b"our-secret")
    wrapping_key = token_bytes(32)
    wpk = raw_key.to_paserk(wrapping_key=wrapping_key)
    token = pyseto.encode(
        raw_key, b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

    unwrapped_key = Key.from_paserk(wpk, wrapping_key=wrapping_key)
    decoded = pyseto.decode(unwrapped_key, token)

    # assert wpk == "k4.local-wrap.pie.TNKEwC4K1xBcgJ_GiwWAoRlQFE33HJO3oN9DHEZ05pieSCd-W7bgAL64VG9TZ_pBkuNBFHNrfOGHtnfnhYGdbz5-x3CxShhPJxg"
    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

In case of ``secret-wrap.pie``:

.. code-block:: python

    import pyseto
    from pyseto import Key

    raw_private_key = Key.from_paserk(
        "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    wrapping_key = token_bytes(32)
    wpk = raw_private_key.to_paserk(wrapping_key=wrapping_key)
    unwrapped_private_key = Key.from_paserk(wpk, wrapping_key=wrapping_key)
    token = pyseto.encode(
        unwrapped_private_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )

    public_key = Key.from_paserk("k4.public.Hrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI")
    decoded = pyseto.decode(public_key, token)

    # assert wpk == "k4.secret-wrap.pie.excv7V4-NaECy5hpji-tkSkMvyjsAgNxA-mGALgdjyvGNyDlTb89bJ35R1e3tILgbMpEW5WXMXzySe2T-sBz-ZAcs1j7rbD3ZWvsBTM6K5N9wWfAxbR4ppCXH_H5__9yY-kBaF2NimyAJyduhOhSmqLm6TTSucpAOakEJOXePW8"
    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

Password-based Key Encryption
-----------------------------

If you call ``to_paserk`` with ``password``, you can get a wrapped (encrypted) PASERK with the password.
The wrapped PASERK can be decrypted by calling ``from_paserk`` with ``passwrod``.

In case of ``local-pw``:

.. code-block:: python

    import pyseto
    from pyseto import Key

    raw_key = Key.new(version=4, purpose="local", key=b"our-secret")
    token = pyseto.encode(
        raw_key, b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

    wpk = raw_key.to_paserk(password="our-secret")
    unwrapped_key = Key.from_paserk(wpk, password="our-secret")
    decoded = pyseto.decode(unwrapped_key, token)

    # assert wpk == "k4.local-pw.HrCs9Pu-2LB0l7jkHB-x2gAAAAAA8AAAAAAAAgAAAAGttW0IHZjQCHJdg-Vc3tqO_GSLR4vzLl-yrKk2I-l8YHj6jWpC0lQB2Z7uzTtVyV1rd_EZQPzHdw5VOtyucP0FkCU"
    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

In case of ``secret-pw``:

.. code-block:: python

    import pyseto
    from pyseto import Key

    raw_private_key = Key.from_paserk(
        "k4.secret.tMv7Q99M4hByfZU-SnEzB_oZu32fhQQUONnhG5QqN3Qeudu7vAR8A_1wYE4AcfCYfhayi3VyJcEfAEFdDiCxog"
    )
    wpk = raw_private_key.to_paserk(password="our-secret")
    unwrapped_private_key = Key.from_paserk(wpk, password="our-secret")
    token = pyseto.encode(
        unwrapped_private_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )

    public_key = Key.from_paserk("k4.public.Hrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI")
    decoded = pyseto.decode(public_key, token)

    # assert wpk == "k4.secret-pw.MEMW4K1MaD5nWigCLyEyFAAAAAAA8AAAAAAAAgAAAAFU-tArtryNVjS2n2hCYiM11V6tOyuIog69Bjb0yNZanrLJ3afGclb3kPzQ6IhK8ob9E4QgRdEALGWCizZ0RCPFF_M95IQDfmdYKC0Er656UgKUK4UKG9JlxP4o81UwoJoZYz_D1zTlltipEa5RiNvUtNU8vLKoGSY"
    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

Asymmetric Encryption
---------------------

PySETO supports asymmetric encryption (key sealing) for all versions (`v1`, `v2`, `v3`, `v4`, `v5` and `v6`).
For `v1` to `v4`, a local key can be sealed with a PEM formatted asymmetric public key (RSA-4096 with public exponent 65537 for `v1`,
X25519 for `v2`/`v4` and P-384 for `v3`) and unsealed with the corresponding secret key.

.. code-block:: python

    import pyseto
    from pyseto import Key

    private_key_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIFAF7jSCZHFgWvC8hUkXr55Az6Pot2g4zOAUxck0/6x8\n-----END PRIVATE KEY-----"
    public_key_pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAFv8IXsICYj0paznDK/99GyCsFOIGnfY87ayyNSIvSB4=\n-----END PUBLIC KEY-----"

    raw_key = Key.new(version=4, purpose="local", key=b"our-secret")
    token = pyseto.encode(
        raw_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )

    sealed_key = raw_key.to_paserk(sealing_key=public_key_pem)
    unsealed_key = Key.from_paserk(sealed_key, unsealing_key=private_key_pem)
    decoded = pyseto.decode(unsealed_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

A ``v6.local`` key is sealed with `X-Wing`_ (ML-KEM-768 + X25519), a post-quantum/traditional hybrid KEM.
``sealing_key`` is a raw 1,216-byte X-Wing public key and ``unsealing_key`` is the corresponding raw 32-byte
secret key. You can generate them with ``pyseto.xwing.generate_key_pair()``:

.. code-block:: python

    from secrets import token_bytes

    import pyseto
    from pyseto import Key, xwing

    unsealing_key, sealing_key = xwing.generate_key_pair()

    raw_key = Key.new(version=6, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        raw_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )

    sealed_key = raw_key.to_paserk(sealing_key=sealing_key)
    unsealed_key = Key.from_paserk(sealed_key, unsealing_key=unsealing_key)
    decoded = pyseto.decode(unsealed_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

A ``v5.local`` key is sealed with ML-KEM-1024 (FIPS 203). ``sealing_key`` is an ML-KEM-1024 public key (the raw
1,568-byte key or a PEM formatted one) and ``unsealing_key`` is the corresponding secret key (the raw 64-byte
seed or a PEM formatted one):

.. code-block:: python

    from secrets import token_bytes

    import pyseto
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
    from pyseto import Key

    sk = MLKEM1024PrivateKey.generate()
    unsealing_key = sk.private_bytes_raw()
    sealing_key = sk.public_key().public_bytes_raw()

    raw_key = Key.new(version=5, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        raw_key,
        b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    )

    sealed_key = raw_key.to_paserk(sealing_key=sealing_key)
    unsealed_key = Key.from_paserk(sealed_key, unsealing_key=unsealing_key)
    decoded = pyseto.decode(unsealed_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )

.. _`PASERK (Platform-Agnostic Serialized Keys)`: https://github.com/paseto-standard/paserk
.. _`X-Wing`: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
