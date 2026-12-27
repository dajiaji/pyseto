PASETO Usage Examples
=====================

The following is a simple sample code using PySETO:

.. code-block:: pycon

    >>> import pyseto
    >>> from pyseto import Key
    >>> private_key_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEILTL+0PfTOIQcn2VPkpxMwf6Gbt9n4UEFDjZ4RuUKjd0\n-----END PRIVATE KEY-----"
    >>> public_key_pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI=\n-----END PUBLIC KEY-----"
    >>> private_key = Key.new(version=4, purpose="public", key=private_key_pem)
    >>> token = pyseto.encode(
    ...     private_key,
    ...     b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
    ... )
    >>> token
    B'v4.public.eyJkYXRhIjogInRoaXMgaXMgYSBzaWduZWQgbWVzc2FnZSIsICJleHAiOiAiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9l1YiKei2FESvHBSGPkn70eFO1hv3tXH0jph1IfZyEfgm3t1DjkYqD5r4aHWZm1eZs_3_bZ9pBQlZGp0DPSdzDg'
    >>> public_key = Key.new(version=4, purpose="public", key=public_key_pem)
    >>> decoded = pyseto.decode(public_key, token)
    >>> decoded.payload
    B'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'

This page shows various examples to use PySETO.

.. contents::
   :local:

v6.public
---------

Asymmetric Authentication (Public-Key Signatures) with ML-DSA-44 (FIPS 204), which is a post-quantum signature scheme.

.. note::

    ``v5.public`` and ``v6.public`` (including the PASERK types for their keys) need ML-DSA, and the PASERK
    ``seal`` type of ``k5`` and ``k6`` needs ML-KEM. `pyca/cryptography`_ provides them when it is built against
    OpenSSL 3.5 or later (as the wheels on PyPI are), AWS-LC or BoringSSL. Otherwise, those operations raise
    ``NotSupportedError``. ``v5.local`` and ``v6.local`` work with any backend.

You can create an ML-DSA-44 key pair by using `pyca/cryptography`_ as follows:

.. code-block:: python

    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    sk = MLDSA44PrivateKey.generate()
    private_key_pem = sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public_key_pem = sk.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )

Use the key pair to generate and consume ``v6.public`` PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    private_key = Key.new(version=6, purpose="public", key=private_key_pem)
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    public_key = Key.new(version=6, purpose="public", key=public_key_pem)
    decoded = pyseto.decode(public_key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v6"
    assert decoded.purpose == "public"

A key can also be created from a raw ML-DSA-44 public key (1,312 bytes) or a 32-byte ML-DSA-44 seed:

.. code-block:: python

    private_key = Key.from_asymmetric_key_params(6, d=sk.private_bytes_raw())
    public_key = Key.from_asymmetric_key_params(6, x=sk.public_key().public_bytes_raw())

Note that a ``v6.public`` token is far larger than a ``v4.public`` token because an ML-DSA-44 signature is
2,420 bytes long. In addition, ``v5`` and ``v6`` tokens are parsed strictly: for example, a token with an
empty footer or ``=`` padding is rejected.

v6.local
--------

Authenticated Encryption with XChaCha20 + BLAKE2b-MAC (Encrypt-then-MAC). The algorithms are the same as
those of ``v4.local``, and the key MUST be exactly 32 bytes long as well.

.. code-block:: python

    from secrets import token_bytes

    import pyseto
    from pyseto import Key

    key = Key.new(version=6, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    decoded = pyseto.decode(key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v6"
    assert decoded.purpose == "local"

v5.public
---------

Asymmetric Authentication (Public-Key Signatures) with ML-DSA-87 (FIPS 204), which is a post-quantum
signature scheme. An ML-DSA-87 signature is 4,627 bytes long.

You can create an ML-DSA-87 key pair by using ``MLDSA87PrivateKey`` of `pyca/cryptography`_ in the same way
as ``v6.public``.

Use the key pair to generate and consume ``v5.public`` PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    private_key = Key.new(version=5, purpose="public", key=private_key_pem)
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    public_key = Key.new(version=5, purpose="public", key=public_key_pem)
    decoded = pyseto.decode(public_key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v5"
    assert decoded.purpose == "public"

v5.local
--------

Symmetric Authenticated Encryption with AES-256-CTR + HMAC-SHA384 (Encrypt-then-MAC). The algorithms are the
same as those of ``v3.local``, and the key MUST be exactly 32 bytes long as well.

.. code-block:: python

    from secrets import token_bytes

    import pyseto
    from pyseto import Key

    key = Key.new(version=5, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    decoded = pyseto.decode(key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v5"
    assert decoded.purpose == "local"

v4.public
---------

Asymmetric Authentication (Public-Key Signatures) with Ed25519 (EdDSA over Curve25519).


You can create an Ed25519 key pair by using openssl as follows:

.. code-block:: console

    $ openssl genpkey -algorithm ed25519 -out private_key.pem
    $ openssl pkey -in private_key.pem -pubout -out public_key.pem


Use the key pair to generate and consume `v4.public` PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    with open("./private_key.pem") as key_file:
        private_key = Key.new(4, "public", key_file.read())
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    with open("./public_key.pem") as key_file:
        public_key = Key.new(4, "public", key_file.read())
    decoded = pyseto.decode(public_key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v4"
    assert decoded.purpose == "public"


v4.local
--------

Authenticated Encryption with XChaCha20 + BLAKE2b-MAC (Encrypt-then-MAC).

A ``local`` key MUST be exactly 32 bytes long. Generate it with a cryptographically secure
random number generator such as ``secrets.token_bytes(32)``. Do not use a password or any
other human-chosen string as the key.

.. code-block:: python

    import pyseto
    from pyseto import Key
    from secrets import token_bytes

    key = Key.new(version=4, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    decoded = pyseto.decode(key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v4"
    assert decoded.purpose == "local"

v3.public
---------

Asymmetric Authentication (Public-Key Signatures) with ECDSA over NIST P-384,
with SHA-384, using RFC 6979 deterministic k-values.

You can create an ECDSA over NIST P-384 key pair by using openssl as follows:

.. code-block:: console

    $ openssl ecparam -genkey -name secp384r1 -noout -out private_key.pem
    $ openssl ec -in private_key.pem -pubout -out public_key.pem

Use the key pair to generate and consume v3.public PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    with open("./private_key.pem") as key_file:
        private_key = Key.new(3, "public", key_file.read())
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    with open("./public_key.pem") as key_file:
        public_key = Key.new(3, "public", key_file.read())
    decoded = pyseto.decode(public_key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v3"
    assert decoded.purpose == "public"

v3.local
--------

Symmetric Authenticated Encryption with AES-256-CTR + HMAC-SHA384 (Encrypt-then-MAC).

A ``local`` key MUST be exactly 32 bytes long. Generate it with a cryptographically secure
random number generator such as ``secrets.token_bytes(32)``. Do not use a password or any
other human-chosen string as the key.

.. code-block:: python

    import pyseto
    from pyseto import Key
    from secrets import token_bytes

    key = Key.new(version=3, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
        implicit_assertion=b"xyz",  # Optional
    )

    decoded = pyseto.decode(key, token, implicit_assertion=b"xyz")

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v3"
    assert decoded.purpose == "local"


v2.public
---------

Asymmetric Authentication (Public-Key Signatures) with Ed25519.


Create an Ed25519 key pair by using openssl as follows:

.. code-block:: console

    $ openssl genpkey -algorithm ed25519 -out private_key.pem
    $ openssl pkey -in private_key.pem -pubout -out public_key.pem


Use the key pair to generate and consume v2.public PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    with open("./private_key.pem") as key_file:
        private_key = Key.new(2, "public", key_file.read())
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
    )

    with open("./public_key.pem") as key_file:
        public_key = Key.new(2, "public", key_file.read())
    decoded = pyseto.decode(public_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v2"
    assert decoded.purpose == "public"


v2.local
--------

Symmetric Authenticated Encryption with XChaCha20-Poly1305 (192-bit nonce,
256-bit key and 128-bit authentication tag).

A ``local`` key MUST be exactly 32 bytes long. Generate it with a cryptographically secure
random number generator such as ``secrets.token_bytes(32)``. Do not use a password or any
other human-chosen string as the key.

.. code-block:: python

    import pyseto
    from pyseto import Key
    from secrets import token_bytes

    key = Key.new(version=2, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
    )

    decoded = pyseto.decode(key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v2"
    assert decoded.purpose == "local"


v1.public
---------

Asymmetric Authentication (Public-Key Signatures) with RSASSA-PSS 2048-bit key,
SHA384 hashing and MGF1+SHA384.


Create an RSA key pair by using openssl as follows:

.. code-block:: console

    $ openssl genrsa -out private_key.pem 2048
    $ openssl rsa -in private_key.pem -outform PEM -pubout -out public_key.pem


Use the key pair to generate and consume v1.public PASETO tokens as follows:

.. code-block:: python

    import pyseto
    from pyseto import Key

    with open("./private_key.pem") as key_file:
        private_key = Key.new(1, "public", key_file.read())
    token = pyseto.encode(
        private_key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
    )

    with open("./public_key.pem") as key_file:
        public_key = Key.new(1, "public", key_file.read())
    decoded = pyseto.decode(public_key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v1"
    assert decoded.purpose == "public"


v1.local
--------

Symmetric Authenticated Encryption with AES-256-CTR + HMAC-SHA384 (Encrypt-then-MAC).

A ``local`` key MUST be exactly 32 bytes long. Generate it with a cryptographically secure
random number generator such as ``secrets.token_bytes(32)``. Do not use a password or any
other human-chosen string as the key.

.. code-block:: python

    import pyseto
    from pyseto import Key
    from secrets import token_bytes

    key = Key.new(version=1, purpose="local", key=token_bytes(32))
    token = pyseto.encode(
        key,
        payload=b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}',
        footer=b"This is a footer",  # Optional
    )

    decoded = pyseto.decode(key, token)

    assert (
        decoded.payload
        == b'{"data": "this is a signed message", "exp": "2022-01-01T00:00:00+00:00"}'
    )
    assert decoded.footer == b"This is a footer"
    assert decoded.version == "v1"
    assert decoded.purpose == "local"

Using serializer/deserializer for payload and footer
----------------------------------------------------

By using `serializer` and `deserializer`, you can encode/decode a dict-typed payload and footer included in PASETO tokens into an arbitrary format.
The following example shows that the payload and the footer in a PASETO token are encoded/decoded as JSON formatted data.
When specifing dict-typed payload, exp parameter can be used to set the expiration time (seconds) of the token.

.. code-block:: python

    import json
    import pyseto
    from pyseto import Key

    private_key_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEILTL+0PfTOIQcn2VPkpxMwf6Gbt9n4UEFDjZ4RuUKjd0\n-----END PRIVATE KEY-----"
    public_key_pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI=\n-----END PUBLIC KEY-----"

    private_key = Key.new(version=4, purpose="public", key=private_key_pem)
    public_key = Key.new(version=4, purpose="public", key=public_key_pem)

    token = pyseto.encode(
        private_key,
        {"data": "this is a signed message"},
        footer={"kid": public_key.to_paserk_id()},
        serializer=json,
        exp=3600,
    )

    decoded = pyseto.decode(public_key, token, deserializer=json)
    assert decoded.payload["data"] == "this is a signed message"
    assert decoded.payload["exp"] == "2021-11-11T00:00:00+00:00"
    assert decoded.footer["kid"] == "k4.pid.yh4-bJYjOYAG6CWy0zsfPmpKylxS7uAWrxqVmBN2KAiJ"

Using Paseto class for handling registered claims
---------------------------------------------------

By using `Paseto` class, you can change the default value of `exp` (the expiration date ot tokens), whether to include an `iat` claim, and other settings.

Note that `pyseto.encode()` and `pyseto.decode()` are aliases to the `encode()` and `decode()` of the global "Paseto" class instance created with the default settings.


.. code-block:: python

    import json
    import pyseto
    from pyseto import Key, Paseto

    private_key_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEILTL+0PfTOIQcn2VPkpxMwf6Gbt9n4UEFDjZ4RuUKjd0\n-----END PRIVATE KEY-----"
    public_key_pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHrnbu7wEfAP9cGBOAHHwmH4Wsot1ciXBHwBBXQ4gsaI=\n-----END PUBLIC KEY-----"

    private_key = Key.new(version=4, purpose="public", key=private_key_pem)
    paseto = Paseto.new(
        exp=3600, include_iat=True
    )  # Default values are exp=0(not specified) and including_iat=False
    token = paseto.encode(
        private_key,
        {"data": "this is a signed message"},
        serializer=json,
    )
    public_key = Key.new(version=4, purpose="public", key=public_key_pem)
    decoded = pyseto.decode(public_key, token, deserializer=json)

    assert decoded.payload["data"] == "this is a signed message"
    assert decoded.payload["iat"] == "2021-11-11T00:00:00+00:00"
    assert decoded.payload["exp"] == "2021-11-11T01:00:00+00:00"

.. _`pyca/cryptography`: https://cryptography.io/
