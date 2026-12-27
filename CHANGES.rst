Changes
=======

Unreleased
----------

- **Breaking change:** Reject a key shorter than 32 bytes for ``v1.local``, ``v3.local`` and ``v4.local``. The PASETO specification requires a 32-byte key, but until now only ``v2.local`` was checked. ``Key.new()`` and ``Key.from_paserk()`` now raise ``ValueError`` for such a key. If you used a shorter or human-chosen key, generate a new 32-byte random key (e.g. ``secrets.token_bytes(32)``) and rotate to it. Reported by Abdelrhman Sleem.
- Deprecate a key longer than 32 bytes for ``v1.local``, ``v3.local`` and ``v4.local``. As an interim measure it is still accepted (up to 64 bytes for ``v4.local``, as before) and emits ``FutureWarning``; it will be rejected in a future release. Rotate to a 32-byte key.
- Use 32-byte random keys in the ``local`` examples of README and the docs.
- Add support for the post-quantum PASETO versions ``v5`` (``v5.local``, and ``v5.public`` with ML-DSA-87) and ``v6`` (``v6.local``, and ``v6.public`` with ML-DSA-44).
- Add support for all of the PASERK types for ``k5`` and ``k6``, including ``seal`` with ML-KEM-1024 (``k5``) and X-Wing (``k6``).
- Add ``pyseto.xwing``, an X-Wing implementation built on ML-KEM-768 and X25519 of pyca/cryptography.
- Add support for ``v5.public`` and ``v6.public`` to ``Key.from_asymmetric_key_params``.
- Parse ``v5``/``v6`` tokens and ``k5``/``k6`` PASERKs strictly, as their specifications require.
- Reject a malformed PASERK without a type in ``Key.from_paserk`` with ``ValueError`` instead of ``IndexError``.
- Raise the lower bound of cryptography to ``48.0.0``, the first release whose wheels provide ML-DSA and ML-KEM.
- Add the official test vectors for ``v5``, ``v6``, ``k5`` and ``k6``, and the X-Wing test vectors.

Version 1.10.0
--------------

Released 2026-07-19

- Enforce mandated key type for ``v1.public`` and ``v3.public``. `#735 <https://github.com/dajiaji/pyseto/pull/735>`__
- Harden PASERK key unwrapping: compare authentication tags in constant time and bound PBKDF2/Argon2 cost parameters for ``local-pw``/``secret-pw``. `#734 <https://github.com/dajiaji/pyseto/pull/734>`__
- Add PASERK ``seal`` support for ``v1`` (RSA-KEM) and ``v3`` (ECDH over P-384). `#733 <https://github.com/dajiaji/pyseto/pull/733>`__
- Update PASERK ``seal`` test vectors to the latest official ones and cover the ``expect-fail`` cases. `#733 <https://github.com/dajiaji/pyseto/pull/733>`__
- Update GitHub Actions.
    - Bump zizmorcore/zizmor-action to 0.6.0. `#732 <https://github.com/dajiaji/pyseto/pull/732>`__

Version 1.9.4
-------------

Released 2026-07-16

- Run ruff from the dev dependency group instead of a separate pre-commit pin. `#726 <https://github.com/dajiaji/pyseto/pull/726>`__
- Add CI check that uv.lock and requirements.txt stay in sync. `#725 <https://github.com/dajiaji/pyseto/pull/725>`__
- Move dependency workflow from Taskfile to native uv config. `#723 <https://github.com/dajiaji/pyseto/pull/723>`__
- Update dependencies.
    - Bump cryptography to 49.0.0. `#724 <https://github.com/dajiaji/pyseto/pull/724>`__
- Update dev dependencies.
    - Bump ruff to 0.15.21. `#712 <https://github.com/dajiaji/pyseto/pull/712>`__
    - Bump pytest to 9.1.1. `#719 <https://github.com/dajiaji/pyseto/pull/719>`__
    - Bump snowballstemmer to 3.1.1. `#703 <https://github.com/dajiaji/pyseto/pull/703>`__
    - Bump idna to 3.18. `#702 <https://github.com/dajiaji/pyseto/pull/702>`__
    - Bump python-discovery to 1.4.0. `#695 <https://github.com/dajiaji/pyseto/pull/695>`__
    - Bump coverage to 7.14.1. `#694 <https://github.com/dajiaji/pyseto/pull/694>`__
    - Bump python-discovery to 1.3.1. `#684 <https://github.com/dajiaji/pyseto/pull/684>`__
    - Bump idna to 3.15. `#683 <https://github.com/dajiaji/pyseto/pull/683>`__
- Update GitHub Actions.
    - Bump actions/checkout to 7.0.0. `#721 <https://github.com/dajiaji/pyseto/pull/721>`__
    - Bump codecov/codecov-action to 7.0.0. `#722 <https://github.com/dajiaji/pyseto/pull/722>`__
    - Bump the github-actions-minor-patch group with 6 updates. `#710 <https://github.com/dajiaji/pyseto/pull/710>`__

Version 1.9.3
-------------

Released 2026-05-15

- Relax cryptography upper bound to ``<52``. `#681 <https://github.com/dajiaji/pyseto/pull/681>`__
- Update dependencies.
    - Bump cryptography to 48.0.0. `#674 <https://github.com/dajiaji/pyseto/pull/674>`__
- Update dev dependencies.
    - Bump requests to 2.34.0. `#680 <https://github.com/dajiaji/pyseto/pull/680>`__
    - Bump coverage to 7.14.0. `#678 <https://github.com/dajiaji/pyseto/pull/678>`__
    - Bump idna to 3.14. `#677 <https://github.com/dajiaji/pyseto/pull/677>`__
    - Bump urllib3 to 2.7.0. `#675 <https://github.com/dajiaji/pyseto/pull/675>`__
    - Bump virtualenv to 21.3.2. `#673 <https://github.com/dajiaji/pyseto/pull/673>`__
    - Bump wcwidth to 0.7.0. `#672 <https://github.com/dajiaji/pyseto/pull/672>`__
    - Bump virtualenv to 21.3.0. `#670 <https://github.com/dajiaji/pyseto/pull/670>`__
- Update GitHub Actions.
    - Bump github/codeql-action to 4.35.4. `#676 <https://github.com/dajiaji/pyseto/pull/676>`__
    - Bump github/codeql-action to 4.35.3. `#671 <https://github.com/dajiaji/pyseto/pull/671>`__

Version 1.9.2
-------------

Released 2026-04-29

- Refactor registered claims helpers. `#642 <https://github.com/dajiaji/pyseto/pull/642>`__
- Add ``dict[str, Any]`` type to ``footer`` argument in encode wrapper. `#611 <https://github.com/dajiaji/pyseto/pull/611>`__
- Update changelog references from commit hashes to pull request numbers. `#566 <https://github.com/dajiaji/pyseto/pull/566>`__
- Update dependencies.
    - Bump cryptography to 47.0.0. `#665 <https://github.com/dajiaji/pyseto/pull/665>`__
- Update dev dependencies.
    - Bump ruff to 0.15.12. `#666 <https://github.com/dajiaji/pyseto/pull/666>`__
    - Bump pre-commit to 4.6.0. `#661 <https://github.com/dajiaji/pyseto/pull/661>`__
    - Bump pytest to 9.0.3. `#645 <https://github.com/dajiaji/pyseto/pull/645>`__
    - Bump pytest-cov to 7.1.0. `#622 <https://github.com/dajiaji/pyseto/pull/622>`__
    - Bump pip-licenses to 5.5.5. `#637 <https://github.com/dajiaji/pyseto/pull/637>`__
    - Bump sphinx-rtd-theme to 3.1.0. `#578 <https://github.com/dajiaji/pyseto/pull/578>`__

Version 1.9.1
-------------

Released 2025-12-29

- Refactor CI/CD workflows.
    - Split CD workflow into build and deploy jobs. `#562 <https://github.com/dajiaji/pyseto/pull/562>`__
    - Simplify requirements.txt generation and remove unnecessary steps. `#561 <https://github.com/dajiaji/pyseto/pull/561>`__
    - Pin actions/download-artifact to v7.0.0. `#563 <https://github.com/dajiaji/pyseto/pull/563>`__
    - Grant required permissions for zizmor code scanning. `#558 <https://github.com/dajiaji/pyseto/pull/558>`__
    - Add push trigger to security workflow. `#549 <https://github.com/dajiaji/pyseto/pull/549>`__
    - Remove paths filter from workflow. `#552 <https://github.com/dajiaji/pyseto/pull/552>`__
- Security improvements.
    - Introduce zizmor-action for workflow security. `#551 <https://github.com/dajiaji/pyseto/pull/551>`__
    - Introduce pip-license. `#551 <https://github.com/dajiaji/pyseto/pull/551>`__
    - Add requirements.txt for snyk integration. `#554 <https://github.com/dajiaji/pyseto/pull/554>`__
- Documentation improvements.
    - Add security section to README. `#555 <https://github.com/dajiaji/pyseto/pull/555>`__
    - Fix snyk badge link URL. `#557 <https://github.com/dajiaji/pyseto/pull/557>`__
    - Fix GitHub CI badge markdown syntax. `#556 <https://github.com/dajiaji/pyseto/pull/556>`__
- Taskfile improvements.
    - Simplify uv:dev task by using uv sync directly. `#564 <https://github.com/dajiaji/pyseto/pull/564>`__
    - Use correct uv export format for requirements.txt. `#559 <https://github.com/dajiaji/pyseto/pull/559>`__
    - Refine Taskfile.yml. `#550 <https://github.com/dajiaji/pyseto/pull/550>`__

Version 1.9.0
-------------

Released 2025-12-24

- Migrate from poetry to uv. `#522 <https://github.com/dajiaji/pyseto/pull/522>`__
- Drop support for Python 3.9. `#520 <https://github.com/dajiaji/pyseto/pull/520>`__
- Add support for Python 3.14. `#533 <https://github.com/dajiaji/pyseto/pull/533>`__
- Replace black/flake8/isort with ruff. `#523 <https://github.com/dajiaji/pyseto/pull/523>`__
- Remove tox. `#525 <https://github.com/dajiaji/pyseto/pull/525>`__
- Split security scans into separate workflow. `#544 <https://github.com/dajiaji/pyseto/pull/544>`__
- Introduce trivy for security scanning. `#532 <https://github.com/dajiaji/pyseto/pull/532>`__
- Introduce pip-audit for dependency scanning. `#543 <https://github.com/dajiaji/pyseto/pull/543>`__
- Integrate mypy setting to pyproject.toml. `#534 <https://github.com/dajiaji/pyseto/pull/534>`__
- Enhance mypy setting. `#540 <https://github.com/dajiaji/pyseto/pull/540>`__
- Add detect-private-key to pre-commit hooks. `#547 <https://github.com/dajiaji/pyseto/pull/547>`__
- Introduce Bandit/S rules for ruff. `#538 <https://github.com/dajiaji/pyseto/pull/538>`__
- Introduce actionlint for workflow linting. `#537 <https://github.com/dajiaji/pyseto/pull/537>`__
- Introduce pypa/gh-action-pypi-publish. `#526 <https://github.com/dajiaji/pyseto/pull/526>`__
- Introduce zizmor for workflow security. `#524 <https://github.com/dajiaji/pyseto/pull/524>`__
- Introduce aikido-safe-chain to CI. `#546 <https://github.com/dajiaji/pyseto/pull/546>`__
- Introduce cooldown. `#527 <https://github.com/dajiaji/pyseto/pull/527>`__
- Add pre-commit to dependabot. `#542 <https://github.com/dajiaji/pyseto/pull/542>`__
- Introduce --no-build option. `#545 <https://github.com/dajiaji/pyseto/pull/545>`__
- Remove redundant checking tools. `#531 <https://github.com/dajiaji/pyseto/pull/531>`__
- Fix workflow security alert. `#528 <https://github.com/dajiaji/pyseto/pull/528>`__
- Fix readthedocs config to use uv. `#535 <https://github.com/dajiaji/pyseto/pull/535>`__
- Update dependencies.
    - Bump cryptography to 46.0.3. `#514 <https://github.com/dajiaji/pyseto/pull/514>`__
    - Bump urllib3 to 2.6.0. `#517 <https://github.com/dajiaji/pyseto/pull/517>`__
- Update dev dependencies.
    - Bump ruff-pre-commit to v0.14.10. `#541 <https://github.com/dajiaji/pyseto/pull/541>`__
    - Bump pytest-cov to 7.0.0. `#503 <https://github.com/dajiaji/pyseto/pull/503>`__

Version 1.8.5
-------------

Released 2025-09-17

- Update dependencies.
    - Bump cryptography to 46.0.2. `#506 <https://github.com/dajiaji/pyseto/pull/506>`__
    - Bump argon2-cffi to 25.1.0. `#473 <https://github.com/dajiaji/pyseto/pull/473>`__
- Update dev dependencies.
    - Bump pytest-cov to 7.0.0. `#503 <https://github.com/dajiaji/pyseto/pull/503>`__
    - Bump blacken-docs to 1.20.0. `#502 <https://github.com/dajiaji/pyseto/pull/502>`__
    - Bump tox to 4.30.2. `#500 <https://github.com/dajiaji/pyseto/pull/500>`__
    - Bump pytest to 8.4.2. `#499 <https://github.com/dajiaji/pyseto/pull/499>`__
    - Bump pre-commit-hooks to 6.0.0. `#494 <https://github.com/dajiaji/pyseto/pull/494>`__
    - Bump pre-commit to 4.3.0. `#493 <https://github.com/dajiaji/pyseto/pull/493>`__
    - Bump freezegun to 1.5.5. `#492 <https://github.com/dajiaji/pyseto/pull/492>`__
    - Bump mirrors-mypy to 1.15.0. `#485 <https://github.com/dajiaji/pyseto/pull/485>`__
    - Bump urllib3 to 2.5.0. `#480 <https://github.com/dajiaji/pyseto/pull/480>`__
    - Bump requests to 2.32.4. `#475 <https://github.com/dajiaji/pyseto/pull/475>`__
    - Bump zipp to 3.22.0. `#474 <https://github.com/dajiaji/pyseto/pull/474>`__

Version 1.8.4
-------------

Released 2025-05-20

- Refine pyproject.toml to use poetry group. `#455 <https://github.com/dajiaji/pyseto/pull/455>`__
- Update dependencies.
    - Bump pycryptodomex to 3.23.0. `#468 <https://github.com/dajiaji/pyseto/pull/468>`__
    - Bump cryptography to 45.0.2. `#467 <https://github.com/dajiaji/pyseto/pull/467>`__
- Update dev dependencies.
    - Bump tox to 4.26.0. `#465 <https://github.com/dajiaji/pyseto/pull/465>`__
    - Bump pytest-cov to 6.1.1. `#463 <https://github.com/dajiaji/pyseto/pull/463>`__
    - Bump flake8 to 7.2.0. `#461 <https://github.com/dajiaji/pyseto/pull/461>`__
    - Bump pre-commit to 4.2.0. `#458 <https://github.com/dajiaji/pyseto/pull/458>`__
    - Bump jinja2 to 3.1.6. `#456 <https://github.com/dajiaji/pyseto/pull/456>`__
    - Bump isort to 6.0.1. `#451 <https://github.com/dajiaji/pyseto/pull/451>`__

Version 1.8.3
-------------

Released 2025-03-02

- Update dependencies.
    - Bump cryptography to 44.0.2. `#448 <https://github.com/dajiaji/pyseto/pull/448>`__
- Update dev dependencies.
    - Bump certifi to 2025.01.31. `#448 <https://github.com/dajiaji/pyseto/pull/448>`__
    - Bump flake8 to 7.1.2. `#447 <https://github.com/dajiaji/pyseto/pull/447>`__
    - Bump black to 25.1.0. `#445 <https://github.com/dajiaji/pyseto/pull/445>`__
    - Bump isort to 6.0.0. `#445 <https://github.com/dajiaji/pyseto/pull/445>`__
    - Bump mirrors-mypy to 1.15.0. `#445 <https://github.com/dajiaji/pyseto/pull/445>`__
    - Bump tox to 4.24.1. `#444 <https://github.com/dajiaji/pyseto/pull/444>`__
    - Bump pre-commit to 4.1.0. `#443 <https://github.com/dajiaji/pyseto/pull/443>`__

Version 1.8.2
-------------

Released 2025-01-11

- Fix readthedoc deploy error. `#440 <https://github.com/dajiaji/pyseto/pull/440>`__
- Update dev dependencies.
    - Bump mirrors-mypy to 1.14.1. `#441 <https://github.com/dajiaji/pyseto/pull/441>`__
    - Bump certifi to 2024.12.14. `#439 <https://github.com/dajiaji/pyseto/pull/439>`__
    - Bump jinja2 to 3.1.5. `#439 <https://github.com/dajiaji/pyseto/pull/439>`__
    - Bump urllib3 to 2.3.0. `#439 <https://github.com/dajiaji/pyseto/pull/439>`__
    - Bump zipp to 3.21.0. `#439 <https://github.com/dajiaji/pyseto/pull/439>`__
    - Bump pytest to 8.3.4. `#437 <https://github.com/dajiaji/pyseto/pull/437>`__

Version 1.8.1
-------------

Released 2024-11-29

- Update dependencies.
    - Bump cryptography to 44.0.0. `#433 <https://github.com/dajiaji/pyseto/pull/433>`__

Version 1.8.0
-------------

Released 2024-11-16

- Add Support Python 3.13. `#430 <https://github.com/dajiaji/pyseto/pull/430>`__
- Drop Support for Python 3.8. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
- Fix link on README. `#407 <https://github.com/dajiaji/pyseto/pull/407>`__
- Rename CI/CD files. `#404 <https://github.com/dajiaji/pyseto/pull/404>`__
- Fix error on populating codecov token. `#402 <https://github.com/dajiaji/pyseto/pull/402>`__
- Update dependencies.
    - Bump cryptography to 43.0.3. `#423 <https://github.com/dajiaji/pyseto/pull/423>`__
    - Bump pycryptodomex to 3.21.0. `#416 <https://github.com/dajiaji/pyseto/pull/416>`__
- Update dev dependencies.
    - Bump sphinx-rtd-theme to 3.0.2. `#429 <https://github.com/dajiaji/pyseto/pull/429>`__
    - Bump pytest-cov to 6.0.0. `#428 <https://github.com/dajiaji/pyseto/pull/428>`__
    - Bump blacken-docs to 1.19.1. `#427 <https://github.com/dajiaji/pyseto/pull/427>`__
    - Bump mirrors-mypy to 1.13.0. `#427 <https://github.com/dajiaji/pyseto/pull/427>`__
    - Bump idna to 3.10. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
    - Bump urllib3 to 2.2.3. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
    - Bump certifi to 2024.8.30. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
    - Bump requests to 2.32.3. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
    - Bump zipp to 3.20.2. `#426 <https://github.com/dajiaji/pyseto/pull/426>`__
    - Bump tox to 4.23.2. `#425 <https://github.com/dajiaji/pyseto/pull/425>`__
    - Bump black to 24.4.2. `#419 <https://github.com/dajiaji/pyseto/pull/419>`__
    - Bump flake8 to 7.1.0. `#419 <https://github.com/dajiaji/pyseto/pull/419>`__
    - Bump pre-commit-hooks to 5.0.0. `#419 <https://github.com/dajiaji/pyseto/pull/419>`__
    - Bump pytest to 8.3.3. `#412 <https://github.com/dajiaji/pyseto/pull/412>`__

Version 1.7.9
-------------

Released 2024-08-03

- Add Python 3.12 to CI. `#361 <https://github.com/dajiaji/pyseto/pull/361>`__
- Update dependencies.
    - Bump cryptography to 43.0.0. `#397 <https://github.com/dajiaji/pyseto/pull/397>`__
- Update dev dependencies.
    - Bump codecov/codecov-action to v4. `#398 <https://github.com/dajiaji/pyseto/pull/398>`__
    - Bump setuptools to 70.0.0. `#396 <https://github.com/dajiaji/pyseto/pull/396>`__
    - Bump zipp to 3.19.1. `#395 <https://github.com/dajiaji/pyseto/pull/395>`__
    - Bump certifi to 2024.7.4. `#394 <https://github.com/dajiaji/pyseto/pull/394>`__
    - Bump tox to 4.16.0. `#393 <https://github.com/dajiaji/pyseto/pull/393>`__
    - Bump blacken-docs to 1.18.0. `#392 <https://github.com/dajiaji/pyseto/pull/392>`__
    - Bump pre-commit/mirrors-mypy to 1.11.0. `#392 <https://github.com/dajiaji/pyseto/pull/392>`__
    - Bump pytest to 8.2.2. `#390 <https://github.com/dajiaji/pyseto/pull/390>`__
    - Bump urllib3 to 2.2.2. `#389 <https://github.com/dajiaji/pyseto/pull/389>`__
    - Bump requests to 2.32.0. `#387 <https://github.com/dajiaji/pyseto/pull/387>`__
    - Bump freezegun to 1.5.1. `#386 <https://github.com/dajiaji/pyseto/pull/386>`__
    - Bump jinja2 to 3.1.4. `#385 <https://github.com/dajiaji/pyseto/pull/385>`__
    - Bump idna to 3.7. `#382 <https://github.com/dajiaji/pyseto/pull/382>`__
    - Bump sphinx-autodoc-typehints to 2.0.1. `#381 <https://github.com/dajiaji/pyseto/pull/381>`__
    - Bump pre-commit/black to 24.4.2. `#380 <https://github.com/dajiaji/pyseto/pull/380>`__
    - Bump pre-commit/flake8 to 7.1.0. `#380 <https://github.com/dajiaji/pyseto/pull/380>`__
    - Bump pre-commit/mirrors-mypy to 1.10.0. `#380 <https://github.com/dajiaji/pyseto/pull/380>`__
    - Bump pre-commit/pre-commit-hooks to 4.6.0. `#380 <https://github.com/dajiaji/pyseto/pull/380>`__
    - Bump pytest-cov to 5.0.0. `#379 <https://github.com/dajiaji/pyseto/pull/279>`__

Version 1.7.8
-------------

Released 2024-01-27

- Update dependencies.
    - Bump cryptography to 42.0.1. `#358 <https://github.com/dajiaji/pyseto/pull/358>`__
    - Bump jinja2 to 3.1.3. `#354 <https://github.com/dajiaji/pyseto/pull/354>`__
    - Bump pycryptodomex to 3.20.0. `#353 <https://github.com/dajiaji/pyseto/pull/353>`__
- Update dev dependencies.
    - Bump sphinx-autodoc-typehints to 1.25.3. `#342 <https://github.com/dajiaji/pyseto/pull/342>`__
    - Bump tox to 4.12.1. `#356 <https://github.com/dajiaji/pyseto/pull/356>`__
    - Bump pytest to 7.4.4. `#352 <https://github.com/dajiaji/pyseto/pull/352>`__
    - Bump pre-commit/black to 23.12.1. `#350 <https://github.com/dajiaji/pyseto/pull/350>`__
    - Bump pre-commit/mirrors-mypy to 1.8.0. `#350 <https://github.com/dajiaji/pyseto/pull/350>`__
    - Bump pre-commit/flake8 to 7.0.0. `#350 <https://github.com/dajiaji/pyseto/pull/350>`__
    - Bump freezegun to 1.4.0. `#349 <https://github.com/dajiaji/pyseto/pull/349>`__
    - Bump pre-commit/isort to 5.13.2. `#348 <https://github.com/dajiaji/pyseto/pull/348>`__
    - Bump sphinx-rtd-theme to 2.0.0. `#341 <https://github.com/dajiaji/pyseto/pull/341>`__

Version 1.7.7
-------------

Released 2023-11-25

- Add py312 to tox.ini. `#337 <https://github.com/dajiaji/pyseto/pull/337>`__
- Fix .readthedocs.yml. `#336 <https://github.com/dajiaji/pyseto/pull/336>`__

Version 1.7.6
-------------

Released 2023-11-22

- Loosen the range of pyca/cryptography version. `#334 <https://github.com/dajiaji/pyseto/pull/334>`__
- Bump actions/checkout to v4. `#333 <https://github.com/dajiaji/pyseto/pull/333>`__
- Bump actions/setup-python to v4. `#333 <https://github.com/dajiaji/pyseto/pull/333>`__
- Update dependencies.
    - Bump cryptography to 41.0.5. `#326 <https://github.com/dajiaji/pyseto/pull/326>`__
    - Bump urllib3 to 2.0.7. `#323 <https://github.com/dajiaji/pyseto/pull/323>`__
- Update dev dependencies.
    - Bump pre-commit/black to 23.11.0. `#331 <https://github.com/dajiaji/pyseto/pull/331>`__
    - Bump pre-commit/mirrors-mypy to 1.7.0. `#331 <https://github.com/dajiaji/pyseto/pull/331>`__
    - Bump sphinx-autodoc-typehints to 1.25.2. `#330 <https://github.com/dajiaji/pyseto/pull/330>`__
    - Bump pytest to 7.4.3. `#325 <https://github.com/dajiaji/pyseto/pull/325>`__
    - Bump pre-commit to 3.5.0. `#321 <https://github.com/dajiaji/pyseto/pull/321>`__
    - Bump pre-commit/pre-commit-hooks to 4.5.0. `#320 <https://github.com/dajiaji/pyseto/pull/320>`__

Version 1.7.5
-------------

Released 2023-10-08

- Replace passlib with argon2-cffi. `#315 <https://github.com/dajiaji/pyseto/pull/315>`__
- Update dependencies.
    - Bump iso8601 to 2.1.0. `#317 <https://github.com/dajiaji/pyseto/pull/317>`__
    - Bump urllib3 to 2.0.6. `#316 <https://github.com/dajiaji/pyseto/pull/316>`__
    - Bump cryptography to 41.0.4. `#313 <https://github.com/dajiaji/pyseto/pull/313>`__
    - Bump pycryptodomex to 3.19.0. `#312 <https://github.com/dajiaji/pyseto/pull/312>`__
- Update dev dependencies.
    - Bump pre-commit/black to 23.9.1. `#290 <https://github.com/dajiaji/pyseto/pull/290>`__

Version 1.7.4
-------------

Released 2023-09-09

- Update dependencies.
    - Bump cryptography to 41.0.3. `#293 <https://github.com/dajiaji/pyseto/pull/293>`__
- Update dev dependencies.
    - Bump tox to 4.11.2. `#309 <https://github.com/dajiaji/pyseto/pull/309>`__
    - Bump pytest to 7.4.2. `#308 <https://github.com/dajiaji/pyseto/pull/308>`__
    - Bump pre-commit to 3.4.0. `#306 <https://github.com/dajiaji/pyseto/pull/306>`__
    - Bump sphinx-autodoc-typehints to 1.24.0. `#303 <https://github.com/dajiaji/pyseto/pull/303>`__
    - Bump sphinx to 7.1.2. `#302 <https://github.com/dajiaji/pyseto/pull/302>`__
    - Bump certifi to 2023.7.22. `#301 <https://github.com/dajiaji/pyseto/pull/301>`__
    - Bump sphinx-rtd-theme to 1.3.0. `#299 <https://github.com/dajiaji/pyseto/pull/299>`__
    - Bump pre-commit/black-docs to 1.16.0. `#298 <https://github.com/dajiaji/pyseto/pull/298>`__
    - Bump pre-commit/mirrors-mypy to 1.5.1. `#298 <https://github.com/dajiaji/pyseto/pull/298>`__
    - Bump pre-commit/flake8 to 6.1.0. `#292 <https://github.com/dajiaji/pyseto/pull/292>`__
    - Bump pre-commit/black to 23.7.0. `#290 <https://github.com/dajiaji/pyseto/pull/290>`__

Version 1.7.3
-------------

Released 2023-07-03

- Drop support for Python 3.7. `#285 <https://github.com/dajiaji/pyseto/pull/285>`__
- Update dependencies.
    - Bump cryptography to 41.0.1. `#286 <https://github.com/dajiaji/pyseto/pull/286>`__
    - Bump iso8601 to 2.0.0. `#277 <https://github.com/dajiaji/pyseto/pull/277>`__
    - Bump pycryptodomex to 3.18.0. `#268 <https://github.com/dajiaji/pyseto/pull/268>`__
- Update dev dependencies.
    - Bump pre-commit/mirrors-mypy to 1.4.1. `#282 <https://github.com/dajiaji/pyseto/pull/282>`__
    - Bump pytest to 7.4.0. `#281 <https://github.com/dajiaji/pyseto/pull/281>`__
    - Bump tox to 4.6.3. `#280 <https://github.com/dajiaji/pyseto/pull/280>`__
    - Bump pre-commit/black-docs to 1.14.0. `#279 <https://github.com/dajiaji/pyseto/pull/279>`__
    - Bump sphinx-rtd-theme to 1.2.2. `#276 <https://github.com/dajiaji/pyseto/pull/276>`__
    - Bump pytest-cov to 4.1.0. `#272 <https://github.com/dajiaji/pyseto/pull/272>`__

Version 1.7.2
-------------

Released 2023-04-23

- Update SECURITY.md. `#245 <https://github.com/dajiaji/pyseto/pull/245>`__
- Add SECURITY.md. `#244 <https://github.com/dajiaji/pyseto/pull/244>`__
- Fix CHANGES. `#233 <https://github.com/dajiaji/pyseto/pull/233>`__
- Update dependencies.
    - Bump cryptography to 40.0.2. `#262 <https://github.com/dajiaji/pyseto/pull/262>`__
- Update dev dependencies.
    - Bump pytest to 7.3.1. `#263 <https://github.com/dajiaji/pyseto/pull/263>`__
    - Bump tox to 4.4.12. `#261 <https://github.com/dajiaji/pyseto/pull/261>`__
    - Bump pre-commit/mirrors-mypy to 1.2.0. `#260 <https://github.com/dajiaji/pyseto/pull/260>`__
    - Bump pre-commit/black to 23.3.0. `#256 <https://github.com/dajiaji/pyseto/pull/256>`__
    - Bump sphinx-rtd-theme to 1.2.0. `#243 <https://github.com/dajiaji/pyseto/pull/243>`__
    - Bump pre-commit/black to 23.1.0. `#240 <https://github.com/dajiaji/pyseto/pull/240>`__
    - Bump pre-commit/isort to 5.12.0. `#237 <https://github.com/dajiaji/pyseto/pull/237>`__

Version 1.7.1
-------------

Released 2023-01-21

- Use allowlist_externals on tox. `#208 <https://github.com/dajiaji/pyseto/pull/208>`__

- Update dependencies.
    - Bump cryptography to 39.0.0. `#212 <https://github.com/dajiaji/pyseto/pull/212>`__
- Update dev dependencies.
    - Bump tox to 4.3.5. `#230 <https://github.com/dajiaji/pyseto/pull/230>`__
    - Bump pre-commit/black-docs to 1.13.0. `#227 <https://github.com/dajiaji/pyseto/pull/227>`__
    - Bump pre-commit/isort to 5.11.4. `#227 <https://github.com/dajiaji/pyseto/pull/227>`__
    - Bump sphinx-autodoc-typehints to 1.21.0. `#226 <https://github.com/dajiaji/pyseto/pull/226>`__
    - Bump pytest to 7.2.1. `#225 <https://github.com/dajiaji/pyseto/pull/225>`__
    - Bump pre-commit to 2.20.0. `#200 <https://github.com/dajiaji/pyseto/pull/200>`__

Version 1.7.0
-------------

Released 2022-12-17

- Drop support for Python 3.6. `#196 <https://github.com/dajiaji/pyseto/pull/196>`__
- Add CI for Python 11. `#191 <https://github.com/dajiaji/pyseto/pull/191>`__
- Fix typo on PASETO usage document. `#183 <https://github.com/dajiaji/pyseto/pull/183>`__

- Update dependencies.
    - Bump pycryptodomex to 3.16.0. `#195 <https://github.com/dajiaji/pyseto/pull/195>`__
    - Bump cryptography to 38.0.4. `#195 <https://github.com/dajiaji/pyseto/pull/195>`__
- Update dev dependencies.
    - Bump pytest to 7.2.0. `#195 <https://github.com/dajiaji/pyseto/pull/195>`__
    - Bump pre-commit/isort to 5.11.1. `#193 <https://github.com/dajiaji/pyseto/pull/193>`__
    - Bump pre-commit/black to 22.12.0. `#193 <https://github.com/dajiaji/pyseto/pull/193>`__
    - Bump pre-commit/pre-commit-hooks to 4.4.0. `#190 <https://github.com/dajiaji/pyseto/pull/190>`__
    - Bump pre-commit/flake8 to 6.0.0. `#190 <https://github.com/dajiaji/pyseto/pull/190>`__
    - Bump pre-commit/mirrors-mypy to 0.991. `#187 <https://github.com/dajiaji/pyseto/pull/187>`__
    - Bump tox to 3.27.1. `#185 <https://github.com/dajiaji/pyseto/pull/185>`__
    - Bump sphinx-rtd-theme to 1.1.1. `#184 <https://github.com/dajiaji/pyseto/pull/184>`__

Version 1.6.12
--------------

Released 2022-11-03

- Update dependencies.
    - Bump cryptography to 38.0.3. `#180 <https://github.com/dajiaji/pyseto/pull/180>`__
- Update dev dependencies.
    - Bump sphinx-rtd-theme to 1.1.0. `#179 <https://github.com/dajiaji/pyseto/pull/179>`__
    - Bump tox to 3.27.0. `#178 <https://github.com/dajiaji/pyseto/pull/178>`__
    - Bump sphinx to 5.3.0. `#177 <https://github.com/dajiaji/pyseto/pull/177>`__
    - Bump pre-commit/mirrors-mypy to 0.982. `#176 <https://github.com/dajiaji/pyseto/pull/176>`__
    - Bump pre-commit/black to 22.10.0. `#176 <https://github.com/dajiaji/pyseto/pull/176>`__

Version 1.6.11
--------------

Released 2022-10-08

- Update dependencies.
    - Bump iso8601 to 1.1.0. `#171 <https://github.com/dajiaji/pyseto/pull/171>`__
    - Bump cryptography to 38.0.1. `#167 <https://github.com/dajiaji/pyseto/pull/167>`__
- Update dev dependencies.
    - Bump pre-commit/mirrors-mypy to 0.981. `#174 <https://github.com/dajiaji/pyseto/pull/174>`__
    - Bump sphinx to 5.2.3. `#173 <https://github.com/dajiaji/pyseto/pull/173>`__
    - Bump pytest-cov to 4.0.0. `#172 <https://github.com/dajiaji/pyseto/pull/172>`__
    - Bump tox to 3.26.0. `#168 <https://github.com/dajiaji/pyseto/pull/168>`__
    - Bump pre-commit/black to 22.8.0. `#166 <https://github.com/dajiaji/pyseto/pull/166>`__
    - Bump freezegun to 1.2.2. `#165 <https://github.com/dajiaji/pyseto/pull/165>`__

Version 1.6.10
--------------

Released 2022-08-10

- Update dependencies.
    - Bump cryptography to 37.0.4. `#157 <https://github.com/dajiaji/pyseto/pull/157>`__
    - Bump pycryptodomex to 3.15.0. `#153 <https://github.com/dajiaji/pyseto/pull/153>`__
- Update dev dependencies.
    - Bump pre-commit/flake8 to 5.0.4. `#162 <https://github.com/dajiaji/pyseto/pull/162>`__
    - Bump sphinx to 5.1.1. `#160 <https://github.com/dajiaji/pyseto/pull/160>`__
    - Bump pre-commit/mirrors-mypy to 0.971. `#159 <https://github.com/dajiaji/pyseto/pull/159>`__
    - Bump pre-commit/black to 22.6.0. `#156 <https://github.com/dajiaji/pyseto/pull/156>`__
    - Bump tox to 3.25.1. `#155 <https://github.com/dajiaji/pyseto/pull/155>`__
- Drop support for Python3.6. `#154 <https://github.com/dajiaji/pyseto/pull/154>`__

Version 1.6.9
-------------

Released 2022-06-18

- Update dependencies.
    - Bump cryptography to 37.0.2. `#146 <https://github.com/dajiaji/pyseto/pull/146>`__
- Update dev dependencies.
    - Bump sphinx to 5.0.2. `#151 <https://github.com/dajiaji/pyseto/pull/151>`__
    - Bump pre-commit/mirrors-mypy to 0.961. `#150 <https://github.com/dajiaji/pyseto/pull/150>`__
    - Bump pre-commit/pre-commit-hooks to 4.3.0. `#150 <https://github.com/dajiaji/pyseto/pull/150>`__

Version 1.6.8
-------------

Released 2022-05-01

- Compare MACs in constant time. `#143 <https://github.com/dajiaji/pyseto/pull/143>`__
- Refine pyproject to add tool.poetry.extras. `#138 <https://github.com/dajiaji/pyseto/pull/138>`__
- Update dependencies.
    - Bump cryptography to 37.0.1. `#142 <https://github.com/dajiaji/pyseto/pull/142>`__
- Update dev dependencies.
    - Bump pre-commit/pre-commit-hooks from 4.1.0 to 4.2.0. `#140 <https://github.com/dajiaji/pyseto/pull/140>`__
    - Bump tox from 3.24.5 to 3.25.0. `#139 <https://github.com/dajiaji/pyseto/pull/139>`__

Version 1.6.7
-------------

Released 2022-04-03

- Update dependencies.
    - Bump cryptography from 36.0.1 to 36.0.2. `#132 <https://github.com/dajiaji/pyseto/pull/132>`__
- Update dependencies.
    - Bump sphinx from 4.4.0 to 4.5.0. `#135 <https://github.com/dajiaji/pyseto/pull/135>`__
    - Bump freezegun from 1.1.0 to 1.2.1. `#133 <https://github.com/dajiaji/pyseto/pull/133>`__
    - Bump pre-commit/mirrors-mypy from 0.931 to 0.940. `#131 <https://github.com/dajiaji/pyseto/pull/131>`__

Version 1.6.6
-------------

Released 2022-03-01

- Fix bug on to_peer_paserk_id for v1/2 local key. `#128 <https://github.com/dajiaji/pyseto/pull/128>`__
- Add support for to_peer_paserk_id on v1/v3. `#128 <https://github.com/dajiaji/pyseto/pull/128>`__

Version 1.6.5
-------------

Released 2022-01-20

- Avoid re-encoding/decoding output from serializer. `#118 <https://github.com/dajiaji/pyseto/pull/118>`__

Version 1.6.4
-------------

Released 2022-01-14

- Fix bug on deserializing payload in local paseto. `#114 <https://github.com/dajiaji/pyseto/pull/114>`__

Version 1.6.3
-------------

Released 2022-01-03

- Add optional flag to docs dependencies. `#109 <https://github.com/dajiaji/pyseto/pull/109>`__
- Remove tool.poetry.extra from pyproject.toml. `#109 <https://github.com/dajiaji/pyseto/pull/109>`__
- Add pre-commit hooks for checking json, toml and yaml files. `#108 <https://github.com/dajiaji/pyseto/pull/108>`__

Version 1.6.2
-------------

Released 2022-01-02

- Introduce freezegun for test. `#106 <https://github.com/dajiaji/pyseto/pull/106>`__
- Add 2022 to copyright and license. `#105 <https://github.com/dajiaji/pyseto/pull/105>`__
- Add license information to PyPI. `#104 <https://github.com/dajiaji/pyseto/pull/104>`__

Version 1.6.1
-------------

Released 2021-12-31

- Refine github actions. `#99 <https://github.com/dajiaji/pyseto/pull/99>`__
- Use pytest-cov instead of coverage. `#98 <https://github.com/dajiaji/pyseto/pull/98>`__
- Refine pyproject.toml. `#97 <https://github.com/dajiaji/pyseto/pull/97>`__
- Refine tox.ini. `#96 <https://github.com/dajiaji/pyseto/pull/96>`__
- Update pytest requirement form ^5.2 to ^6.2. `#91 <https://github.com/dajiaji/pyseto/pull/91>`__

Version 1.6.0
-------------

Released 2021-12-11

- Migrate to poetry. `#89 <https://github.com/dajiaji/pyseto/pull/89>`__
- Update max line length to 128. `#89 <https://github.com/dajiaji/pyseto/pull/89>`__

Version 1.5.0
-------------

Released 2021-11-24

- Add support for aud verification. `#86 <https://github.com/dajiaji/pyseto/pull/86>`__
- Add to_peer_paserk_id to KeyInterface. `#85 <https://github.com/dajiaji/pyseto/pull/85>`__

Version 1.4.0
-------------

Released 2021-11-22

- Add is_secret to KeyInterface. `#82 <https://github.com/dajiaji/pyseto/pull/82>`__
- Disclose KeyInterface class. `#81 <https://github.com/dajiaji/pyseto/pull/81>`__
- Disclose Token class. `#80 <https://github.com/dajiaji/pyseto/pull/80>`__

Version 1.3.0
-------------

Released 2021-11-20

- Add support for nbf validation. `#76 <https://github.com/dajiaji/pyseto/pull/76>`__
- Add support for dict typed footer. `#75 <https://github.com/dajiaji/pyseto/pull/75>`__
- Add leeway for exp validation. `#74 <https://github.com/dajiaji/pyseto/pull/74>`__
- Add Paseto class. `#72 <https://github.com/dajiaji/pyseto/pull/72>`__
- Add support for exp claim. `#71 <https://github.com/dajiaji/pyseto/pull/71>`__

Version 1.2.0
-------------

Released 2021-11-14

- Refine README (Add CONTRIBUTING, etc.). `#68 <https://github.com/dajiaji/pyseto/pull/68>`__
- Introduce serializer/deserializer for payload. `#67 <https://github.com/dajiaji/pyseto/pull/67>`__
- Sync official test vectors. `#64 <https://github.com/dajiaji/pyseto/pull/64>`__

Version 1.1.0
-------------

Released 2021-10-16

- Add support for Python 3.10. `#60 <https://github.com/dajiaji/pyseto/pull/60>`__
- Add support for k2.seal and k4.seal. `#57 <https://github.com/dajiaji/pyseto/pull/57>`__
- Add py.typed. `#56 <https://github.com/dajiaji/pyseto/pull/56>`__

Version 1.0.0
-------------

Released 2021-09-25

- [Breaking Change] Remove str support for version. `#53 <https://github.com/dajiaji/pyseto/pull/53>`__
- [Breaking Change] Rename type of Key.new to purpose. `#52 <https://github.com/dajiaji/pyseto/pull/52>`__
- Add support for PASERK password-based key wrapping. `#47 <https://github.com/dajiaji/pyseto/pull/47>`__
- Add support for PASERK key wrapping. `#46 <https://github.com/dajiaji/pyseto/pull/46>`__

Version 0.7.1
-------------

Released 2021-09-18

- Make PASERK secret for Ed25519 compliant with PASERK spec. `#44 <https://github.com/dajiaji/pyseto/pull/44>`__

Version 0.7.0
-------------

Released 2021-09-16

- Add from_paserk to Key. `#41 <https://github.com/dajiaji/pyseto/pull/41>`__
- Add support for paserk lid. `#40 <https://github.com/dajiaji/pyseto/pull/40>`__
- Add support for paserk local. `#40 <https://github.com/dajiaji/pyseto/pull/40>`__
- Add to_paserk_id to KeyInterface. `#39 <https://github.com/dajiaji/pyseto/pull/39>`__
- Add to_paserk to KeyInterface. `#38 <https://github.com/dajiaji/pyseto/pull/38>`__
- Fix public key compression for v3.

Version 0.6.1
-------------

Released 2021-09-12

- Add usage examples and related tests. `#36 <https://github.com/dajiaji/pyseto/pull/36>`__

Version 0.6.0
-------------

Released 2021-09-11

- Add tests for sample code. `#34 <https://github.com/dajiaji/pyseto/pull/34>`__
- Allow int type version for Key.new. `#33 <https://github.com/dajiaji/pyseto/pull/33>`__

Version 0.5.0
-------------

Released 2021-09-11

- Add API reference about Token. `#30 <https://github.com/dajiaji/pyseto/pull/30>`__
- Add support for multiple keys on decode. `#29 <https://github.com/dajiaji/pyseto/pull/29>`__

Version 0.4.0
-------------

Released 2021-09-10

- Add tests for public and fix error message. `#26 <https://github.com/dajiaji/pyseto/pull/26>`__
- Add tests for local and fix error message. `#25 <https://github.com/dajiaji/pyseto/pull/25>`__
- Add tests for Token. `#24 <https://github.com/dajiaji/pyseto/pull/24>`__
- Add tests for Key and fix checking argument. `#22 <https://github.com/dajiaji/pyseto/pull/22>`__
- Add docstrings for KeyInterface. `#21 <https://github.com/dajiaji/pyseto/pull/21>`__

Version 0.3.2
-------------

Released 2021-09-07

- Add API reference. `#17 <https://github.com/dajiaji/pyseto/pull/17>`__

Version 0.3.1
-------------

Released 2021-09-06

- Fix readthedocs build error. `#13 <https://github.com/dajiaji/pyseto/pull/13>`__

Version 0.3.0
-------------

Released 2021-09-06

- Add docs. `#10 <https://github.com/dajiaji/pyseto/pull/10>`__
- Add Key.from_asymmetric_key_params. `#8 <https://github.com/dajiaji/pyseto/pull/8>`__
- Make NotSupportedError public. `#8 <https://github.com/dajiaji/pyseto/pull/8>`__

Version 0.2.0
-------------

Released 2021-09-05

- Add Token object as a response of decode(). `#6 <https://github.com/dajiaji/pyseto/pull/6>`__

Version 0.1.0
-------------

Released 2021-09-05

- First public preview release.
