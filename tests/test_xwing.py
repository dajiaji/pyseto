from secrets import token_bytes

import pytest

from pyseto import xwing

from .utils import requires_mlkem

pytestmark = requires_mlkem


class TestXWing:
    """
    Tests for X-Wing.
    """

    def test_xwing_generate_key_pair(self):
        sk, pk = xwing.generate_key_pair()
        assert len(sk) == xwing.DECAPSULATION_KEY_SIZE == 32
        assert len(pk) == xwing.ENCAPSULATION_KEY_SIZE == 1216
        assert xwing.public_key(sk) == pk
        assert xwing.generate_key_pair() != (sk, pk)

    def test_xwing_encapsulate_decapsulate(self):
        sk, pk = xwing.generate_key_pair()
        ss, ct = xwing.encapsulate(pk)
        assert len(ss) == xwing.SHARED_SECRET_SIZE == 32
        assert len(ct) == xwing.CIPHERTEXT_SIZE == 1120
        assert xwing.decapsulate(ct, sk) == ss
        assert xwing.encapsulate(pk) != (ss, ct)

    def test_xwing_decapsulate_with_wrong_key(self):
        _, pk = xwing.generate_key_pair()
        ss, ct = xwing.encapsulate(pk)
        assert xwing.decapsulate(ct, token_bytes(32)) != ss

    @pytest.mark.parametrize("position", [0, 1087, 1088, 1119])
    def test_xwing_decapsulate_with_modified_ciphertext(self, position):
        # Neither ML-KEM-768 (implicit rejection) nor X25519 reports an error
        # for a modified ciphertext. A different shared secret comes out.
        sk, pk = xwing.generate_key_pair()
        ss, ct = xwing.encapsulate(pk)
        modified = bytearray(ct)
        modified[position] ^= 0x01
        assert xwing.decapsulate(bytes(modified), sk) != ss

    @pytest.mark.parametrize("size", [0, 31, 33, 64])
    def test_xwing_public_key_with_invalid_decapsulation_key(self, size):
        with pytest.raises(ValueError) as err:
            xwing.public_key(token_bytes(size))
        assert "An X-Wing decapsulation key is 32 bytes long." in str(err.value)

    @pytest.mark.parametrize("size", [0, 32, 1215, 1217])
    def test_xwing_encapsulate_with_invalid_encapsulation_key(self, size):
        with pytest.raises(ValueError) as err:
            xwing.encapsulate(token_bytes(size))
        assert "An X-Wing encapsulation key is 1216 bytes long." in str(err.value)

    def test_xwing_encapsulate_with_unreduced_encapsulation_key(self):
        # FIPS 203 requires that an ML-KEM encapsulation key whose coefficients
        # are not reduced modulo q is rejected.
        with pytest.raises(ValueError):
            xwing.encapsulate(b"\xff" * 1216)

    @pytest.mark.parametrize("size", [0, 32, 1119, 1121])
    def test_xwing_decapsulate_with_invalid_ciphertext(self, size):
        sk, _ = xwing.generate_key_pair()
        with pytest.raises(ValueError) as err:
            xwing.decapsulate(token_bytes(size), sk)
        assert "An X-Wing ciphertext is 1120 bytes long." in str(err.value)

    def test_xwing_decapsulate_with_invalid_decapsulation_key(self):
        _, pk = xwing.generate_key_pair()
        _, ct = xwing.encapsulate(pk)
        with pytest.raises(ValueError) as err:
            xwing.decapsulate(ct, token_bytes(31))
        assert "An X-Wing decapsulation key is 32 bytes long." in str(err.value)
