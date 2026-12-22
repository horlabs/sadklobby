"""
Twofish (sadk_lobby/twofish.py) against the published test vectors, and the login crypto's CTR mode built on it.

Run:  python tests/test_twofish.py
"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from sadk_lobby import crypto  # noqa: E402
from sadk_lobby.twofish import Twofish  # noqa: E402

# (key, plaintext, ciphertext): the Twofish book, section B.2 (I=3 for 128 bits, I=4 for 192 and 256), and the all-zero key.
VECTORS = [
    ("9F589F5CF6122C32B6BFEC2F2AE8C35A", "D491DB16E7B1C39E86CB086B789F5419", "019F9809DE1711858FAAC3A3BA20FBC3"),
    ("88B2B2706B105E36B446BB6D731A1E88EFA71F788965BD44", "39DA69D6BA4997D585B6DC073CA341B2",
     "182B02D81497EA45F9DAACDC29193A65"),
    ("D43BB7556EA32E46F2A282B7D45B4E0D57FF739D4DC92C1BD7FC01700CC8216F", "90AFE91BB288544F2C32DC239B2635E6",
     "6CB4561C40BF0A9705931CB6D408E7FA"),
    ("00" * 32, "00" * 16, "57FF739D4DC92C1BD7FC01700CC8216F"),
]


def test_published_vectors():
    for key, plain, cipher in VECTORS:
        assert Twofish(bytes.fromhex(key)).encrypt(bytes.fromhex(plain)).hex().upper() == cipher


def test_ctr_round_trip():
    # _twofish_ctr, not decrypt_cipher: test_accounts.py replaces that one for the whole pytest run
    key = bytes(range(32))
    for n in (0, 1, 16, 32, 129):
        plain = bytes(i & 255 for i in range(n))
        sealed = crypto.encrypt_session_key(plain, key)
        assert len(sealed) == 16 + n
        assert crypto._twofish_ctr(key, sealed[:16], sealed[16:]) == plain


def test_ctr_counter_carries_little_endian():
    key, iv = bytes(range(32)), b"\xff\xff" + bytes(14)
    tf = Twofish(key)
    assert crypto._twofish_ctr(key, iv, bytes(32)) == tf.encrypt(iv) + tf.encrypt(b"\0\0\x01" + bytes(13))


if __name__ == "__main__":
    test_published_vectors()
    test_ctr_round_trip()
    test_ctr_counter_carries_little_endian()
    print("All Twofish tests PASSED")
