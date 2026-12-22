"""
Twofish block encryption in plain Python (Schneier et al., "Twofish: A 128-Bit Block Cipher", 1998).

The game's login handshake encrypts with Twofish in CTR mode, which only ever needs the block ENCRYPTION, for a
few hundred bytes per login. The `twofish` package on PyPI did this through a C extension; its only release (2013)
imports the `imp` module, which Python 3.12 removed, and it needed a C compiler to install.
"""
import struct

_MASK = 0xFFFFFFFF

# The nibble permutations t0..t3 behind the fixed byte permutations q0 and q1 (paper, section 4.3.5).
_Q0_NIBBLES = ("817d6f320b59eca4", "ecb81235f4a6709d", "ba5e6d90c8f32471", "d7f4126e9b3085ca")
_Q1_NIBBLES = ("28bdf76e31940ac5", "1e2b4c376da5f908", "4c75169a0ed82b3f", "b951c3de647f208a")


def _q_table(nibbles):
    t = [[int(c, 16) for c in row] for row in nibbles]
    table = []
    for x in range(256):
        a, b = x >> 4, x & 15
        for first, second in ((t[0], t[1]), (t[2], t[3])):
            a, b = a ^ b, a ^ (b >> 1 | (b & 1) << 3) ^ (a << 3 & 15)
            a, b = first[a], second[b]
        table.append(b << 4 | a)
    return table


def _gf_mul(a, b, poly):
    """a * b in GF(2^8) modulo poly."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


_Q0, _Q1 = _q_table(_Q0_NIBBLES), _q_table(_Q1_NIBBLES)

_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01), (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E), (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
       (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19), (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))

# _MDS_COLUMNS[i][v]: byte v in column i, multiplied by the MDS matrix, as a little-endian word.
_MDS_COLUMNS = [[sum(_gf_mul(v, _MDS[row][col], 0x169) << 8 * row for row in range(4)) for v in range(256)]
                for col in range(4)]

# The order of q0/q1 per byte position: the last permutation first, then the one before each key word (L[0], L[1], ...).
_Q_ORDER = ((_Q1, _Q0, _Q0, _Q1, _Q1), (_Q0, _Q0, _Q1, _Q1, _Q0), (_Q1, _Q1, _Q0, _Q0, _Q0), (_Q0, _Q1, _Q1, _Q0, _Q1))


def _h_byte(pos, x, words):
    """One byte position of the function h: x through the q permutations, keyed by `words`, then the MDS matrix."""
    order = _Q_ORDER[pos]
    for i in range(len(words) - 1, -1, -1):
        x = order[i + 1][x] ^ words[i][pos]
    return _MDS_COLUMNS[pos][order[0][x]]


def _rol(x, n):
    return (x << n | x >> (32 - n)) & _MASK


class Twofish:
    """Encrypts 16-byte blocks. Keys are 1..32 bytes, zero-padded to the next of 16, 24 or 32."""

    def __init__(self, key):
        if not 0 < len(key) <= 32:
            raise ValueError("invalid key length")
        k = max(2, (len(key) + 7) // 8)
        key = bytes(key).ljust(8 * k, b"\0")
        words = [key[i:i + 4] for i in range(0, 8 * k, 4)]
        even, odd = words[0::2], words[1::2]

        subkeys = []
        for i in range(0, 40, 2):
            a = b = 0
            for pos in range(4):
                a ^= _h_byte(pos, i, even)
                b ^= _h_byte(pos, i + 1, odd)
            b = _rol(b, 8)
            subkeys += [(a + b) & _MASK, _rol((a + 2 * b) & _MASK, 9)]
        self._k = subkeys

        s_words = []
        for i in range(k - 1, -1, -1):
            half = key[8 * i:8 * i + 8]
            word = []
            for row in _RS:
                acc = 0
                for m, v in zip(row, half):
                    acc ^= _gf_mul(v, m, 0x14D)
                word.append(acc)
            s_words.append(word)
        self._s = [[_h_byte(pos, x, s_words) for x in range(256)] for pos in range(4)]

    def encrypt(self, block):
        if len(block) != 16:
            raise ValueError("invalid block length")
        k = self._k
        s0, s1, s2, s3 = self._s
        a, b, c, d = (w ^ k[i] for i, w in enumerate(struct.unpack("<4I", block)))
        for r in range(8, 40, 2):
            t0 = s0[a & 255] ^ s1[a >> 8 & 255] ^ s2[a >> 16 & 255] ^ s3[a >> 24]
            t1 = s1[b & 255] ^ s2[b >> 8 & 255] ^ s3[b >> 16 & 255] ^ s0[b >> 24]
            c = _rol(c ^ (t0 + t1 + k[r]) & _MASK, 31)
            d = _rol(d, 1) ^ (t0 + 2 * t1 + k[r + 1]) & _MASK
            a, b, c, d = c, d, a, b
        return struct.pack("<4I", c ^ k[4], d ^ k[5], a ^ k[6], b ^ k[7])
