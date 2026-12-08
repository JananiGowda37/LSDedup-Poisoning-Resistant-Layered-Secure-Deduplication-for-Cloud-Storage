"""
Portable real-pairing backend (pure Python, py_ecc, curve BN254 / "bn128").

Same interface and same curve family as client/real_pairing.py (mclbn256), but it installs on
any OS (including Windows) with `pip install py_ecc`.  It is about 600x slower (about 0.25 s
per pairing instead of 0.4 ms), so use it for the correctness tests and use mclbn256 (Linux,
WSL, Colab or Docker) for the experiments.

Type-3 pairing  e : G1 x G2 -> GT  with H1 into G1 and g, pk_i, uk_(j,i) in G2
(see real_pairing.py for why this is a faithful instantiation of the paper's equations).
"""
import hashlib
import secrets
from fractions import Fraction

from py_ecc.optimized_bn128 import (
    G1, G2, FQ, FQ2, FQ12, add, multiply, normalize, pairing as _pairing,
    is_on_curve, b as B1, b2 as B2, curve_order, field_modulus,
)

R = curve_order
_P = field_modulus


def _k(k):
    if isinstance(k, Fraction):
        k = k.numerator * pow(k.denominator % R, -1, R)
    return int(k) % R


def random_scalar():
    return secrets.randbelow(R - 1) + 1


def _be(n):
    return int(n).to_bytes(32, "big")


class G1Elem:
    __slots__ = ("p",)

    def __init__(self, p):
        self.p = p

    def __pow__(self, k):
        return G1Elem(multiply(self.p, _k(k)))

    def __mul__(self, other):
        return G1Elem(add(self.p, other.p))

    def serialize(self):
        x, y = normalize(self.p)
        return (_be(x.n) + _be(y.n)).hex()

    def __eq__(self, other):
        return type(other).__name__ == "G1Elem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    @staticmethod
    def deserialize(s):
        raw = bytes.fromhex(s)
        pt = (FQ(int.from_bytes(raw[:32], "big")), FQ(int.from_bytes(raw[32:], "big")), FQ.one())
        if not is_on_curve(pt, B1):
            raise ValueError("point not on G1")
        return G1Elem(pt)


class G2Elem:
    __slots__ = ("p",)

    def __init__(self, p):
        self.p = p

    def __pow__(self, k):
        return G2Elem(multiply(self.p, _k(k)))

    def __mul__(self, other):
        return G2Elem(add(self.p, other.p))

    def serialize(self):
        x, y = normalize(self.p)
        return b"".join(_be(c) for c in (*x.coeffs, *y.coeffs)).hex()

    def __eq__(self, other):
        return type(other).__name__ == "G2Elem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    @staticmethod
    def deserialize(s):
        raw = bytes.fromhex(s)
        c = [int.from_bytes(raw[i:i + 32], "big") for i in range(0, 128, 32)]
        pt = (FQ2([c[0], c[1]]), FQ2([c[2], c[3]]), FQ2.one())
        if not is_on_curve(pt, B2):
            raise ValueError("point not on G2")
        return G2Elem(pt)


class GTElem:
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v

    def __pow__(self, k):
        return GTElem(self.v ** _k(k))

    def __mul__(self, other):
        if type(other).__name__ != "GTElem":
            raise TypeError("can only multiply GT elements")
        return GTElem(self.v * other.v)

    def serialize(self):
        return b"".join(_be(c.n if hasattr(c, "n") else c) for c in self.v.coeffs).hex()

    def __eq__(self, other):
        return type(other).__name__ == "GTElem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    @staticmethod
    def deserialize(s):
        raw = bytes.fromhex(s)
        return GTElem(FQ12([int.from_bytes(raw[i:i + 32], "big") for i in range(0, 384, 32)]))

    @staticmethod
    def identity():
        return GTElem(FQ12.one())


def pairing(a, b):
    """e : G1 x G2 -> GT"""
    if type(a).__name__ != "G1Elem" or type(b).__name__ != "G2Elem":
        raise TypeError("pairing expects (G1 element, G2 element)")
    return GTElem(_pairing(b.p, a.p))   # py_ecc order is (G2, G1)


def hash_to_g1(data: bytes) -> G1Elem:
    """H1 : {0,1}* -> G1 by try-and-increment on y^2 = x^3 + 3 (G1 has cofactor 1)."""
    ctr = 0
    while True:
        h = hashlib.sha256(b"LSDedup:H1:" + ctr.to_bytes(4, "big") + data).digest()
        x = int.from_bytes(h, "big") % _P
        y2 = (pow(x, 3, _P) + 3) % _P
        y = pow(y2, (_P + 1) // 4, _P)            # p = 3 (mod 4)
        if (y * y) % _P == y2:
            if (h[-1] & 1) != (y & 1):
                y = _P - y
            return G1Elem((FQ(x), FQ(y), FQ.one()))
        ctr += 1


def generator() -> G2Elem:
    return G2Elem(G2)
