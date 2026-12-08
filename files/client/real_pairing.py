"""
Real bilinear-pairing backend for LSDedup (replaces the symbolic model).

Library: mclbn256 (Python binding of the mcl library), curve BN254, Type-3 pairing
    e : G1 x G2 -> GT      (prime order r)

Why Type-3 instead of the paper's composite-order symmetric pairing e : G1 x G1 -> G2?
  Every pairing in the LSDedup protocols (file tag, CLV signature, outsourcing proof,
  PoW proof and auxiliary data) has the form  e( H1(m)^a , g^b ),  with the hash output
  as the FIRST argument and a power of the generator as the SECOND.  So H1 maps into G1,
  and g, pk_i = g^(1/x_i) and the joint keys uk_(j,i) live in G2.  All equations of the
  paper then hold unchanged because they only use bilinearity.  Composite-order pairings
  are much slower and are only needed for the paper's security proof, which we inherit.

Security level: BN254 gives roughly 100-bit security (below the 128 bits of BLS12-381).
That is acceptable for a research prototype; it is a documented deviation.

Elements are compared and serialised by value, and classes are matched by NAME (the
project imports its crypto module under two package paths, so isinstance() is unreliable).
"""
import hashlib
from fractions import Fraction

from mclbn256 import Fr, G1, G2, GT

# order r of the scalar field (Fr(-1) = r - 1)
R = int.from_bytes(Fr(-1).serialize(), "little") + 1


def _fr(k):
    """Convert an int or Fraction exponent into a scalar of Z_r."""
    if isinstance(k, Fraction):
        k = k.numerator * pow(k.denominator % R, -1, R)
    k = int(k) % R
    return Fr().fromstr(str(k).encode(), 10)


def random_scalar():
    """A uniformly random non-zero secret key x in Z_r."""
    import secrets
    return secrets.randbelow(R - 1) + 1


class G1Elem:
    __slots__ = ("p",)

    def __init__(self, p):
        self.p = p

    def __pow__(self, k):
        return G1Elem(self.p * _fr(k))

    def __mul__(self, other):
        return G1Elem(self.p + other.p)

    def __eq__(self, other):
        return type(other).__name__ == "G1Elem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    def serialize(self):
        return self.p.serialize().hex()

    @staticmethod
    def deserialize(s):
        return G1Elem(G1.deserialize(bytes.fromhex(s)))


class G2Elem:
    __slots__ = ("p",)

    def __init__(self, p):
        self.p = p

    def __pow__(self, k):
        return G2Elem(self.p * _fr(k))

    def __mul__(self, other):
        return G2Elem(self.p + other.p)

    def __eq__(self, other):
        return type(other).__name__ == "G2Elem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    def serialize(self):
        return self.p.serialize().hex()

    @staticmethod
    def deserialize(s):
        return G2Elem(G2.deserialize(bytes.fromhex(s)))


class GTElem:
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v

    def __pow__(self, k):
        return GTElem(self.v ** _fr(k))

    def __mul__(self, other):
        if type(other).__name__ != "GTElem":
            raise TypeError("can only multiply GT elements")
        return GTElem(self.v * other.v)

    def __eq__(self, other):
        return type(other).__name__ == "GTElem" and self.serialize() == other.serialize()

    def __hash__(self):
        return hash(self.serialize())

    def serialize(self):
        return self.v.serialize().hex()

    @staticmethod
    def deserialize(s):
        return GTElem(GT.deserialize(bytes.fromhex(s)))

    @staticmethod
    def identity():
        return GTElem(G1.base_point().pairing(G2.base_point()) ** Fr().fromstr(b"0", 10))


def pairing(a, b):
    """e : G1 x G2 -> GT"""
    if type(a).__name__ != "G1Elem" or type(b).__name__ != "G2Elem":
        raise TypeError("pairing expects (G1 element, G2 element)")
    return GTElem(a.p.pairing(b.p))


def hash_to_g1(data: bytes) -> G1Elem:
    """H1 : {0,1}* -> G1 (SHA-256 then map-to-curve; the discrete log of the result is unknown)."""
    return G1Elem(G1.mapfrom(hashlib.sha256(b"LSDedup:H1:" + data).digest()))


def generator() -> G2Elem:
    return G2Elem(G2.base_point())
