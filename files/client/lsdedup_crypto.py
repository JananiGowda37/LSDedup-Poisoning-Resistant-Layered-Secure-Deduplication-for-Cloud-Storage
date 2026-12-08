from fractions import Fraction
import hashlib
import json
import os

# ---------------------------------------------------------------------------
# Pairing backend.  "real" (default): BN254 pairings via mclbn256 (client/real_pairing.py).
# "symbolic": the original algebraic model, kept for comparison/tests.
# Select with the environment variable LSDEDUP_PAIRING=real|symbolic.
# ---------------------------------------------------------------------------
USING_REAL = False
PAIRING_NAME = "symbolic"
_mode = os.environ.get("LSDEDUP_PAIRING", "real").lower()      # real | mcl | pyecc | symbolic
if _mode in ("real", "mcl", "pyecc"):
    _rp = None
    if _mode in ("real", "mcl"):                  # fast backend: mclbn256 (Linux / WSL / Colab / Docker)
        try:
            try:
                import real_pairing as _rp
            except ImportError:
                from client import real_pairing as _rp
            PAIRING_NAME = "BN254 (mclbn256)"
        except ImportError:
            _rp = None
    if _rp is None and _mode in ("real", "pyecc"):  # portable backend: py_ecc (any OS, about 600x slower)
        try:
            try:
                import real_pairing_pyecc as _rp
            except ImportError:
                from client import real_pairing_pyecc as _rp
            PAIRING_NAME = "BN254 (py_ecc, portable)"
        except ImportError:
            _rp = None
    if _rp is not None:
        USING_REAL = True
    else:
        import warnings
        warnings.warn("No real pairing library found (pip install mclbn256 or py_ecc); using the SYMBOLIC model")

class SymbolicElement:
    def __init__(self, base, exp):
        self.base = base
        self.exp = Fraction(exp)

    def __pow__(self, power):
        return SymbolicElement(self.base, self.exp * Fraction(power))
        
    def __mul__(self, other):
        if type(other).__name__ == 'SymbolicProduct':
            return other * self
        if type(other).__name__ != 'SymbolicElement':
            raise TypeError("Can only multiply SymbolicElements")
        if self.base != other.base:
            return SymbolicProduct({self.base: self.exp, other.base: other.exp})
        return SymbolicElement(self.base, self.exp + other.exp)
        
    def __eq__(self, other):
        if type(other).__name__ == 'SymbolicProduct':
            return other == self
        return type(other).__name__ == 'SymbolicElement' and self.base == other.base and self.exp == other.exp
        
    def __hash__(self):
        return hash((self.base, self.exp))
        
    def __str__(self):
        return f"{self.base}^{self.exp}"
        
    def serialize(self):
        return f"{self.base}^{self.exp.numerator}/{self.exp.denominator}"
        
    @staticmethod
    def deserialize(s):
        base, exp_str = s.split("^")
        num, den = exp_str.split("/")
        return SymbolicElement(base, Fraction(int(num), int(den)))

class SymbolicProduct:
    def __init__(self, terms=None):
        self.terms = {}
        if terms:
            for base, exp in terms.items():
                if exp != 0:
                    self.terms[base] = Fraction(exp)

    @classmethod
    def identity(cls):
        return cls()

    def __mul__(self, other):
        new_terms = dict(self.terms)
        
        if type(other).__name__ == 'SymbolicProduct':
            for base, exp in other.terms.items():
                new_terms[base] = new_terms.get(base, Fraction(0)) + exp
        elif type(other).__name__ == 'SymbolicElement':
            new_terms[other.base] = new_terms.get(other.base, Fraction(0)) + other.exp
        else:
            raise TypeError(f"Can only multiply by SymbolicElement or SymbolicProduct, got {type(other).__name__}")
            
        new_terms = {b: e for b, e in new_terms.items() if e != 0}
        return SymbolicProduct(new_terms)

    def __pow__(self, power):
        new_terms = {b: e * Fraction(power) for b, e in self.terms.items()}
        return SymbolicProduct(new_terms)

    def __eq__(self, other):
        if type(other).__name__ == 'SymbolicElement':
            return len(self.terms) == 1 and other.base in self.terms and self.terms[other.base] == other.exp
        if type(other).__name__ != 'SymbolicProduct':
            return False
        return self.terms == other.terms

    def __hash__(self):
        return hash(frozenset(self.terms.items()))

    def __str__(self):
        if not self.terms:
            return "1"
        return " * ".join(f"{b}^{e}" for b, e in sorted(self.terms.items()))

    def serialize(self):
        return json.dumps({b: f"{e.numerator}/{e.denominator}" for b, e in self.terms.items()})

    @classmethod
    def deserialize(cls, s):
        data = json.loads(s)
        terms = {}
        for b, exp_str in data.items():
            num, den = exp_str.split("/")
            terms[b] = Fraction(int(num), int(den))
        return cls(terms)

def symbolic_pairing(e1, e2):
    """
    Symbolic bilinear pairing modeling: e : G1 × G1 -> G2
    e(g^a, h^b) = e(g,h)^(a*b)
    """
    return SymbolicElement(f"e({e1.base},{e2.base})", e1.exp * e2.exp)


class SystemParameters:
    def __init__(self):
        # g is the generator
        self.g = SymbolicElement("g", 1)
        self.N = "SYMBOLIC_N"
        
    def e(self, e1, e2):
        return symbolic_pairing(e1, e2)
        
    def H1(self, data: bytes) -> SymbolicElement:
        """H1: {0,1}* -> G1"""
        h = hashlib.sha256(b"LSDedup:H1:" + data).hexdigest()
        return SymbolicElement(f"H1_{h[:16]}", 1)
        
    def H2(self, data: bytes) -> bytes:
        """H2: {0,1}* -> {0,1}^lambda (Used for CE)"""
        return hashlib.sha256(b"LSDedup:H2:" + data).digest()
        
    def SH(self, data: bytes, bits=16) -> str:
        """SH: {0,1}* -> {0,1}^l (Short Hash for pre-collision)"""
        h = hashlib.sha256(b"LSDedup:SH:" + data).hexdigest()
        # Return a short hex string based on requested bits (4 bits per hex char)
        chars = max(1, bits // 4)
        return h[:chars]
        
    def pi(self):
        """Placeholder for PoW logic, not implemented yet."""
        pass

class RealSystemParameters(SystemParameters):
    """System parameters backed by a real pairing (BN254, Type-3)."""
    def __init__(self):
        self.g = _rp.generator()          # generator of G2 (paper: g in G1; see real_pairing.py)
        self.N = _rp.R                    # prime group order r (paper: composite N = p*q)

    def e(self, e1, e2):
        return _rp.pairing(e1, e2)

    def H1(self, data: bytes):
        """H1: {0,1}* -> G1"""
        return _rp.hash_to_g1(data)


def deserialize_gt(s):
    """Read a stored GT value (tag, signature, outsourcing proof, aggregated proof, sigma_j)."""
    if USING_REAL:
        return _rp.GTElem.deserialize(s)
    try:
        return SymbolicElement.deserialize(s)
    except Exception:
        return SymbolicProduct.deserialize(s)


def gt_identity():
    return _rp.GTElem.identity() if USING_REAL else SymbolicProduct.identity()


def gt_is_empty(x):
    """True only for an empty symbolic product (a real GT element is never 'empty')."""
    return hasattr(x, "terms") and not x.terms


# Global system parameters instance
sys_params = RealSystemParameters() if USING_REAL else SystemParameters()


class UserKeyManager:
    """
    PROTOTYPE ONLY: Manages user secret keys locally for testing.
    In a real system, secret keys never leave the client.
    """
    def __init__(self):
        # Maps user_id -> integer secret key xi
        self.secret_keys = {}
        # Simple counter to assign unique secret integers
        self._next_secret = 3
        
    def register_user(self, user_id):
        if user_id not in self.secret_keys:
            if USING_REAL:
                self.secret_keys[user_id] = _rp.random_scalar()   # x_i uniform in Z_r*
            else:
                self.secret_keys[user_id] = self._next_secret
                self._next_secret += 2
            
    def get_public_key(self, user_id):
        """pki = g^(xi^-1)"""
        self.register_user(user_id)
        xi = self.secret_keys[user_id]
        return sys_params.g ** Fraction(1, xi)
        
    def get_joint_key(self, user_j, user_i):
        """
        User i generates joint key with User j:
        uk(j,i) = pk_j ^ xi
        """
        pk_j = self.get_public_key(user_j)
        xi = self.secret_keys[user_i]
        return pk_j ** xi
        
    def compute_initial_protected_tag(self, user_id, CC_bytes):
        """
        Initial SCIni-uploader U_r computes ID_F = e(H1(CC)^x_r, g)
        """
        x_r = self.secret_keys[user_id]
        h1 = sys_params.H1(CC_bytes)
        h1_pow = h1 ** x_r
        return sys_params.e(h1_pow, sys_params.g)
        
    def compute_candidate_protected_tag(self, user_i, candidate_user_r, CC_bytes):
        """
        Inquiring user U_i computes ID'_F = e(H1(CC)^x_i, uk_(i,r))
        where uk_(i,r) = pk_i^x_r = g^(x_r / x_i)
        """
        x_i = self.secret_keys[user_i]
        h1 = sys_params.H1(CC_bytes)
        h1_pow = h1 ** x_i
        
        # Following the index convention uk_(j,i) = pk_j^x_i,
        # uk_(i,r) is computed as pk_i^x_r
        uk_ir = self.get_joint_key(user_i, candidate_user_r)
        return sys_params.e(h1_pow, uk_ir)

# Global key manager instance for tests
key_manager = UserKeyManager()

