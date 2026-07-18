"""
rsa-accumulator - a dynamic RSA cryptographic accumulator.

An accumulator squeezes an arbitrarily large SET of elements into a single
fixed-size value. Given that value and a short "witness", anyone can verify
that a specific element is a member of the set - without ever seeing the set.
This is the strong-RSA accumulator of Camenisch-Lysyanskaya (2002), the same
family used for anonymous credentials, revocation lists, and stateless
blockchain clients (RSA/UTXO commitments).

Math in one line:
    accumulator  A = g^(p_1 * p_2 * ... * p_n) mod N
    witness      w_i = g^(prod of every prime EXCEPT p_i) mod N
    verify       w_i^(p_i) mod N == A

Each element is mapped to a distinct ODD PRIME via a hash-to-prime function,
so membership becomes a statement about divisibility of the exponent. Forging
a witness for a non-member requires computing a p-th root modulo N, which is
infeasible under the strong RSA assumption (unknown factorization of N).

EDUCATIONAL / REFERENCE CODE. Not audited, not constant-time, not for
production or real funds. See README.md.

Security material (primality-test bases) uses `secrets`, never the `random`
module.
"""

import hashlib
import secrets
import sys

# ---------------------------------------------------------------------------
# Modulus N (the "public parameters").
#
# We hard-code RSA-2048 from the RSA Factoring Challenge. Its factorization is
# publicly UNKNOWN, which is exactly what the strong RSA assumption needs: no
# one - including us - knows the group order, so no one can shortcut a p-th
# root and forge a witness. This sidesteps a trusted setup for the demo.
#
# In production you would either run a trusted multi-party setup to generate N
# and destroy the factors, or use a class group of an imaginary quadratic
# field (no trusted setup at all).
# ---------------------------------------------------------------------------
RSA_2048 = int(
    "251959084756578934940271832400483985714292821262040320277771"
    "378360436620207075955562640185258807844069182906412495150821"
    "892985591491761845028084891200728449926873928072877767359714"
    "183472702618963750149718246911650776133798590957000973304597"
    "488084284017974291006424586918171951187461215151726546322822"
    "168699875491824224336372590851418654620435767984233871847744"
    "479207399342365848238242811981638150106748104516603773060562"
    "016196762561338441436038339044149526344321901146575444541784"
    "240209246165157233507787077498171257724679629263863563732899"
    "121548314381678998850404453640235273819513786365643912120103"
    "97122822120720357"
)


# ---------------------------------------------------------------------------
# Primality testing (Miller-Rabin).
# ---------------------------------------------------------------------------
# First few primes for cheap trial division before the expensive test.
_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
]


def is_prime(n, rounds=40):
    """Probabilistic primality test (Miller-Rabin).

    `rounds` random-base rounds give an error probability below 4^-rounds.
    Bases are drawn with `secrets` so the test is not steered by a predictable
    PRNG - the `random` module is never used here.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = d * 2^r with d odd.
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)  # base in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


# ---------------------------------------------------------------------------
# Hash-to-prime: deterministically map any element to a distinct odd prime.
# ---------------------------------------------------------------------------
_PRIME_BITS = 256
_DOMAIN = b"rsa-accumulator/hash-to-prime/v1"


def _to_bytes(element):
    """Accept str or bytes; encode str as UTF-8."""
    if isinstance(element, bytes):
        return element
    if isinstance(element, str):
        return element.encode("utf-8")
    raise TypeError("element must be str or bytes")


def hash_to_prime(element, bits=_PRIME_BITS):
    """Map `element` to a `bits`-bit odd prime, deterministically.

    Standard construction: keep hashing (element || counter) and forcing the
    result odd with the top bit set until the candidate is prime. Deterministic
    input -> deterministic prime, so the prover and verifier independently
    derive the SAME prime for the same element.

    Returns (prime, nonce) where nonce is the counter that landed on a prime.
    """
    data = _to_bytes(element)
    nbytes = bits // 8
    nonce = 0
    while True:
        h = hashlib.sha256(_DOMAIN + data + nonce.to_bytes(8, "big")).digest()
        # For 256-bit primes one SHA-256 block suffices; extend if bits > 256.
        while len(h) < nbytes:
            h += hashlib.sha256(h).digest()
        candidate = int.from_bytes(h[:nbytes], "big")
        candidate |= 1                 # force odd
        candidate |= (1 << (bits - 1))  # force full bit length
        if is_prime(candidate):
            return candidate, nonce
        nonce += 1


# ---------------------------------------------------------------------------
# Deterministic generator g (a quadratic residue mod N).
# ---------------------------------------------------------------------------
def _default_generator(N):
    """A documented, deterministic base element in QR_N.

    We hash a domain string to an integer and SQUARE it mod N, guaranteeing the
    result is a quadratic residue. Because N's factorization is unknown, the
    multiplicative order of g is unknown - a requirement for the accumulator's
    security.
    """
    seed = hashlib.sha256(b"rsa-accumulator/generator/v1").digest()
    base = int.from_bytes(seed, "big") % N
    return pow(base, 2, N)


# ---------------------------------------------------------------------------
# The accumulator.
# ---------------------------------------------------------------------------
class RSAAccumulator:
    """A dynamic strong-RSA membership accumulator.

    Holds the public value plus the manager's private bookkeeping (the map of
    element -> its prime). A verifier only ever needs (value, N, g) and can
    recompute an element's prime itself via hash_to_prime.
    """

    def __init__(self, N=RSA_2048, g=None):
        self.N = N
        self.g = g if g is not None else _default_generator(N)
        # element(bytes) -> prime. The empty accumulator is just g (g^1).
        self._primes = {}
        self.value = self.g

    # -- membership set management -----------------------------------------
    def add(self, element):
        """Add one element. Returns its prime.

        Dynamic update: A' = A^p mod N. No need to recompute from scratch, and
        (crucially) no need to know the factorization of N.
        """
        data = _to_bytes(element)
        if data in self._primes:
            return self._primes[data]
        prime, _ = hash_to_prime(data)
        self._primes[data] = prime
        self.value = pow(self.value, prime, self.N)
        return prime

    def accumulate(self, elements):
        """Add many elements. Returns the new accumulator value."""
        for e in elements:
            self.add(e)
        return self.value

    def members(self):
        return list(self._primes.keys())

    # -- witnesses ---------------------------------------------------------
    def witness(self, element):
        """Membership witness for a current member.

        w = g^(product of every OTHER member's prime) mod N.
        Then w^(p_element) == value, because multiplying the exponent by
        p_element restores the full product.
        """
        data = _to_bytes(element)
        if data not in self._primes:
            raise KeyError("element is not a member; no witness exists")
        p_self = self._primes[data]
        exp = 1
        for d, p in self._primes.items():
            if d != data:
                exp *= p
        return pow(self.g, exp, self.N)

    def verify(self, element, witness):
        """Instance-side verify against this accumulator's current value."""
        return verify(self.value, self.N, element, witness)


# ---------------------------------------------------------------------------
# Stateless helpers a verifier can use without the manager object.
# ---------------------------------------------------------------------------
def verify(value, N, element, witness):
    """Verify membership: recompute the element's prime and check w^p == A.

    The verifier needs only the public (value, N) and the element itself; it
    derives the prime independently, so it never trusts the prover's claim
    about which prime an element maps to.
    """
    prime, _ = hash_to_prime(element)
    return pow(witness, prime, N) == value % N


def update_witness(witness, added_element, N):
    """Refresh an existing member's witness after a NEW element was added.

    When A becomes A^(p_new), every old witness w must become w^(p_new) to stay
    valid. Both sides simply exponentiate by the added element's prime.
    """
    p_new, _ = hash_to_prime(added_element)
    return pow(witness, p_new, N)


# ---------------------------------------------------------------------------
# Demo.
# ---------------------------------------------------------------------------
def _short(n, head=12, tail=8):
    """ASCII-only truncated view of a big integer."""
    s = str(n)
    if len(s) <= head + tail + 3:
        return s
    return s[:head] + "..." + s[-tail:] + " (" + str(n.bit_length()) + " bits)"


def demo():
    print("=" * 68)
    print("RSA ACCUMULATOR - membership proofs over an unforgeable set")
    print("=" * 68)

    acc = RSAAccumulator()
    print("Modulus N   : RSA-2048 challenge (factorization unknown)")
    print("              " + _short(acc.N))
    print("Generator g : " + _short(acc.g))
    print()

    # 1. Accumulate a set of elements.
    members = ["alice", "bob", "carol", "dave", "erin"]
    acc.accumulate(members)
    print("[1] Accumulated %d elements into ONE value:" % len(members))
    print("    members     = %s" % members)
    print("    accumulator = %s" % _short(acc.value))
    print()

    # 2. Prove membership for a real member -> ACCEPT.
    subject = "carol"
    w = acc.witness(subject)
    ok = verify(acc.value, acc.N, subject, w)
    print("[2] Membership proof for '%s':" % subject)
    print("    witness  = %s" % _short(w))
    print("    verify   = %s   (expected ACCEPT)" % ("ACCEPT" if ok else "REJECT"))
    assert ok
    print()

    # 3. Non-member -> REJECT.
    outsider = "mallory"
    p_out, _ = hash_to_prime(outsider)
    product = 1
    for p in acc._primes.values():
        product *= p
    divides = (product % p_out == 0)
    forged = secrets.randbelow(acc.N)  # attacker's best guess at a witness
    ok_forged = verify(acc.value, acc.N, outsider, forged)
    print("[3] Non-member proof attempt for '%s':" % outsider)
    print("    its prime divides the exponent product? %s" % divides)
    print("    (a real witness would need the exact p-th root of A mod N,")
    print("     infeasible without factoring N -> strong RSA assumption)")
    print("    forged witness verify = %s   (expected REJECT)"
          % ("ACCEPT" if ok_forged else "REJECT"))
    assert not divides and not ok_forged
    print()

    # 4. Dynamic add: grow the set, then update accumulator + a live witness.
    print("[4] Dynamic add of 'frank':")
    w_carol_old = acc.witness("carol")   # witness BEFORE the add
    a_before = acc.value                 # this doubles as frank's witness
    acc.add("frank")                     # A -> A^p_frank
    print("    new accumulator = %s" % _short(acc.value))

    # 4a. New member frank verifies with witness = accumulator-before-add.
    ok_frank = verify(acc.value, acc.N, "frank", a_before)
    print("    frank verify (witness = pre-add value) = %s   (expected ACCEPT)"
          % ("ACCEPT" if ok_frank else "REJECT"))
    assert ok_frank

    # 4b. Old witness is now STALE against the new accumulator.
    ok_stale = verify(acc.value, acc.N, "carol", w_carol_old)
    print("    carol's OLD witness vs new value       = %s   (expected REJECT)"
          % ("ACCEPT" if ok_stale else "REJECT"))
    assert not ok_stale

    # 4c. Update carol's witness -> valid again.
    w_carol_new = update_witness(w_carol_old, "frank", acc.N)
    ok_updated = verify(acc.value, acc.N, "carol", w_carol_new)
    print("    carol's UPDATED witness vs new value   = %s   (expected ACCEPT)"
          % ("ACCEPT" if ok_updated else "REJECT"))
    assert ok_updated
    print()

    print("All checks passed. Membership proven, non-member rejected,")
    print("accumulator and witness updated on a dynamic add.")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--demo":
        demo()
    else:
        print("Usage: python accumulator.py --demo")
        print("       python test_accumulator.py   (run correctness tests)")
