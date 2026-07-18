"""
Correctness tests for the RSA accumulator.

Run:  python test_accumulator.py
Every test asserts a concrete property of the strong-RSA accumulator:
round-trips verify, forgeries are rejected, and dynamic updates stay sound.
No third-party test runner needed - just the standard library.
"""

import accumulator as A
from accumulator import RSAAccumulator, hash_to_prime, verify, update_witness


def test_hash_to_prime_deterministic():
    p1, n1 = hash_to_prime("alice")
    p2, n2 = hash_to_prime("alice")
    assert p1 == p2 and n1 == n2, "hash_to_prime must be deterministic"
    assert A.is_prime(p1), "output must be prime"
    assert p1.bit_length() == 256, "output must be full 256 bits"


def test_hash_to_prime_distinct():
    primes = {hash_to_prime(x)[0] for x in ["a", "b", "c", "d", "e", "f"]}
    assert len(primes) == 6, "different elements must map to different primes"


def test_is_prime_known_values():
    assert A.is_prime(2) and A.is_prime(3) and A.is_prime(97)
    assert A.is_prime(2 ** 127 - 1)          # a Mersenne prime
    assert not A.is_prime(1) and not A.is_prime(0)
    assert not A.is_prime(561)               # Carmichael number
    assert not A.is_prime(97 * 89)


def test_membership_accept():
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob", "carol"])
    for m in ["alice", "bob", "carol"]:
        w = acc.witness(m)
        assert verify(acc.value, acc.N, m, w), "member %r must verify" % m


def test_nonmember_reject():
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob", "carol"])
    # A random forged witness must not verify a non-member.
    import secrets
    forged = secrets.randbelow(acc.N)
    assert not verify(acc.value, acc.N, "mallory", forged)
    # A valid member's witness must not verify a DIFFERENT (non-)element.
    w_alice = acc.witness("alice")
    assert not verify(acc.value, acc.N, "mallory", w_alice)


def test_wrong_witness_reject():
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob", "carol"])
    # bob's witness must not verify as alice.
    w_bob = acc.witness("bob")
    assert not verify(acc.value, acc.N, "alice", w_bob)


def test_dynamic_add_new_member():
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob"])
    pre = acc.value            # doubles as the new member's witness
    acc.add("carol")
    assert verify(acc.value, acc.N, "carol", pre), "new member must verify"


def test_witness_update_after_add():
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob"])
    w_alice = acc.witness("alice")
    assert verify(acc.value, acc.N, "alice", w_alice)

    acc.add("carol")
    # Stale witness fails against the grown accumulator...
    assert not verify(acc.value, acc.N, "alice", w_alice)
    # ...updated witness succeeds.
    w_new = update_witness(w_alice, "carol", acc.N)
    assert verify(acc.value, acc.N, "alice", w_new)


def test_order_independent_value():
    a = RSAAccumulator()
    a.accumulate(["x", "y", "z"])
    b = RSAAccumulator()
    b.accumulate(["z", "x", "y"])
    assert a.value == b.value, "accumulator must be order-independent"


def test_recomputed_witness_matches():
    """A witness built from g and 'all other primes' equals A^(1/p) view:
    verifying it reproduces exactly the accumulator value."""
    acc = RSAAccumulator()
    acc.accumulate(["alice", "bob", "carol", "dave"])
    for m in acc.members():
        w = acc.witness(m)
        p, _ = hash_to_prime(m)
        assert pow(w, p, acc.N) == acc.value


def run():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for t in tests:
        t()
        print("PASS  %s" % t.__name__)
        passed += 1
    print("-" * 50)
    print("%d/%d tests passed." % (passed, len(tests)))


if __name__ == "__main__":
    run()
