# RSA Accumulator

**Squeeze an entire set into one number, prove any element is a member with a short witness, and never reveal the set.**

## What this is

An RSA cryptographic accumulator is a commitment to a *set* of elements that lives in a single fixed-size value, no matter how big the set gets. From that one value plus a compact **witness**, anyone can verify that a specific element belongs to the set - and a non-member can never produce a valid witness. This is the strong-RSA accumulator of Camenisch-Lysyanskaya (2002), the workhorse behind anonymous credentials, certificate/credential **revocation lists**, zero-knowledge set membership, and stateless-client designs on blockchains (e.g. RSA/UTXO commitments where nodes hold one accumulator instead of the whole UTXO set). This repo is a clean, dependency-free Python implementation you can read end to end.

## How it works

Every element is first mapped to a distinct **odd prime** by a deterministic hash-to-prime function, so set membership becomes a fact about prime divisibility of an exponent.

- **Public parameters:** an RSA modulus `N` (factorization unknown) and a generator `g` that is a quadratic residue mod `N`.
- **Accumulate** a set `{x_1, ..., x_n}`. Map each to a prime `p_i`, then

  `A = g^(p_1 * p_2 * ... * p_n) mod N`

- **Witness** for member `x_i`: the same product *without* its own prime,

  `w_i = g^(prod of every p_j, j != i) mod N`

- **Verify:** raise the witness back by the element's prime and check it reproduces the accumulator,

  `w_i^(p_i) mod N == A`

- **Why a non-member is rejected:** for an outsider `y` with prime `p_y`, `p_y` does not divide the exponent product, so a valid witness would require computing an exact `p_y`-th root of `A` modulo `N`. That is infeasible without the factorization of `N` - the **strong RSA assumption**.
- **Dynamic add** of a new element with prime `p_new`: update the accumulator with one exponentiation, `A' = A^(p_new) mod N`, and refresh every existing witness the same way, `w' = w^(p_new) mod N`. No rebuild, and no knowledge of `N`'s factors is ever required. Conveniently, the pre-add accumulator value *is* the new element's witness.

## Features

- Full accumulate / witness / verify pipeline over a real 2048-bit modulus.
- Deterministic **hash-to-prime** (SHA-256 + counter) so prover and verifier derive the same prime independently.
- **Membership proofs** that accept genuine members and **reject** forged witnesses and non-members.
- **Dynamic add** with correct accumulator update and witness update (stale witnesses are shown failing, updated ones passing).
- Miller-Rabin primality test seeded from `secrets` (never the `random` module).
- Order-independent accumulator value (verified by tests).
- 10-test correctness suite plus a self-contained `--demo`.
- Zero third-party dependencies - Python standard library only.

## Tech stack

- Python 3.8+ (developed on 3.13)
- Standard library only: `hashlib` (SHA-256), `secrets` (secure randomness), big-integer `pow` for modular exponentiation
- No external packages, no build step

## Installation

```bash
git clone https://github.com/arpitgupta369/rsa-accumulator.git
cd rsa-accumulator
python --version   # 3.8 or newer
```

There is nothing to install - the code uses only the standard library.

## Usage

Run the demo:

```bash
python accumulator.py --demo
```

Expected output:

```text
====================================================================
RSA ACCUMULATOR - membership proofs over an unforgeable set
====================================================================
Modulus N   : RSA-2048 challenge (factorization unknown)
              251959084756...20720357 (2048 bits)
Generator g : 361879346155...34475641 (511 bits)

[1] Accumulated 5 elements into ONE value:
    members     = ['alice', 'bob', 'carol', 'dave', 'erin']
    accumulator = 225140512935...90015268 (2048 bits)

[2] Membership proof for 'carol':
    witness  = 176058024847...73881581 (2048 bits)
    verify   = ACCEPT   (expected ACCEPT)

[3] Non-member proof attempt for 'mallory':
    its prime divides the exponent product? False
    (a real witness would need the exact p-th root of A mod N,
     infeasible without factoring N -> strong RSA assumption)
    forged witness verify = REJECT   (expected REJECT)

[4] Dynamic add of 'frank':
    new accumulator = 114080424337...66061722 (2047 bits)
    frank verify (witness = pre-add value) = ACCEPT   (expected ACCEPT)
    carol's OLD witness vs new value       = REJECT   (expected REJECT)
    carol's UPDATED witness vs new value   = ACCEPT   (expected ACCEPT)

All checks passed. Membership proven, non-member rejected,
accumulator and witness updated on a dynamic add.
```

Run the test suite:

```bash
python test_accumulator.py
```

```text
PASS  test_dynamic_add_new_member
PASS  test_hash_to_prime_deterministic
...
10/10 tests passed.
```

Use it as a library:

```python
from accumulator import RSAAccumulator, verify, update_witness

acc = RSAAccumulator()
acc.accumulate(["alice", "bob", "carol"])

w = acc.witness("bob")
print(verify(acc.value, acc.N, "bob", w))       # True
print(verify(acc.value, acc.N, "mallory", w))   # False
```

## Project structure

```text
rsa-accumulator/
|-- accumulator.py        # core: hash-to-prime, Miller-Rabin, RSAAccumulator, --demo
|-- test_accumulator.py   # 10 correctness tests (stdlib only, no pytest needed)
|-- README.md
|-- LICENSE               # MIT
`-- .gitignore
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, and NOT for production use or real funds.**

- The modulus is the public **RSA-2048 challenge number** because its factorization is unknown - perfect for demonstrating the strong RSA assumption without a trusted setup. In production you would run a trusted multi-party setup that destroys the factors, or use a **class group of an imaginary quadratic field** (no trusted setup at all). Do not reuse this fixed `N` for anything real.
- 256-bit primes are used for hash-to-prime to keep the demo fast and readable; this is a documented simplification of the pipeline, not a hardened parameter choice.
- Modular exponentiation and the primality test are **not constant-time** and make no side-channel guarantees.
- The manager holding the element-to-prime map is trusted to issue witnesses honestly; this repo does not implement non-membership proofs, batching (PoKE/NI-PoE), or accumulator zero-knowledge, all of which a real deployment would need.
- Correctness of the demonstrated pipeline is the goal here - treat every number and parameter as a teaching aid, not a security recommendation.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
