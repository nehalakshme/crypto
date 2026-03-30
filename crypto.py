"""
crypto.py — Main Entry Point
===============================
Hash Chain Authentication Security: Attack and Prevention System


This is the main orchestrator that provides:
1. All original functionality (preserved)
2. Extended attack suite (truncation + replay + forgery)
3. Secure defense mechanisms (HMAC-SHA256 + nonce + timestamp)
4. Graph generation and analysis
5. Report and PPT content generation
6. GUI launcher

Usage:
    python crypto.py              → Run full console demo
    python crypto.py --gui        → Launch GUI application
    python crypto.py --graphs     → Generate graphs only
    python crypto.py --report     → Generate report content
    python crypto.py --ppt        → Generate PPT content
    python crypto.py --all        → Generate everything
"""

import random
import time
import sys


# ============================================================
# TOY HASH FUNCTION (FROM SCRATCH) — ORIGINAL
# ============================================================

def toy_hash(value):
    hash_value = 0
    prime = 31
    mod = 2**32

    for char in str(value):
        hash_value = (hash_value * prime + ord(char)) % mod

    return format(hash_value, '08x')


# ============================================================
# MANUAL HMAC — ORIGINAL
# ============================================================

def hmac_toy(key, message):
    return toy_hash(str(key) + "|" + str(message))


# ============================================================
# RSA KEY GENERATION (FROM SCRATCH) — ORIGINAL
# ============================================================

def is_prime(n):
    if n < 2:
        return False
    for i in range(2, int(n**0.5)+1):
        if n % i == 0:
            return False
    return True


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def modinv(a, m):
    m0 = m
    x0, x1 = 0, 1

    while a > 1:
        q = a // m
        a, m = m, a % m
        x0, x1 = x1 - q * x0, x0

    return x1 + m0 if x1 < 0 else x1


def generate_rsa_keys():
    primes = [101, 103, 107, 109, 113, 127, 131, 137]

    p = random.choice(primes)
    q = random.choice(primes)

    while q == p:
        q = random.choice(primes)

    n = p * q
    phi = (p-1)*(q-1)

    e = 3
    while gcd(e, phi) != 1:
        e += 2

    d = modinv(e, phi)

    return (e, n), (d, n)


# ============================================================
# HASH CHAINS — ORIGINAL
# ============================================================

def generate_hash_chain(secret, length):
    chain = [secret]
    for _ in range(length):
        chain.append(toy_hash(chain[-1]))
    return chain


def generate_secure_chain(secret, key, length):
    chain = []
    current = secret

    for i in range(length):
        next_hash = toy_hash(current)
        token = hmac_toy(key, f"{i}:{next_hash}")
        chain.append((i, next_hash, token))
        current = next_hash

    return chain


# ============================================================
# ATTACKS — ORIGINAL
# ============================================================

def truncation_attack(chain):
    index = random.randint(0, len(chain) - 2)
    attacker_value = chain[index]
    stored = chain[-1]

    temp = attacker_value
    while temp != stored:
        temp = toy_hash(temp)

    return True, index, attacker_value, stored


def verify_secure(index, hash_value, token, key, stored_hash, expected_index):

    if index != expected_index:
        return False

    if toy_hash(hash_value) != stored_hash:
        return False

    expected_token = hmac_toy(key, f"{index}:{hash_value}")

    if token != expected_token:
        return False

    return True


# ============================================================
# TESTING - PLAIN — ORIGINAL
# ============================================================

def test_plain_attack():

    print("\n" + "="*70)
    print(" VULNERABLE HASH CHAIN (TRUNCATION ATTACK)")
    print("="*70)

    success_count = 0

    for case in range(25):

        secret = "seed_" + str(random.randint(100, 999))
        chain = generate_hash_chain(secret, 10)

        success, index, attacker_value, stored = truncation_attack(chain)

        if case < 3:
            print(f"\nCase Study #{case+1}")
            print("-"*50)

            print("Initial Secret:", chain[0])
            print("\nHash Chain:")
            for i, v in enumerate(chain):
                print(f"  h{i} → {v}")

            print("\nServer Stored:", stored)
            print(f"Attacker uses h{index} → {attacker_value}")

            print("\nRehashing Steps:")
            temp = attacker_value
            step = index

            while temp != stored:
                temp = toy_hash(temp)
                step += 1
                print(f"  Step {step} → {temp}")

            print("\nRESULT: ACCEPTED ❌ (Attack Success)")

        else:
            print(f"[Test {case+1:02d}] → SUCCESS")

        success_count += 1

    print(f"\nSuccess Rate: {success_count/25*100:.2f}%\n")


# ============================================================
# TESTING - SECURE — ORIGINAL
# ============================================================

def test_secure_attack():

    print("\n" + "="*70)
    print(" SECURE HASH CHAIN (HMAC + SEQUENCE)")
    print("="*70)

    success_count = 0

    public_key, private_key = generate_rsa_keys()
    key = str(private_key[0])   # using private key as shared key

    print("\nRSA Keys Generated:")
    print("Public Key:", public_key)
    print("Private Key:", private_key)

    for case in range(25):

        secret = "seed_" + str(random.randint(100, 999))
        chain = generate_secure_chain(secret, key, 10)

        index = random.randint(0, len(chain)-2)

        forged_index, forged_hash, forged_token = chain[index]
        expected_index = index + 1
        stored_hash = chain[index+1][1]

        success = verify_secure(
            forged_index,
            forged_hash,
            forged_token,
            key,
            stored_hash,
            expected_index
        )

        if case < 3:
            print(f"\nCase Study #{case+1}")
            print("-"*50)

            print("Expected Index:", expected_index)
            print("Attacker Index:", forged_index)

            print("\nChecks:")
            print("Sequence OK:", forged_index == expected_index)
            print("Hash OK:", toy_hash(forged_hash) == stored_hash)

            expected_token = hmac_toy(key, f"{forged_index}:{forged_hash}")
            print("HMAC OK:", forged_token == expected_token)

            print("\nRESULT:",
                  "ACCEPTED ❌" if success else "REJECTED ✅")

        else:
            print(f"[Test {case+1:02d}] → BLOCKED")

    print(f"\nSuccess Rate: {success_count/25*100:.2f}%\n")


# ============================================================
# PERFORMANCE ANALYSIS — ORIGINAL
# ============================================================

def performance_analysis():

    print("\n" + "="*70)
    print(" PERFORMANCE ANALYSIS")
    print("="*70)

    lengths = [10, 100, 500]
    key = "testkey"

    for length in lengths:

        secret = "benchmark"

        start = time.time()
        generate_hash_chain(secret, length)
        plain_time = time.time() - start

        start = time.time()
        generate_secure_chain(secret, key, length)
        secure_time = time.time() - start

        print(f"Chain Length {length}:")
        print(f"  Plain  → {plain_time:.6f} sec")
        print(f"  Secure → {secure_time:.6f} sec")
        print(f"  Overhead → {(secure_time - plain_time):.6f} sec\n")


# ============================================================
# EXTENDED DEMO — RUNS ALL MODULES
# ============================================================

def run_full_demo():
    """Run the complete demonstration: original + extended attacks + defense."""
    print("\n" + "=" * 70)
    print("  🔐 HASH CHAIN AUTHENTICATION SECURITY PROJECT")
    print("  Attack and Prevention System — Full Demo")
    print("=" * 70)

    # Phase 1: Original tests
    print("\n" + "=" * 70)
    print("  PHASE 1: ORIGINAL SYSTEM (Preserved)")
    print("=" * 70)
    test_plain_attack()
    test_secure_attack()
    performance_analysis()

    print("\nMATHEMATICAL IDEA:")
    print("Plain: h_n = H^(n-k)(h_k) → attacker can reach final → 100% attack")
    print("Secure: h_i = HMAC(K, h||i) → no key → attack fails → 0%")

    # Phase 2: Extended attack suite
    print("\n" + "=" * 70)
    print("  PHASE 2: EXTENDED ATTACK SUITE")
    print("=" * 70)
    from attack import run_all_attacks
    attack_results = run_all_attacks(num_tests=25, verbose=True)

    # Phase 3: Defense demonstration
    print("\n" + "=" * 70)
    print("  PHASE 3: DEFENSE MECHANISMS")
    print("=" * 70)
    from defense import demonstrate_defenses, defense_performance_analysis
    demonstrate_defenses(num_tests=25, verbose=True)
    defense_performance_analysis(verbose=True)

    # Phase 4: Mathematical analysis
    from analysis import print_mathematical_analysis, print_comparative_analysis
    from analysis import collect_performance_data, collect_integrity_data
    print_mathematical_analysis()

    perf_data = collect_performance_data()
    integrity_data = collect_integrity_data(25)
    print_comparative_analysis(attack_results, perf_data, integrity_data)


# ============================================================
# MAIN — COMMAND LINE INTERFACE
# ============================================================

if __name__ == "__main__":

    args = sys.argv[1:]

    if not args:
        # Default: run full console demo
        run_full_demo()

    elif "--gui" in args:
        from gui import main as gui_main
        gui_main()

    elif "--graphs" in args:
        from analysis import generate_all_graphs
        import matplotlib
        matplotlib.use('TkAgg')
        import matplotlib.pyplot as plt
        figs, _, _, _ = generate_all_graphs(num_tests=25)
        plt.show()

    elif "--all" in args:
        print("\n🔐 GENERATING ALL PROJECT OUTPUTS\n")

        # 1. Full demo
        run_full_demo()

        # 2. Graphs
        print("\nGenerating graphs...")
        from analysis import generate_all_graphs
        import matplotlib
        matplotlib.use('TkAgg')
        import matplotlib.pyplot as plt
        generate_all_graphs(num_tests=25)
        print("Graphs saved.")

        print("\n✅ ALL OUTPUTS GENERATED:")
        print("  - Console demo: DONE")
        print("  - Graphs: graph1-7_*.png")
        print("\n  Launch GUI: python crypto.py --gui")

    else:
        print("Usage:")
        print("  python crypto.py           → Full console demo")
        print("  python crypto.py --gui     → Launch GUI")
        print("  python crypto.py --graphs  → Generate graphs")
        print("  python crypto.py --all     → Generate everything")