"""
attack.py — Attack Implementations for Hash Chain Authentication System
========================================================================
Implements three categories of attacks against hash chain authentication:
1. Truncation Attack — exploits hash chain transitivity
2. Replay Attack — reuses previously captured valid tokens
3. Forgery / Tampering Attack — modifies chain elements to bypass verification
"""

import random
import time
import hashlib


# ============================================================
# TOY HASH FUNCTION (shared across modules)
# ============================================================

def toy_hash(value):
    """Custom toy hash function using polynomial rolling hash."""
    hash_value = 0
    prime = 31
    mod = 2**32
    for char in str(value):
        hash_value = (hash_value * prime + ord(char)) % mod
    return format(hash_value, '08x')


def hmac_toy(key, message):
    """Simple HMAC using toy hash — vulnerable version."""
    return toy_hash(str(key) + "|" + str(message))


# ============================================================
# RSA KEY GENERATION (small primes for toy demonstration)
# ============================================================

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def modinv(a, m):
    m0 = m
    x0, x1 = 0, 1
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        a, m = m, a % m
        x0, x1 = x1 - q * x0, x0
    return x1 + m0 if x1 < 0 else x1


def generate_rsa_keys(bit_strength="toy"):
    """
    Generate RSA keys.
    bit_strength: "toy" (small primes), "1024" (simulated), "2048" (simulated)
    """
    if bit_strength == "toy":
        primes = [101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157]
        p = random.choice(primes)
        q = random.choice(primes)
        while q == p:
            q = random.choice(primes)
    elif bit_strength == "1024":
        # Simulated larger primes for performance testing
        primes = [15485863, 15485867, 32452843, 32452867, 49979687, 49979693]
        p = random.choice(primes)
        q = random.choice(primes)
        while q == p:
            q = random.choice(primes)
    elif bit_strength == "2048":
        primes = [982451653, 982451707, 999999937, 999999893, 899999963, 899999897]
        p = random.choice(primes)
        q = random.choice(primes)
        while q == p:
            q = random.choice(primes)
    else:
        primes = [101, 103, 107, 109, 113, 127, 131, 137]
        p = random.choice(primes)
        q = random.choice(primes)
        while q == p:
            q = random.choice(primes)

    n = p * q
    phi = (p - 1) * (q - 1)
    e = 3
    while gcd(e, phi) != 1:
        e += 2
    d = modinv(e, phi)
    return (e, n), (d, n)


# ============================================================
# HASH CHAIN GENERATION — VULNERABLE (PLAIN)
# ============================================================

def generate_hash_chain(secret, length):
    """Generate a plain hash chain: h0 = secret, h_{i+1} = H(h_i)."""
    chain = [secret]
    for _ in range(length):
        chain.append(toy_hash(chain[-1]))
    return chain


# ============================================================
# HASH CHAIN GENERATION — SECURE (HMAC + SEQUENCE + NONCE + TIMESTAMP)
# ============================================================

def generate_secure_chain(secret, key, length):
    """
    Generate a secure hash chain with:
    - HMAC authentication (SHA-256 based)
    - Sequence numbering
    - Nonce for replay protection
    - Timestamp for freshness
    """
    chain = []
    current = secret
    for i in range(length):
        next_hash = toy_hash(current)
        nonce = format(random.getrandbits(64), '016x')
        timestamp = time.time()
        # Strong HMAC using hashlib SHA-256
        hmac_input = f"{i}:{next_hash}:{nonce}:{timestamp}"
        token = hashlib.sha256((str(key) + "|" + hmac_input).encode()).hexdigest()
        chain.append({
            'index': i,
            'hash': next_hash,
            'token': token,
            'nonce': nonce,
            'timestamp': timestamp
        })
        current = next_hash
    return chain


# ============================================================
# ATTACK 1: TRUNCATION ATTACK
# ============================================================

def truncation_attack(chain):
    """
    Truncation Attack on plain hash chain.
    
    Mathematical basis:
        h_n = H^(n-k)(h_k)
    An attacker who knows h_k (any intermediate value) can compute
    all subsequent values up to h_n by repeatedly applying H.
    
    This works because the plain hash chain has NO authentication
    on individual elements — only the final hash is stored.
    
    Returns: (success, index_used, attacker_value, stored_value, steps)
    """
    if len(chain) < 2:
        return False, -1, None, None, 0

    index = random.randint(0, len(chain) - 2)
    attacker_value = chain[index]
    stored = chain[-1]

    temp = attacker_value
    steps = 0
    max_steps = len(chain) * 2  # safety bound

    while temp != stored and steps < max_steps:
        temp = toy_hash(temp)
        steps += 1

    success = (temp == stored)
    return success, index, attacker_value, stored, steps


# ============================================================
# ATTACK 2: REPLAY ATTACK
# ============================================================

def replay_attack(captured_tokens, target_index):
    """
    Replay Attack: Reuse a previously captured valid authentication token.
    
    In a system WITHOUT nonce/timestamp protection, an attacker can:
    1. Capture a valid (index, hash, token) tuple during legitimate auth
    2. Re-send the same tuple later to authenticate again
    
    This simulates capturing tokens and replaying them.
    
    Returns: (success, replayed_token_info)
    """
    if not captured_tokens:
        return False, None

    # Attacker captures a token from a previous session
    if target_index < len(captured_tokens):
        replayed = captured_tokens[target_index]
        # In a vulnerable system without replay protection, this succeeds
        return True, replayed
    return False, None


def replay_attack_on_plain_chain(chain, key):
    """
    Full replay attack scenario on a plain HMAC chain (no nonce/timestamp).
    Captures tokens from one session and replays in another.
    """
    # Generate tokens for plain HMAC chain (vulnerable — no nonce/timestamp)
    captured = []
    current = chain[0]
    for i in range(len(chain) - 1):
        next_hash = toy_hash(current)
        token = hmac_toy(key, f"{i}:{next_hash}")
        captured.append({
            'index': i,
            'hash': next_hash,
            'token': token
        })
        current = next_hash

    # Attacker replays a random captured token
    target = random.randint(0, len(captured) - 1)
    success, replayed = replay_attack(captured, target)

    # Verify the replayed token (vulnerable system accepts it)
    if replayed:
        expected_token = hmac_toy(key, f"{replayed['index']}:{replayed['hash']}")
        verified = (replayed['token'] == expected_token)
        return verified, replayed
    return False, None


# ============================================================
# ATTACK 3: FORGERY / TAMPERING ATTACK
# ============================================================

def forgery_attack_plain(chain):
    """
    Forgery Attack on plain hash chain.
    
    The attacker modifies an intermediate hash value and attempts
    to pass verification. Since the plain chain has no integrity
    check beyond hash linkage, the attacker can:
    1. Take a valid chain element
    2. Compute forward from it with a tampered starting point
    3. If the chain only checks the final element, forgery succeeds
    
    Returns: (success, forged_value, method)
    """
    if len(chain) < 3:
        return False, None, "chain too short"

    # Method 1: Use intermediate value directly (works because no HMAC)
    index = random.randint(1, len(chain) - 2)
    forged_value = chain[index]
    stored = chain[-1]

    # Recompute from intermediate to final
    temp = forged_value
    while temp != stored:
        temp = toy_hash(temp)

    success = (temp == stored)
    return success, forged_value, "intermediate_recomputation"


def forgery_attack_hmac(chain_entry, key_guess):
    """
    Forgery Attack on HMAC-protected chain.
    
    Attacker tries to forge a valid token without knowing the key.
    This should FAIL because HMAC requires the secret key.
    
    Returns: (success, forged_token)
    """
    entry = chain_entry
    # Attacker guesses a key and tries to forge
    forged_token = hmac_toy(key_guess, f"{entry['index']}:{entry['hash']}")
    return forged_token == entry['token'], forged_token


def forgery_attack_secure(chain_entry, key_guess):
    """
    Forgery Attack on secure chain (SHA-256 HMAC + nonce + timestamp).
    Attacker tries to forge a valid token without the real key.
    This should FAIL.
    """
    entry = chain_entry
    hmac_input = f"{entry['index']}:{entry['hash']}:{entry['nonce']}:{entry['timestamp']}"
    forged_token = hashlib.sha256((str(key_guess) + "|" + hmac_input).encode()).hexdigest()
    return forged_token == entry['token'], forged_token


# ============================================================
# VERIFICATION FUNCTIONS
# ============================================================

def verify_plain(chain, attacker_hash, stored_hash):
    """Verify in plain chain: just check if rehashing reaches stored hash."""
    temp = attacker_hash
    max_steps = 1000
    steps = 0
    while temp != stored_hash and steps < max_steps:
        temp = toy_hash(temp)
        steps += 1
    return temp == stored_hash


def verify_secure(entry, key, stored_hash, expected_index, used_nonces=None):
    """
    Secure verification with:
    - Sequence validation
    - HMAC verification (SHA-256)
    - Nonce replay check
    - Timestamp freshness check (30-second window)
    """
    # Check sequence number
    if entry['index'] != expected_index:
        return False, "sequence_mismatch"

    # Check hash linkage
    if toy_hash(entry['hash']) != stored_hash:
        return False, "hash_mismatch"

    # Check timestamp freshness (30 second window)
    if abs(time.time() - entry['timestamp']) > 30:
        return False, "timestamp_expired"

    # Check nonce for replay
    if used_nonces is not None:
        if entry['nonce'] in used_nonces:
            return False, "nonce_reused"
        used_nonces.add(entry['nonce'])

    # Verify HMAC token
    hmac_input = f"{entry['index']}:{entry['hash']}:{entry['nonce']}:{entry['timestamp']}"
    expected_token = hashlib.sha256((str(key) + "|" + hmac_input).encode()).hexdigest()
    if entry['token'] != expected_token:
        return False, "hmac_invalid"

    return True, "verified"


# ============================================================
# RUN ALL ATTACKS — 25 TEST CASES EACH
# ============================================================

def run_truncation_tests(num_tests=25, verbose=True):
    """Run truncation attack test suite."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  ATTACK 1: TRUNCATION ATTACK ON PLAIN HASH CHAIN")
        print("=" * 70)

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        chain = generate_hash_chain(secret, chain_len)

        start = time.time()
        success, index, attacker_val, stored, steps = truncation_attack(chain)
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'secret': secret,
            'chain_length': chain_len,
            'success': success,
            'index_used': index,
            'steps': steps,
            'time': elapsed
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Secret: {secret}, Chain Length: {chain_len}")
                print(f"  Attacker used index {index}, Value: {attacker_val}")
                print(f"  Steps to reach stored: {steps}")
                print(f"  Result: {'ACCEPTED ❌ (Vulnerable)' if success else 'BLOCKED ✅'}")
            else:
                status = "SUCCESS" if success else "BLOCKED"
                print(f"  [Test {case+1:02d}] Chain={chain_len:2d} → {status}")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Truncation Attack Success Rate: {rate:.1f}%")
        print(f"  Average Time: {sum(results['times'])/len(results['times']):.6f} sec")

    return results


def run_replay_tests(num_tests=25, verbose=True):
    """Run replay attack test suite."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  ATTACK 2: REPLAY ATTACK")
        print("=" * 70)

    pub, priv = generate_rsa_keys()
    key = str(priv[0])

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        chain = generate_hash_chain(secret, chain_len)

        start = time.time()
        success, replayed = replay_attack_on_plain_chain(chain, key)
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'secret': secret,
            'chain_length': chain_len,
            'success': success,
            'time': elapsed,
            'replayed_index': replayed['index'] if replayed else None
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Captured token at index {replayed['index'] if replayed else 'N/A'}")
                print(f"  Replayed hash: {replayed['hash'] if replayed else 'N/A'}")
                print(f"  Result: {'ACCEPTED ❌ (Vulnerable)' if success else 'BLOCKED ✅'}")
            else:
                status = "SUCCESS" if success else "BLOCKED"
                print(f"  [Test {case+1:02d}] Chain={chain_len:2d} → {status}")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Replay Attack Success Rate: {rate:.1f}%")
        print(f"  Average Time: {sum(results['times'])/len(results['times']):.6f} sec")

    return results


def run_forgery_tests(num_tests=25, verbose=True):
    """Run forgery/tampering attack test suite."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  ATTACK 3: FORGERY / TAMPERING ATTACK ON PLAIN CHAIN")
        print("=" * 70)

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        chain = generate_hash_chain(secret, chain_len)

        start = time.time()
        success, forged, method = forgery_attack_plain(chain)
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'secret': secret,
            'chain_length': chain_len,
            'success': success,
            'method': method,
            'time': elapsed
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Method: {method}")
                print(f"  Forged value: {forged}")
                print(f"  Result: {'ACCEPTED ❌ (Vulnerable)' if success else 'BLOCKED ✅'}")
            else:
                status = "SUCCESS" if success else "BLOCKED"
                print(f"  [Test {case+1:02d}] Chain={chain_len:2d} → {status}")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Forgery Attack Success Rate: {rate:.1f}%")
        print(f"  Average Time: {sum(results['times'])/len(results['times']):.6f} sec")

    return results


# ============================================================
# RUN ATTACKS AGAINST SECURE CHAIN — 25 TEST CASES EACH
# ============================================================

def run_truncation_on_secure_tests(num_tests=25, verbose=True):
    """Attempt truncation attack logic on secure chain."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  TRUNCATION ATTACK vs SECURE CHAIN")
        print("=" * 70)

    pub, priv = generate_rsa_keys()
    key = str(priv[0])

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        secure_chain = generate_secure_chain(secret, key, chain_len)
        used_nonces = set()

        # Attacker tries to use an earlier chain entry at a later position
        if len(secure_chain) < 2:
            results['fail'] += 1
            continue

        attacker_idx = random.randint(0, len(secure_chain) - 2)
        target_idx = attacker_idx + 1  # pretend to be next in sequence

        entry = secure_chain[attacker_idx]
        if target_idx < len(secure_chain):
            stored_hash = secure_chain[target_idx]['hash']
        else:
            stored_hash = secure_chain[-1]['hash']

        start = time.time()
        success, reason = verify_secure(entry, key, stored_hash, target_idx, used_nonces)
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'success': success,
            'reason': reason,
            'time': elapsed
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Attacker index: {attacker_idx}, Target: {target_idx}")
                print(f"  Result: {'ACCEPTED ❌' if success else f'BLOCKED ✅ ({reason})'}")
            else:
                status = "PASSED" if success else "BLOCKED"
                print(f"  [Test {case+1:02d}] → {status} ({reason})")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Attack Success Rate on Secure Chain: {rate:.1f}%")

    return results


def run_replay_on_secure_tests(num_tests=25, verbose=True):
    """Attempt replay attack on secure chain with nonce/timestamp protection."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  REPLAY ATTACK vs SECURE CHAIN")
        print("=" * 70)

    pub, priv = generate_rsa_keys()
    key = str(priv[0])

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        secure_chain = generate_secure_chain(secret, key, chain_len)

        used_nonces = set()

        # First, legitimately verify an entry (recording nonce)
        legit_idx = random.randint(0, len(secure_chain) - 2)
        entry = secure_chain[legit_idx]
        stored_hash = secure_chain[legit_idx + 1]['hash'] if legit_idx + 1 < len(secure_chain) else toy_hash(entry['hash'])

        # Legitimate verification
        verify_secure(entry, key, stored_hash, legit_idx, used_nonces)

        # Now attacker replays the SAME entry
        start = time.time()
        success, reason = verify_secure(entry, key, stored_hash, legit_idx, used_nonces)
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'success': success,
            'reason': reason,
            'time': elapsed
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Replayed entry at index {legit_idx}")
                print(f"  Nonce: {entry['nonce']}")
                print(f"  Result: {'ACCEPTED ❌' if success else f'BLOCKED ✅ ({reason})'}")
            else:
                status = "PASSED" if success else "BLOCKED"
                print(f"  [Test {case+1:02d}] → {status} ({reason})")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Replay Attack Success Rate on Secure Chain: {rate:.1f}%")

    return results


def run_forgery_on_secure_tests(num_tests=25, verbose=True):
    """Attempt forgery attack on secure chain."""
    results = {'success': 0, 'fail': 0, 'details': [], 'times': []}

    if verbose:
        print("\n" + "=" * 70)
        print("  FORGERY ATTACK vs SECURE CHAIN")
        print("=" * 70)

    pub, priv = generate_rsa_keys()
    key = str(priv[0])

    for case in range(num_tests):
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 20)
        secure_chain = generate_secure_chain(secret, key, chain_len)

        # Attacker tries random keys to forge HMAC
        fake_keys = [str(random.randint(1, 99999)) for _ in range(5)]

        start = time.time()
        attack_success = False
        for fake_key in fake_keys:
            idx = random.randint(0, len(secure_chain) - 1)
            success, _ = forgery_attack_secure(secure_chain[idx], fake_key)
            if success:
                attack_success = True
                break
        elapsed = time.time() - start

        results['times'].append(elapsed)

        if attack_success:
            results['success'] += 1
        else:
            results['fail'] += 1

        detail = {
            'case': case + 1,
            'success': attack_success,
            'keys_tried': len(fake_keys),
            'time': elapsed
        }
        results['details'].append(detail)

        if verbose:
            if case < 3:
                print(f"\n  Case #{case+1}")
                print(f"  {'-'*50}")
                print(f"  Keys tried: {len(fake_keys)}")
                print(f"  Result: {'FORGED ❌' if attack_success else 'BLOCKED ✅'}")
            else:
                status = "FORGED" if attack_success else "BLOCKED"
                print(f"  [Test {case+1:02d}] → {status}")

    rate = results['success'] / num_tests * 100
    results['success_rate'] = rate

    if verbose:
        print(f"\n  Forgery Attack Success Rate on Secure Chain: {rate:.1f}%")

    return results


# ============================================================
# MASTER TEST RUNNER
# ============================================================

def run_all_attacks(num_tests=25, verbose=True):
    """Run all attack test suites and return consolidated results."""
    all_results = {}

    if verbose:
        print("\n" + "=" * 70)
        print("  ⚔️  RUNNING ALL ATTACKS — VULNERABLE CHAIN")
        print("=" * 70)

    all_results['truncation_plain'] = run_truncation_tests(num_tests, verbose)
    all_results['replay_plain'] = run_replay_tests(num_tests, verbose)
    all_results['forgery_plain'] = run_forgery_tests(num_tests, verbose)

    if verbose:
        print("\n" + "=" * 70)
        print("  🛡️  RUNNING ALL ATTACKS — SECURE CHAIN")
        print("=" * 70)

    all_results['truncation_secure'] = run_truncation_on_secure_tests(num_tests, verbose)
    all_results['replay_secure'] = run_replay_on_secure_tests(num_tests, verbose)
    all_results['forgery_secure'] = run_forgery_on_secure_tests(num_tests, verbose)

    if verbose:
        print("\n" + "=" * 70)
        print("  📊 CONSOLIDATED RESULTS")
        print("=" * 70)
        print(f"\n  {'Attack':<25} {'Plain Chain':>12} {'Secure Chain':>14}")
        print(f"  {'-'*25} {'-'*12} {'-'*14}")
        print(f"  {'Truncation':<25} {all_results['truncation_plain']['success_rate']:>10.1f}% {all_results['truncation_secure']['success_rate']:>12.1f}%")
        print(f"  {'Replay':<25} {all_results['replay_plain']['success_rate']:>10.1f}% {all_results['replay_secure']['success_rate']:>12.1f}%")
        print(f"  {'Forgery':<25} {all_results['forgery_plain']['success_rate']:>10.1f}% {all_results['forgery_secure']['success_rate']:>12.1f}%")

    return all_results


# ============================================================
# STANDALONE EXECUTION
# ============================================================

if __name__ == "__main__":
    print("\n🔐 HASH CHAIN ATTACK MODULE\n")
    results = run_all_attacks(num_tests=25, verbose=True)
