"""
defense.py — Defense Mechanisms for Hash Chain Authentication System
====================================================================
Implements secure authentication mechanisms to prevent:
1. Truncation attacks (via HMAC binding)
2. Replay attacks (via nonce + timestamp freshness)
3. Forgery attacks (via SHA-256 HMAC integrity)

Includes:
- Strong HMAC using hashlib SHA-256
- Proper key derivation
- Nonce generation and tracking
- Timestamp-based freshness validation
- Comprehensive secure chain management
"""

import hashlib
import time
import random
import os


# ============================================================
# CORE HASH FUNCTIONS
# ============================================================

def toy_hash(value):
    """Custom toy hash function — retained from original project."""
    hash_value = 0
    prime = 31
    mod = 2**32
    for char in str(value):
        hash_value = (hash_value * prime + ord(char)) % mod
    return format(hash_value, '08x')


def strong_hmac(key, message):
    """
    HMAC using SHA-256 via hashlib.
    
    Implements: HMAC(K, m) = H((K ^ opad) || H((K ^ ipad) || m))
    
    Using hashlib's built-in for production-grade security while
    maintaining the educational demonstration of the concept.
    """
    key_bytes = str(key).encode('utf-8')
    msg_bytes = str(message).encode('utf-8')

    # SHA-256 block size is 64 bytes
    block_size = 64

    # Key preparation: hash if longer than block size, pad if shorter
    if len(key_bytes) > block_size:
        key_bytes = hashlib.sha256(key_bytes).digest()
    key_bytes = key_bytes.ljust(block_size, b'\x00')

    # Inner and outer padding
    ipad = bytes(k ^ 0x36 for k in key_bytes)
    opad = bytes(k ^ 0x5c for k in key_bytes)

    # HMAC computation: H((K ^ opad) || H((K ^ ipad) || m))
    inner_hash = hashlib.sha256(ipad + msg_bytes).digest()
    hmac_result = hashlib.sha256(opad + inner_hash).hexdigest()

    return hmac_result


# ============================================================
# KEY MANAGEMENT
# ============================================================

def generate_secure_key(bit_size=256):
    """Generate a cryptographically random key."""
    return os.urandom(bit_size // 8).hex()


def derive_session_key(master_key, session_id):
    """Derive a session-specific key from master key and session ID."""
    return hashlib.sha256(f"{master_key}:{session_id}".encode()).hexdigest()


# ============================================================
# RSA KEY GENERATION (Extended with simulated larger keys)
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
    Generate RSA key pairs.
    Supports toy, 1024-simulated, and 2048-simulated strengths.
    """
    prime_sets = {
        "toy": [101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157],
        "1024": [15485863, 15485867, 32452843, 32452867, 49979687, 49979693],
        "2048": [982451653, 982451707, 999999937, 999999893, 899999963, 899999897]
    }
    primes = prime_sets.get(bit_strength, prime_sets["toy"])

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
# SECURE HASH CHAIN — FULL PROTECTION
# ============================================================

class SecureChainManager:
    """
    Manages a secure hash chain with full protection against:
    - Truncation: HMAC binds each element to its position + key
    - Replay: Nonces are tracked and rejected on reuse
    - Forgery: SHA-256 HMAC requires knowledge of secret key
    - Staleness: Timestamps enforce a freshness window
    """

    def __init__(self, key=None, freshness_window=30):
        self.key = key or generate_secure_key()
        self.session_id = format(random.getrandbits(64), '016x')
        self.session_key = derive_session_key(self.key, self.session_id)
        self.used_nonces = set()
        self.freshness_window = freshness_window  # seconds
        self.verified_count = 0
        self.rejected_count = 0
        self.rejection_reasons = {}

    def generate_chain(self, secret, length):
        """Generate a fully protected hash chain."""
        chain = []
        current = secret
        for i in range(length):
            next_hash = toy_hash(current)
            nonce = format(random.getrandbits(64), '016x')
            timestamp = time.time()

            # Build HMAC message with all security-critical fields
            hmac_message = f"{i}:{next_hash}:{nonce}:{timestamp}:{self.session_id}"
            token = strong_hmac(self.session_key, hmac_message)

            chain.append({
                'index': i,
                'hash': next_hash,
                'token': token,
                'nonce': nonce,
                'timestamp': timestamp,
                'session_id': self.session_id
            })
            current = next_hash
        return chain

    def verify_entry(self, entry, stored_hash, expected_index):
        """
        Verify a chain entry with full security checks.
        Returns (success, reason) tuple.
        """
        # 1. Sequence validation — prevents truncation
        if entry['index'] != expected_index:
            self._record_rejection("sequence_mismatch")
            return False, "sequence_mismatch"

        # 2. Hash linkage validation
        if toy_hash(entry['hash']) != stored_hash:
            self._record_rejection("hash_mismatch")
            return False, "hash_mismatch"

        # 3. Session validation
        if entry.get('session_id') != self.session_id:
            self._record_rejection("session_mismatch")
            return False, "session_mismatch"

        # 4. Timestamp freshness — prevents stale replays
        age = abs(time.time() - entry['timestamp'])
        if age > self.freshness_window:
            self._record_rejection("timestamp_expired")
            return False, "timestamp_expired"

        # 5. Nonce check — prevents replay attacks
        if entry['nonce'] in self.used_nonces:
            self._record_rejection("nonce_reused")
            return False, "nonce_reused"

        # 6. HMAC verification — prevents forgery
        hmac_message = f"{entry['index']}:{entry['hash']}:{entry['nonce']}:{entry['timestamp']}:{self.session_id}"
        expected_token = strong_hmac(self.session_key, hmac_message)
        if entry['token'] != expected_token:
            self._record_rejection("hmac_invalid")
            return False, "hmac_invalid"

        # All checks passed
        self.used_nonces.add(entry['nonce'])
        self.verified_count += 1
        return True, "verified"

    def _record_rejection(self, reason):
        """Track rejection statistics."""
        self.rejected_count += 1
        self.rejection_reasons[reason] = self.rejection_reasons.get(reason, 0) + 1

    def get_stats(self):
        """Return verification statistics."""
        total = self.verified_count + self.rejected_count
        return {
            'total_attempts': total,
            'verified': self.verified_count,
            'rejected': self.rejected_count,
            'rejection_reasons': dict(self.rejection_reasons),
            'integrity_rate': (self.verified_count / total * 100) if total > 0 else 0
        }


# ============================================================
# PLAIN HASH CHAIN (VULNERABLE) — for comparison
# ============================================================

def generate_plain_chain(secret, length):
    """Generate a plain (vulnerable) hash chain."""
    chain = [secret]
    for _ in range(length):
        chain.append(toy_hash(chain[-1]))
    return chain


# ============================================================
# DEFENSE DEMONSTRATION TESTS
# ============================================================

def demonstrate_defenses(num_tests=25, verbose=True):
    """
    Demonstrate all defense mechanisms working together.
    Tests legitimate authentication followed by attack attempts.
    """
    results = {
        'legitimate_auth': {'success': 0, 'fail': 0},
        'truncation_blocked': {'success': 0, 'fail': 0},
        'replay_blocked': {'success': 0, 'fail': 0},
        'forgery_blocked': {'success': 0, 'fail': 0},
    }

    if verbose:
        print("\n" + "=" * 70)
        print("  🛡️  DEFENSE MECHANISM DEMONSTRATION")
        print("=" * 70)

    for case in range(num_tests):
        manager = SecureChainManager(freshness_window=30)
        secret = "seed_" + str(random.randint(100, 9999))
        chain_len = random.randint(5, 15)
        chain = manager.generate_chain(secret, chain_len)

        # --- Test 1: Legitimate authentication should PASS ---
        if len(chain) >= 2:
            entry = chain[0]
            stored_hash = chain[1]['hash']
            success, reason = manager.verify_entry(entry, stored_hash, 0)
            if success:
                results['legitimate_auth']['success'] += 1
            else:
                results['legitimate_auth']['fail'] += 1

        # --- Test 2: Truncation attempt — wrong index ---
        if len(chain) >= 3:
            entry = chain[0].copy()
            stored_hash = chain[2]['hash']
            success, reason = manager.verify_entry(entry, stored_hash, 2)
            if not success:
                results['truncation_blocked']['success'] += 1
            else:
                results['truncation_blocked']['fail'] += 1

        # --- Test 3: Replay attempt — reuse nonce ---
        if len(chain) >= 2:
            # Re-submit the same entry that was already verified
            entry = chain[0]
            stored_hash = chain[1]['hash']
            success, reason = manager.verify_entry(entry, stored_hash, 0)
            if not success and reason == "nonce_reused":
                results['replay_blocked']['success'] += 1
            else:
                results['replay_blocked']['fail'] += 1

        # --- Test 4: Forgery attempt — wrong key ---
        if len(chain) >= 2:
            fake_manager = SecureChainManager()  # different key
            fake_chain = fake_manager.generate_chain(secret, chain_len)
            forged_entry = fake_chain[0]
            stored_hash = chain[1]['hash']
            success, reason = manager.verify_entry(forged_entry, stored_hash, 0)
            if not success:
                results['forgery_blocked']['success'] += 1
            else:
                results['forgery_blocked']['fail'] += 1

        if verbose and case < 3:
            print(f"\n  Case #{case+1}")
            print(f"  {'-'*50}")
            stats = manager.get_stats()
            print(f"  Legitimate Auth:    {'✅ PASS' if results['legitimate_auth']['success'] > case else '❌ FAIL'}")
            print(f"  Truncation Block:   {'✅ BLOCKED' if results['truncation_blocked']['success'] > case else '❌ PASSED'}")
            print(f"  Replay Block:       {'✅ BLOCKED' if results['replay_blocked']['success'] > case else '❌ PASSED'}")
            print(f"  Forgery Block:      {'✅ BLOCKED' if results['forgery_blocked']['success'] > case else '❌ PASSED'}")

    if verbose:
        print(f"\n  {'Defense Test':<25} {'Blocked/Passed':>14} {'Rate':>8}")
        print(f"  {'-'*25} {'-'*14} {'-'*8}")
        for name, data in results.items():
            total = data['success'] + data['fail']
            rate = data['success'] / total * 100 if total > 0 else 0
            print(f"  {name:<25} {data['success']:>6}/{total:<6} {rate:>6.1f}%")

    return results


# ============================================================
# PERFORMANCE COMPARISON ACROSS KEY SIZES
# ============================================================

def defense_performance_analysis(verbose=True):
    """Measure defense overhead across different key sizes and chain lengths."""
    results = []

    if verbose:
        print("\n" + "=" * 70)
        print("  📐 DEFENSE PERFORMANCE ANALYSIS")
        print("=" * 70)

    key_sizes = ["toy", "1024", "2048"]
    chain_lengths = [10, 50, 100, 200, 500]

    for key_size in key_sizes:
        for length in chain_lengths:
            pub, priv = generate_rsa_keys(key_size)
            key = str(priv[0])

            # Plain chain
            start = time.time()
            plain = generate_plain_chain("benchmark", length)
            plain_time = time.time() - start

            # Secure chain
            manager = SecureChainManager(key=key)
            start = time.time()
            secure = manager.generate_chain("benchmark", length)
            secure_time = time.time() - start

            overhead = secure_time - plain_time
            overhead_pct = (overhead / plain_time * 100) if plain_time > 0 else 0

            entry = {
                'key_size': key_size,
                'chain_length': length,
                'plain_time': plain_time,
                'secure_time': secure_time,
                'overhead': overhead,
                'overhead_pct': overhead_pct
            }
            results.append(entry)

            if verbose:
                print(f"  Key={key_size:>4s} Chain={length:>4d}: "
                      f"Plain={plain_time:.6f}s  Secure={secure_time:.6f}s  "
                      f"Overhead={overhead:.6f}s ({overhead_pct:.1f}%)")

    return results


# ============================================================
# STANDALONE EXECUTION
# ============================================================

if __name__ == "__main__":
    print("\n🛡️  HASH CHAIN DEFENSE MODULE\n")
    demonstrate_defenses(num_tests=25, verbose=True)
    defense_performance_analysis(verbose=True)
