# Hash Chain Authentication Security: Attack and Prevention System

---

## Project Structure

```
cryptoproject/
├── crypto.py           # Main entry point + original code (preserved)
├── attack.py           # Attack implementations (truncation, replay, forgery)
├── defense.py          # Defense mechanisms (HMAC-SHA256, nonce, timestamp)
├── analysis.py         # Performance analysis + 7 graph generators
├── gui.py              # Tkinter GUI application
└── README.md           # This file
```

---

## Requirements

- **Python 3.7+**
- **matplotlib** (for graph generation)
- **tkinter** (included with Python on Windows)

### Install matplotlib

```bash
pip install matplotlib
```

---

## Step-by-Step Execution Instructions

### 1. Run Full Console Demo (All attacks + defense + analysis)

```bash
python crypto.py
```

This runs:

- Original plain chain attack tests (25 cases)
- Original secure chain tests (25 cases)
- Original performance analysis
- Extended attacks (truncation + replay + forgery) on both plain and secure chains
- Defense mechanism demonstration
- Mathematical analysis
- Comparative analysis

### 2. Launch the GUI Application

```bash
python crypto.py --gui
```

Or directly:

```bash
python gui.py
```

**GUI Features:**

- **Generate Keys** — Creates RSA key pair with selectable strength
- **Run Truncation/Replay/Forgery Attack** — Executes individual attacks
- **Run ALL Attacks** — Full attack suite on both vulnerable and secure chains
- **Apply Prevention & Test** — Demonstrates defense mechanisms
- **Show Graphs** — Generates and displays 7 analytical graphs
- **Mathematical Analysis** — Displays proofs and complexity discussion
- **Comparative Analysis** — Shows comparison tables

**Color coding:**

- 🔴 RED = Vulnerable / Attack succeeded
- 🟢 GREEN = Secure / Attack blocked
- 🟡 YELLOW = Metrics and rates

### 3. Generate Graphs Only

```bash
python crypto.py --graphs
```

Or directly:

```bash
python analysis.py
```

Generates 7 PNG files:

1. `graph1_attack_success_rates.png` — Before vs After prevention
2. `graph2_time_vs_chain_length.png` — Performance scaling
3. `graph3_integrity_confidentiality.png` — Security metrics
4. `graph4_attack_vs_prevention_overhead.png` — Time overhead
5. `graph5_resource_usage.png` — Memory usage
6. `graph6_attack_comparison.png` — Comprehensive comparison
7. `graph7_time_vs_key_size.png` — Key size impact

### 4. Generate Everything

```bash
python crypto.py --all
```

Runs the complete demo and generates all graphs.

---

## Individual Module Execution

Each module can also be run independently:

```bash
python attack.py       # Run all attacks standalone
python defense.py      # Run defense demo standalone
python analysis.py     # Generate all graphs standalone
python gui.py          # Launch GUI standalone
```

---

## Attack Summary

| Attack Type | Plain Chain | Secure Chain | Method of Prevention          |
| ----------- | ----------- | ------------ | ----------------------------- |
| Truncation  | 100%        | 0%           | HMAC binding + Sequence check |
| Replay      | 100%        | 0%           | Nonce tracking + Timestamps   |
| Forgery     | 100%        | 0%           | SHA-256 HMAC integrity        |

---

## Key Components

### Attacks (attack.py)

- **Truncation**: Exploits `h_n = H^(n-k)(h_k)` — computes forward from any intermediate value
- **Replay**: Captures and re-sends valid authentication tokens
- **Forgery**: Modifies chain elements without integrity detection

### Defenses (defense.py)

- **HMAC-SHA256**: Binds each token to position + content + session
- **Nonce Protection**: 64-bit random nonce per token, tracked for reuse
- **Timestamp Freshness**: 30-second validity window
- **Sequence Validation**: Prevents out-of-order token usage
- **Session Binding**: Prevents cross-session attacks

### Analysis (analysis.py)

- 7 publication-quality graphs using matplotlib
- Mathematical proofs for attack viability and defense effectiveness
- Comparative analysis against HOTP/TOTP standards
- Complexity discussion

---

## Technologies Used

- Python 3 (standard library)
- `hashlib` — SHA-256 for strong HMAC
- `matplotlib` — Graph generation
- `tkinter` — GUI framework
- `os` — Secure random key generation
