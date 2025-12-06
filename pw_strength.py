#!/usr/bin/env python3
"""
pw_improved.py

Improvements:
- Loads common_passwords.txt (exact-match detection) but still computes entropy.
- Detects sequential patterns, repeated substrings, dictionary substrings.
- Applies penalties but reports everything in debug/verbose mode.
- Includes a small passphrase generator and a simple self-test.

Usage:
    python pw_improved.py          # interactive prompt
    python pw_improved.py --debug  # show detailed diagnostics
    python pw_improved.py --gen    # generate a sample strong passphrase
    python pw_improved.py --test   # run built-in quick tests
"""

import argparse
import math
import random
import re
from pathlib import Path

COMMON_FILE = "common_passwords.txt"

# small wordlist for passphrase generation (expandable)
WORDLIST = [
    "correct","horse","battery","staple","yellow","river","mountain","silent",
    "coffee","window","planet","rocket","garden","ocean","mirror","freedom",
    "python","cipher","stellar","galaxy","forest","orange","violet","pepper"
]

COMMON_SUBSTRINGS = [
    "password", "qwerty", "admin", "letmein", "welcome", "login", "user", "pass", "1234", "abcd"
]

SEQUENTIAL_CHUNKS = [
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789",
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'", 
    "zxcvbnm,./"
]

def load_common_passwords(path=COMMON_FILE, debug=False):
    p = Path(path)
    if not p.exists():
        if debug:
            print(f"[INFO] {path} not found. Running without common-list.")
        return set()
    out = set()
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w:
                out.add(w.lower())
    if debug:
        print(f"[INFO] Loaded {len(out)} common-password entries from {p.resolve()}")
    return out

def char_classes(password):
    return {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^\w\s]", password)),
        "spaces": bool(re.search(r"\s", password)),
    }

def pool_size_from_classes(classes):
    pool = 0
    if classes["lower"]: pool += 26
    if classes["upper"]: pool += 26
    if classes["digits"]: pool += 10
    if classes["symbols"]: pool += 32
    # spaces not counted in pool (not recommended)
    return pool

def has_sequential_pattern(password, min_len=4):
    s = password
    for chunk in SEQUENTIAL_CHUNKS:
        for i in range(len(chunk) - min_len + 1):
            seq = chunk[i:i+min_len]
            if seq in s or seq[::-1] in s:
                return True, seq
    return False, None

def repeated_substring_info(password):
    s = password
    n = len(s)
    for l in range(1, n//2 + 1):
        if n % l == 0:
            if s == s[:l] * (n//l):
                return True, s[:l]
    return False, None

def dictionary_substring(password):
    lower = password.lower()
    found = [sub for sub in COMMON_SUBSTRINGS if sub in lower]
    return found

def estimate_entropy_raw(password):
    """Base entropy estimate (before penalties)"""
    classes = char_classes(password)
    pool = pool_size_from_classes(classes)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)

def apply_penalties(password, entropy):
    """Return (final_entropy, penalties list)"""
    penalties = []
    final = entropy

    # single-char repeated
    if len(password) > 0 and len(set(password)) == 1:
        penalties.append(("single_char_repeat", "All chars identical — very weak"))
        final *= 0.2

    # digits-only sequences penalized
    if password.isdigit() and len(password) >= 4:
        penalties.append(("digits_only", "Digits-only serial"))
        final *= 0.6

    # sequential patterns
    seq_found, seq = has_sequential_pattern(password, min_len=4)
    if seq_found:
        penalties.append(("sequential", f"Contains sequential pattern '{seq}'"))
        final *= 0.7

    # repeated-substring
    rep_found, rep = repeated_substring_info(password)
    if rep_found:
        penalties.append(("repeated_substring", f"Repeated substring '{rep}'"))
        final *= 0.7

    # dictionary substrings reduce effective entropy (cap)
    dict_found = dictionary_substring(password)
    if dict_found:
        penalties.append(("dictionary_substring", f"Contains dictionary-like substrings {dict_found}"))
        final = min(final, 20.0)

    return max(final, 0.0), penalties

def rating_from_entropy(e):
    if e >= 80:
        return "Very Strong"
    if e >= 60:
        return "Strong"
    if e >= 36:
        return "Fair"
    if e >= 28:
        return "Weak"
    return "Very Weak"

def suggestions(password, entropy, common_flag, penalties):
    out = []
    if common_flag:
        out.append("This password appears in a common-password list. Choose a completely different password or use a long passphrase.")
        # strong immediate suggestions below too
    if len(password) < 12:
        out.append("Increase length — aim for 12+ characters or use a multi-word passphrase.")
    if not re.search(r"[A-Z]", password):
        out.append("Add uppercase letters.")
    if not re.search(r"[a-z]", password):
        out.append("Add lowercase letters.")
    if not re.search(r"\d", password):
        out.append("Add digits.")
    if not re.search(r"[^\w\s]", password):
        out.append("Add symbols like !@#$% (if allowed).")
    for code, msg in penalties:
        if code == "sequential":
            out.append("Avoid sequences like 'abcd', '1234', or keyboard rows like 'qwerty'.")
        if code == "single_char_repeat":
            out.append("Avoid repeating the same character many times.")
        if code == "repeated_substring":
            out.append("Avoid repeated patterns like 'abcabc' or '1212'.")
        if code == "dictionary_substring":
            out.append("Avoid using common words or simple dictionary substrings.")
    if not out:
        out.append("Looks good. Consider a password manager or a long passphrase.")
    return out

def generate_passphrase(num_words=4):
    return "-".join(random.choice(WORDLIST) for _ in range(num_words))

def analyze_password(pw, common_set=None, debug=False):
    if common_set is None:
        common_set = set()
    normalized = pw.lower()

    # Exact-match common check
    is_common = normalized in common_set

    # Raw entropy
    raw_entropy = estimate_entropy_raw(pw)

    # Apply penalties
    final_entropy, penalties = apply_penalties(pw, raw_entropy)

    # If common password, we still keep final_entropy but mark flag
    if is_common and ("common_password" not in [p[0] for p in penalties]):
        penalties.insert(0, ("common_password", "Exact match in provided common-password list"))

    rating = rating_from_entropy(final_entropy)

    # dictionary substrings found
    dict_found = dictionary_substring(pw)

    # assemble results
    res = {
        "password": pw,
        "normalized": normalized,
        "is_common": is_common,
        "raw_entropy": raw_entropy,
        "final_entropy": final_entropy,
        "rating": rating,
        "penalties": penalties,
        "dictionary_substrings": dict_found,
        "char_classes": char_classes(pw),
        "suggestions": suggestions(pw, final_entropy, is_common, penalties)
    }

    if debug:
        # print full diagnostics
        print("=== DEBUG DIAGNOSTICS ===")
        print(f"Password entered: {pw}")
        print(f"Normalized: {normalized}")
        print(f"In common list: {is_common}")
        print(f"Character classes: {res['char_classes']}")
        print(f"Raw entropy (no penalties): {raw_entropy:.2f} bits")
        print("Penalties applied (in order):")
        for code, reason in penalties:
            print(f"  - {code}: {reason}")
        print(f"Final entropy (after penalties): {final_entropy:.2f} bits")
        if dict_found:
            print("Dictionary substrings found:", dict_found)
        print("=========================\n")

    return res

# --------- small interactive CLI ----------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug", action="store_true", help="Show debug diagnostics")
    parser.add_argument("--gen", action="store_true", help="Generate a sample passphrase")
    parser.add_argument("--test", action="store_true", help="Run built-in tests")
    args = parser.parse_args()

    common = load_common_passwords(COMMON_FILE, debug=args.debug)

    if args.gen:
        print("Sample passphrase (you can tweak wordlist):", generate_passphrase())
        return

    if args.test:
        tests = ["123456", "password", "abc123", "Hello123!", "correcthorsebatterystaple", "QwErTy!234"]
        for t in tests:
            r = analyze_password(t, common_set=common, debug=False)
            print(f"{t:30} -> Rating: {r['rating']:10} Final entropy: {r['final_entropy']:6.1f} bits  Common: {r['is_common']}")
        return

    pw = input("Enter a password to check: ").strip()
    if not pw:
        print("No password entered. Exiting.")
        return

    r = analyze_password(pw, common_set=common, debug=args.debug)

    # Human-friendly output
    print("\nPassword analysis:")
    print(f" Length: {len(pw)}")
    classes = r["char_classes"]
    print(" Contains classes:", ", ".join(k for k,v in classes.items() if v) or "none")
    print(f" Raw entropy: {r['raw_entropy']:.1f} bits")
    print(f" Final entropy: {r['final_entropy']:.1f} bits")
    print(f" Rating: {r['rating']}")
    if r["is_common"]:
        print(" WARNING: Exact match found in common-password list.")
    if r["dictionary_substrings"]:
        print(" Note: contains common substrings:", r["dictionary_substrings"])
    if r["penalties"]:
        print(" Penalties applied:")
        for code, reason in r["penalties"]:
            print("  -", reason)

    print("\nSuggestions (top priority first):")
    for i, s in enumerate(r["suggestions"], 1):
        print(f" {i}. {s}")

if __name__ == "__main__":
    main()
