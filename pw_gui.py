#!/usr/bin/env python3
"""
pw_gui.py

A simple Tkinter GUI for your password checker.

Place common_passwords.txt in the same folder (optional).
Run:
    python pw_gui.py
"""

import tkinter as tk
from tkinter import ttk, messagebox
import math, re, random
from pathlib import Path

COMMON_FILE = "common_passwords.txt"

# small wordlist for passphrase generation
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

# ---------------- core analysis functions (same logic as improved version) ----------------
def load_common_passwords(path=COMMON_FILE):
    p = Path(path)
    if not p.exists():
        return set()
    out = set()
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w:
                out.add(w.lower())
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
    return [sub for sub in COMMON_SUBSTRINGS if sub in lower]

def estimate_entropy_raw(password):
    classes = char_classes(password)
    pool = pool_size_from_classes(classes)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)

def apply_penalties(password, entropy):
    penalties = []
    final = entropy

    if len(password) > 0 and len(set(password)) == 1:
        penalties.append(("single_char_repeat", "All characters identical"))
        final *= 0.2

    if password.isdigit() and len(password) >= 4:
        penalties.append(("digits_only", "Digits-only serial"))
        final *= 0.6

    seq_found, seq = has_sequential_pattern(password, min_len=4)
    if seq_found:
        penalties.append(("sequential", f"Contains sequential pattern '{seq}'"))
        final *= 0.7

    rep_found, rep = repeated_substring_info(password)
    if rep_found:
        penalties.append(("repeated_substring", f"Repeated substring '{rep}'"))
        final *= 0.7

    dict_found = dictionary_substring(password)
    if dict_found:
        penalties.append(("dictionary_substring", f"Common substrings {dict_found}"))
        final = min(final, 20.0)

    return max(final, 0.0), penalties

def rating_from_entropy(e):
    if e >= 80: return "Very Strong"
    if e >= 60: return "Strong"
    if e >= 36: return "Fair"
    if e >= 28: return "Weak"
    return "Very Weak"

def generate_passphrase(num_words=4):
    return "-".join(random.choice(WORDLIST) for _ in range(num_words))

# ---------------- GUI ----------------
class PasswordCheckerApp:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Checker")
        root.geometry("640x420")
        root.resizable(False, False)

        self.common = load_common_passwords()

        frm = ttk.Frame(root, padding=12)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="Enter password:").pack(anchor="w")
        self.pw_var = tk.StringVar()
        self.entry = ttk.Entry(frm, textvariable=self.pw_var, show="*", width=72)
        self.entry.pack(fill="x", pady=(0,6))
        self.entry.focus()

        # show/hide
        self.show_var = tk.BooleanVar(value=False)
        chk = ttk.Checkbutton(frm, text="Show password", variable=self.show_var, command=self.toggle_show)
        chk.pack(anchor="w")

        # strength bar
        self.bar = ttk.Progressbar(frm, orient="horizontal", length=560, mode="determinate", maximum=100)
        self.bar.pack(pady=8)

        # labels
        self.rating_lbl = ttk.Label(frm, text="Rating: —")
        self.rating_lbl.pack(anchor="w")
        self.entropy_lbl = ttk.Label(frm, text="Entropy: — bits")
        self.entropy_lbl.pack(anchor="w")

        # suggestions box
        ttk.Label(frm, text="Suggestions:").pack(anchor="w", pady=(8,0))
        self.sug_box = tk.Text(frm, height=6, width=78, wrap="word")
        self.sug_box.pack(fill="both", expand=False)

        # buttons
        btn_frame = ttk.Frame(frm)
        btn_frame.pack(fill="x", pady=(8,0))
        ttk.Button(btn_frame, text="Analyze", command=self.analyze).pack(side="left")
        ttk.Button(btn_frame, text="Generate Passphrase", command=self.generate_and_fill).pack(side="left", padx=6)
        ttk.Button(btn_frame, text="Copy Password", command=self.copy_password).pack(side="left", padx=6)
        ttk.Button(btn_frame, text="Quit", command=root.destroy).pack(side="right")

        # debug checkbox
        self.debug_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(frm, text="Verbose / debug", variable=self.debug_var).pack(anchor="w", pady=(6,0))

        # live update when typing
        self.pw_var.trace_add("write", lambda *a: self.live_update())

    def toggle_show(self):
        self.entry.config(show="" if self.show_var.get() else "*")

    def analyze(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showinfo("Info", "Enter a password first")
            return
        res = self.compute(pw)
        self.display_result(res)

    def live_update(self):
        # optionally show live update (not full debug)
        pw = self.pw_var.get()
        if not pw:
            self.bar['value'] = 0
            self.rating_lbl.config(text="Rating: —")
            self.entropy_lbl.config(text="Entropy: — bits")
            self.sug_box.delete('1.0', tk.END)
            return
        res = self.compute(pw, live=True)
        # lightly update
        pct = min(100, int((res['final_entropy'] / 80.0) * 100)) if res['final_entropy'] > 0 else 0
        self.bar['value'] = pct
        self.rating_lbl.config(text=f"Rating: {res['rating']}")
        self.entropy_lbl.config(text=f"Entropy: {res['final_entropy']:.1f} bits")
        # suggestions short
        self.sug_box.delete('1.0', tk.END)
        for s in res['suggestions'][:3]:
            self.sug_box.insert(tk.END, "• " + s + "\n")

    def compute(self, pw, live=False):
        normalized = pw.lower()
        is_common = normalized in self.common

        raw = estimate_entropy_raw(pw)
        final, penalties = apply_penalties(pw, raw)
        if is_common and ("common_password" not in [p[0] for p in penalties]):
            penalties.insert(0, ("common_password", "Exact match in common_passwords.txt"))

        rating = rating_from_entropy(final)
        dict_found = dictionary_substring(pw)
        suggestions = []
        if is_common:
            suggestions.append("This password appears in a common-password list. Choose a different password.")
        if len(pw) < 12:
            suggestions.append("Increase length — aim for 12+ characters or use a multi-word passphrase.")
        if not re.search(r"[A-Z]", pw):
            suggestions.append("Add uppercase letters.")
        if not re.search(r"[a-z]", pw):
            suggestions.append("Add lowercase letters.")
        if not re.search(r"\d", pw):
            suggestions.append("Add digits.")
        if not re.search(r"[^\w\s]", pw):
            suggestions.append("Add symbols like !@#$% (if allowed).")
        for code, reason in penalties:
            if code == "sequential":
                suggestions.append("Avoid sequences: 'abcd', '1234', 'qwerty' or keyboard rows.")
            if code == "single_char_repeat":
                suggestions.append("Avoid repeating the same char many times.")
            if code == "repeated_substring":
                suggestions.append("Avoid repeated patterns like 'abcabc' or '1212'.")
            if code == "dictionary_substring":
                suggestions.append("Avoid common words or dictionary substrings.")

        # dedupe suggestions while maintaining order
        seen = set()
        sug_unique = []
        for s in suggestions:
            if s not in seen:
                seen.add(s); sug_unique.append(s)

        res = {
            "password": pw,
            "normalized": normalized,
            "is_common": is_common,
            "raw_entropy": raw,
            "final_entropy": final,
            "rating": rating,
            "penalties": penalties,
            "dictionary_substrings": dict_found,
            "char_classes": char_classes(pw),
            "suggestions": sug_unique
        }

        if self.debug_var.get() and not live:
            # show verbose diagnostics
            diag = []
            diag.append(f"Normalized: {res['normalized']}")
            diag.append(f"In common list: {res['is_common']}")
            diag.append(f"Character classes: {res['char_classes']}")
            diag.append(f"Raw entropy: {res['raw_entropy']:.2f} bits")
            diag.append("Penalties:")
            for code, reason in penalties:
                diag.append(f" - {code}: {reason}")
            diag.append(f"Final entropy: {res['final_entropy']:.2f} bits")
            if res['dictionary_substrings']:
                diag.append("Dictionary substrings: " + ", ".join(res['dictionary_substrings']))
            messagebox.showinfo("Debug diagnostics", "\n".join(diag))

        return res

    def display_result(self, res):
        pct = min(100, int((res['final_entropy'] / 80.0) * 100)) if res['final_entropy'] > 0 else 0
        self.bar['value'] = pct
        self.rating_lbl.config(text=f"Rating: {res['rating']}")
        self.entropy_lbl.config(text=f"Entropy: {res['final_entropy']:.1f} bits")

        self.sug_box.delete('1.0', tk.END)
        if res['is_common']:
            self.sug_box.insert(tk.END, "⚠️ This password is in a common-password list. Choose a different password.\n\n")
        if res['dictionary_substrings']:
            self.sug_box.insert(tk.END, "Note: contains common substrings: " + ", ".join(res['dictionary_substrings']) + "\n\n")
        if res['penalties']:
            self.sug_box.insert(tk.END, "Penalties applied:\n")
            for code, reason in res['penalties']:
                self.sug_box.insert(tk.END, f" - {reason}\n")
            self.sug_box.insert(tk.END, "\n")
        self.sug_box.insert(tk.END, "Suggestions:\n")
        for i, s in enumerate(res['suggestions'], 1):
            self.sug_box.insert(tk.END, f"{i}. {s}\n")

    def generate_and_fill(self):
        p = generate_passphrase()
        self.pw_var.set(p)
        # immediately analyze and display
        res = self.compute(p)
        self.display_result(res)

    def copy_password(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showinfo("Info", "No password to copy")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(pw)
        messagebox.showinfo("Copied", "Password copied to clipboard (use responsibly)")

# ---------------- run app ----------------
def main():
    root = tk.Tk()
    style = ttk.Style(root)
    # Keep default look - simple and consistent
    app = PasswordCheckerApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
