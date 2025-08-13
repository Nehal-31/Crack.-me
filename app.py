# app.py — Obsidian Hearts 🛡️ (Streamlit)
# -------------------------------------------------------------

import base64
import binascii
import hashlib
import json
import math
import os
import random
import re
import string
from typing import List, Tuple, Dict, Optional
from urllib.parse import unquote

import streamlit as st

# Optional deps
try:
    from zxcvbn import zxcvbn
except Exception:
    zxcvbn = None

try:
    from passlib.hash import bcrypt, sha256_crypt, sha512_crypt, argon2, scrypt, md5_crypt
    from passlib.context import CryptContext
except Exception:
    bcrypt = sha256_crypt = sha512_crypt = argon2 = scrypt = md5_crypt = None
    CryptContext = None

APP_NAME = "Crack Me"

# -------------------------------------------
# UI THEME TWEAKS
# -------------------------------------------
CUSTOM_CSS = """
<style>
:root {
  --pd-accent: #6c5ce7;
  --pd-accent-2: #a29bfe;
}

/* Page width */
section.main > div {max-width: 1100px;}

/* Big title */
h1, h2, h3 { font-weight: 800; }

/* Card-like containers */
.block { background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08); padding: 1rem; border-radius: 16px; }

/* Badges */
.badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; border: 1px solid rgba(255,255,255,0.2); margin-right: 6px; }
.badge.ok { background: rgba(46, 204, 113, 0.2); border-color: rgba(46, 204, 113,0.4);} 
.badge.warn { background: rgba(241, 196, 15, 0.2); border-color: rgba(241, 196, 15,0.4);} 
.badge.danger { background: rgba(231, 76, 60, 0.2); border-color: rgba(231, 76, 60,0.4);} 

/* Progress bar tweak */
div[data-testid="stProgress"] div div { background: linear-gradient(90deg, var(--pd-accent), var(--pd-accent-2)); }

/* Buttons */
.stButton > button { border-radius: 999px; padding: 0.6rem 1rem; border: 1px solid rgba(255,255,255,0.15); }

/* Code */
pre, code { border-radius: 12px; }
</style>
"""

st.set_page_config(page_title=f"{APP_NAME} — Strength & Decoder", page_icon="🛡️", layout="centered")
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# -------------------------------------------
# Utility: built-in small wordlist (top common)
# -------------------------------------------
DEFAULT_WORDS = [
    # A tiny demo set; upload your own for better results
    "password","123456","qwerty","admin","letmein","welcome","monkey","dragon",
    "football","iloveyou","sunshine","princess","shadow","trustno1","login",
    "abc123","111111","000000","qwerty123","1q2w3e4r","password1","zaq12wsx",
    "lovely","admin123","letmein123","secret","pass123","india123","rishi123",
    "hello123","batman","superman","naruto","pokemon","cricket","hacker","student",
]

COMMON_SUFFIXES = ["!","@","#","$","123","2020","2021","2022","2023","2024","2025"]
LEET_MAP = {
    'a':'4','e':'3','i':'1','o':'0','s':'5','t':'7','g':'9','b':'8'
}

# -------------------------------------------
# Strength Estimation
# -------------------------------------------

def estimate_strength(pw: str) -> Dict:
    """Return a zxcvbn-like summary even if zxcvbn is missing."""
    if not pw:
        return {"score": 0, "crack_time": "> forever", "feedback": ["Enter a password to evaluate."], "guesses_log10": 0}

    if zxcvbn:
        result = zxcvbn(pw)
        score = result.get("score", 0)
        guesses_log10 = result.get("guesses_log10", 0)
        crack_time = result.get("crack_times_display", {}).get("offline_slow_hashing_1e4_per_second", "n/a")
        feedback_bits = []
        fb = result.get("feedback", {})
        if fb:
            if fb.get("warning"): feedback_bits.append(fb["warning"])
            if fb.get("suggestions"): feedback_bits.extend(fb["suggestions"])
        return {"score": score, "crack_time": crack_time, "feedback": feedback_bits, "guesses_log10": guesses_log10}

    # Fallback simple heuristic
    length = len(pw)
    classes = sum(bool(re.search(p, pw)) for p in [r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z\d]"])
    score = min(4, (length >= 12) + (length >= 16) + classes + (1 if length >= 20 else 0))
    guesses_log10 = min(12, length * 0.5 + classes * 1.2)
    crack_time = "fast" if score <= 2 else ("hours" if score == 3 else "> months")
    fb = []
    if length < 12:
        fb.append("Use at least 12 characters.")
    if classes < 3:
        fb.append("Mix uppercase, lowercase, numbers & symbols.")
    if re.search(r"(123|abc|qwerty)", pw.lower()):
        fb.append("Avoid common sequences.")
    return {"score": score, "crack_time": crack_time, "feedback": fb, "guesses_log10": guesses_log10}

# -------------------------------------------
# Encodings & Simple Ciphers
# -------------------------------------------

def try_base64(s: str) -> Optional[str]:
    try:
        # Strict: must be valid base64 and decodable to utf-8
        padded = s + "=" * (-len(s) % 4)
        raw = base64.b64decode(padded, validate=True)
        return raw.decode("utf-8")
    except Exception:
        return None

def try_hex(s: str) -> Optional[str]:
    try:
        raw = binascii.unhexlify(s)
        return raw.decode("utf-8")
    except Exception:
        return None


def try_url(s: str) -> Optional[str]:
    try:
        decoded = unquote(s)
        # If decoding didn't change, it may not be URL-encoded
        if decoded == s:
            return None
        # Ensure it's printable
        if all(32 <= ord(ch) < 127 or ch in "\n\t\r" for ch in decoded):
            return decoded
        return None
    except Exception:
        return None


def rot13(s: str) -> str:
    trans = str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
    )
    return s.translate(trans)


def caesar_bruteforce(s: str) -> List[Tuple[int, str, float]]:
    """Return list of (shift, plaintext, score). Score: crude english-likeness."""
    results = []
    letters = string.ascii_letters
    for shift in range(26):
        out = []
        for ch in s:
            if 'a' <= ch <= 'z':
                out.append(chr((ord(ch) - ord('a') - shift) % 26 + ord('a')))
            elif 'A' <= ch <= 'Z':
                out.append(chr((ord(ch) - ord('A') - shift) % 26 + ord('A')))
            else:
                out.append(ch)
        plain = ''.join(out)
        score = english_score(plain)
        results.append((shift, plain, score))
    results.sort(key=lambda x: x[2], reverse=True)
    return results

COMMON_WORDS = set("the be to of and a in that have I it for not on with he as you do at this but his by from they we say her she or an will my one all would there their what so up out if about who get which go me".split())


def english_score(text: str) -> float:
    # crude scorer: word hits + vowel ratio
    words = re.findall(r"[a-zA-Z]+", text.lower())
    hits = sum(1 for w in words if w in COMMON_WORDS)
    vowels = sum(ch in "aeiou" for ch in text.lower())
    letters = sum(ch.isalpha() for ch in text)
    vratio = (vowels / letters) if letters else 0
    return hits + (1 - abs(vratio - 0.38))  # ~0.38 avg vowel ratio

# -------------------------------------------
# Hash detection & verification
# -------------------------------------------
HASH_REGEXES = [
    ("MD5", re.compile(r"^[a-fA-F0-9]{32}$")),
    ("SHA1", re.compile(r"^[a-fA-F0-9]{40}$")),
    ("SHA256", re.compile(r"^[a-fA-F0-9]{64}$")),
    ("SHA512", re.compile(r"^[a-fA-F0-9]{128}$")),
    ("bcrypt", re.compile(r"^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$")),
    ("argon2", re.compile(r"^\$argon2(id|i|d)\$")),
    ("scrypt", re.compile(r"^\$scrypt\$")),
    ("sha256_crypt", re.compile(r"^\$5\$")),
    ("sha512_crypt", re.compile(r"^\$6\$")),
    ("md5_crypt", re.compile(r"^\$1\$")),
]


def identify_hash(hash_str: str) -> List[str]:
    kinds = [name for name, rx in HASH_REGEXES if rx.search(hash_str)]
    return kinds


def hash_matches(candidate: str, hash_str: str, kind_hint: Optional[str] = None) -> bool:
    """Check if candidate matches the given hash. Supports many passlib formats & raw hex of MD5/SHA1/SHA256/512."""
    s = hash_str.strip()

    # Raw hex digests
    if re.fullmatch(r"[a-fA-F0-9]{32}", s):
        return hashlib.md5(candidate.encode()).hexdigest() == s.lower()
    if re.fullmatch(r"[a-fA-F0-9]{40}", s):
        return hashlib.sha1(candidate.encode()).hexdigest() == s.lower()
    if re.fullmatch(r"[a-fA-F0-9]{64}", s):
        return hashlib.sha256(candidate.encode()).hexdigest() == s.lower()
    if re.fullmatch(r"[a-fA-F0-9]{128}", s):
        return hashlib.sha512(candidate.encode()).hexdigest() == s.lower()

    if bcrypt and s.startswith("$2"):
        try:
            return bcrypt.verify(candidate, s)
        except Exception:
            return False
    if argon2 and s.startswith("$argon2"):
        try:
            return argon2.verify(candidate, s)
        except Exception:
            return False
    if scrypt and s.startswith("$scrypt$"):
        try:
            return scrypt.verify(candidate, s)
        except Exception:
            return False
    if sha256_crypt and s.startswith("$5$"):
        try:
            return sha256_crypt.verify(candidate, s)
        except Exception:
            return False
    if sha512_crypt and s.startswith("$6$"):
        try:
            return sha512_crypt.verify(candidate, s)
        except Exception:
            return False
    if md5_crypt and s.startswith("$1$"):
        try:
            return md5_crypt.verify(candidate, s)
        except Exception:
            return False

    return False

# -------------------------------------------
# Guess generator (simple AI-ish mutations)
# -------------------------------------------

def leetify(word: str) -> List[str]:
    outs = set([word])
    for i, ch in enumerate(word.lower()):
        if ch in LEET_MAP:
            for o in list(outs):
                outs.add(o[:i] + LEET_MAP[ch] + o[i+1:])
    return list(outs)


def mutate(word: str) -> List[str]:
    cands = set()
    bases = set([word, word.capitalize(), word.lower(), word.upper()])
    for b in bases:
        cands.add(b)
        for suf in COMMON_SUFFIXES:
            cands.add(b + suf)
            cands.add(suf + b)
        for l in leetify(b):
            cands.add(l)
            for suf in COMMON_SUFFIXES:
                cands.add(l + suf)
    return list(cands)


def generate_guesses(wordlist: List[str], max_per_word: int = 50) -> List[str]:
    guesses = []
    for w in wordlist:
        guesses.extend(mutate(w)[:max_per_word])
    # De-dup and keep reasonable size
    uniq = list(dict.fromkeys(guesses))
    random.shuffle(uniq)
    return uniq[:20000]

# -------------------------------------------
# Streamlit UI
# -------------------------------------------

st.title(f"{APP_NAME} — Strength & Smart Decoder")
st.caption("Audit your own passwords: measure strength, decode common encodings, and verify hashes with smart guesses.")

with st.sidebar:
    st.markdown("## ⚙️ Settings")
    st.write("Upload additional wordlists for smarter guesses.")
    up = st.file_uploader("Upload wordlist (txt, one password per line)", type=["txt"], accept_multiple_files=True)
    extra_words = []
    if up:
        for file in up:
            try:
                txt = file.read().decode("utf-8", errors="ignore")
                extra_words.extend([line.strip() for line in txt.splitlines() if line.strip()])
            except Exception:
                pass
    base_words = list(dict.fromkeys(DEFAULT_WORDS + extra_words))

    st.markdown("---")
    st.markdown("**Guessing Limits** (keeps demo snappy)")
    max_per_word = st.slider("Mutations per base word", 10, 200, 50, step=10)
    max_total = st.slider("Max total guesses", 1000, 50000, 10000, step=1000)

    st.markdown("---")
    st.markdown("### Legal/Ethical Usage")
    st.info("Use only on passwords/hashes you own or have consent to test. This app decodes formats and attempts lightweight guesses.")

# Tabs
strength_tab, decode_tab, verify_tab = st.tabs(["🔒 Check Strength", "🧩 Decode / Decrypt", "🧪 Verify Hash / Try Crack"])

# -------------------------------------------
# Strength Tab
# -------------------------------------------
with strength_tab:
    st.subheader("Password Strength Checker")
    pw = st.text_input("Enter a password (kept local in your browser session)", type="password")
    if pw:
        res = estimate_strength(pw)
        score = int(res["score"])  # 0..4
        crack = res.get("crack_time", "n/a")
        guesses_log10 = res.get("guesses_log10", 0)

        labels = ["Very Weak", "Weak", "Fair", "Good", "Strong"]
        pct = int((score+1) / 5 * 100)
        st.progress(pct, text=f"{labels[score]} — est. offline crack time: {crack}")
        cols = st.columns(3)
        cols[0].metric("Score", f"{score}/4")
        cols[1].metric("Entropy (log10 guesses)", f"{guesses_log10:.2f}")
        cols[2].metric("Length", len(pw))

        if res.get("feedback"):
            with st.expander("Recommendations"):
                for tip in res["feedback"]:
                    st.write("• ", tip)

        with st.expander("Why this score?"):
            classes = sum(bool(re.search(p, pw)) for p in [r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z\d]"])
            st.write(f"Character sets used: {classes}/4")
            if re.search(r"(123|abc|qwerty)", pw.lower()):
                st.warning("Contains common sequence.")

# -------------------------------------------
# Decode / Decrypt Tab
# -------------------------------------------
with decode_tab:
    st.subheader("Auto-Detect Encodings & Simple Ciphers")
    enc = st.text_input("Paste an encoded/encrypted string")
    if enc:
        hits = []
        b64 = try_base64(enc)
        if b64 is not None:
            hits.append(("Base64", b64))
        hx = try_hex(enc)
        if hx is not None:
            hits.append(("Hex", hx))
        url = try_url(enc)
        if url is not None:
            hits.append(("URL-Encoded", url))
        r13 = rot13(enc)
        if r13 != enc:
            hits.append(("ROT13", r13))

        # Caesar brute if alphabetic-heavy
        letters_ratio = sum(ch.isalpha() for ch in enc) / max(1, len(enc))
        if letters_ratio > 0.6 and len(enc) <= 200:
            best = caesar_bruteforce(enc)[:5]
            for shift, plain, score in best:
                hits.append((f"Caesar shift {shift}", plain))

        if hits:
            st.success("Possible decodings:")
            for label, text in hits:
                with st.expander(label):
                    st.code(text)
        else:
            st.warning("No obvious decoding found. It may be a strong cipher/encryption or binary data.")

# -------------------------------------------
# Verify / Try Crack Tab
# -------------------------------------------
with verify_tab:
    st.subheader("Verify Hash / Attempt Light Cracking (Your Own Hashes)")
    hash_str = st.text_input("Paste a hash string (supports raw hex MD5/SHA*, or crypt-style like bcrypt/argon2/scrypt)")
    candidate = st.text_input("Optional: test one candidate password directly", type="password")

    if hash_str:
        kinds = identify_hash(hash_str)
        if kinds:
            st.markdown("**Detected type(s):** " + ", ".join([f"`{k}`" for k in kinds]))
        else:
            st.markdown("Could not confidently detect hash type.")

        if candidate:
            ok = hash_matches(candidate, hash_str)
            if ok:
                st.success("✅ Candidate matches the hash!")
            else:
                st.error("❌ Candidate does not match.")

        st.markdown("---")
        st.markdown("**🚀 Smart Guess Attack (demo-scale)**")
        if st.button("Run guesses against the hash"):
            with st.spinner("Generating guesses and testing..."):
                guesses = generate_guesses(base_words, max_per_word=max_per_word)
                if len(guesses) > max_total:
                    guesses = guesses[:max_total]

                found = None
                for i, guess in enumerate(guesses, 1):
                    if hash_matches(guess, hash_str):
                        found = guess
                        break
                    if i % 500 == 0:
                        st.progress(min(100, int(i / len(guesses) * 100)), text=f"Tried {i}/{len(guesses)} guesses...")

            if found:
                st.success(f"Password found: {found}")
            else:
                st.info("No match found within demo guess limit. Provide better wordlists or increase limits in Settings.")

        with st.expander("What this can/can't do"):
            st.write("""
            - ✅ Verifies guesses against many hash formats (including salted, e.g., bcrypt/argon2) **if you supply the full hash string**.
            - ✅ Attempts MD5/SHA* when the hash is given as raw hex by hashing guesses and comparing.
            - ⚠️ Not a replacement for full cracking rigs; this is a demo-scale auditor.
            - ❌ Does not break modern encryption; only tries likely human-made passwords via wordlists & mutations.
            """)

# -------------------------------------------
# Export mini report
# -------------------------------------------
with st.expander("📦 Export mini JSON report"):
    sample = {
        "app": APP_NAME,
        "version": 1,
        "note": "Contains no secrets. Only your last strength score and detected types.",
    }
    sample_json = json.dumps(sample, indent=2)
    st.download_button("Download example report.json", sample_json, file_name="password_doctor_report.json", mime="application/json")

# Footer
st.markdown("---")
st.caption("Built by Obsidian Hearts in Streamlit. Use responsibly.")
