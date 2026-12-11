"""Homework 3 - Vigenere and Kasiski (student11)."""
from pathlib import Path
from collections import Counter
from math import gcd
from functools import reduce

A = ord("A")

# English letter frequencies (fractions), A..Z
ENGLISH = [0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015,
           0.06094, 0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749,
           0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056, 0.02758,
           0.00978, 0.02360, 0.00150, 0.01974, 0.00074]
ENGLISH_IC = 0.066
RANDOM_IC = 1 / 26


def load_ciphertext(path=None):
    """Read hw3.txt and return the ciphertext as one string of letters. (Ready - do not change.)"""
    path = Path(path) if path else Path(__file__).with_name("hw3.txt")
    lines = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()]
    return "".join(l for l in lines if l and not l.startswith("#"))


def _shift_text(text: str, key: str, sign: int) -> str:
    out = []
    for i, ch in enumerate(text):
        k = ord(key[i % len(key)]) - A
        out.append(chr((ord(ch) - A + sign * k) % 26 + A))
    return "".join(out)


def encrypt(plaintext: str, key: str) -> str:
    """Vigenere encryption.  encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR" """
    return _shift_text(plaintext, key, +1)


def decrypt(ciphertext: str, key: str) -> str:
    """The inverse of encrypt."""
    return _shift_text(ciphertext, key, -1)


def find_repeats(ciphertext: str, length: int = 3) -> dict[str, list[int]]:
    """Every sequence of `length` letters that appears at least twice.

    Returns {sequence: [all start positions, ascending, counted from 0]}.
    """
    seen: dict[str, list[int]] = {}
    for start in range(len(ciphertext) - length + 1):
        chunk = ciphertext[start:start + length]
        if chunk not in seen:
            seen[chunk] = []
        seen[chunk].append(start)
    return {chunk: spots for chunk, spots in seen.items() if len(spots) > 1}


def _index_of_coincidence(text: str) -> float:
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def _avg_column_ic(ciphertext: str, length: int) -> float:
    columns = [ciphertext[i::length] for i in range(length)]
    return sum(_index_of_coincidence(col) for col in columns) / length


def guess_key_length(ciphertext: str, max_length: int = 12) -> int:
    """The most likely key length between 2 and max_length.

    The true length and all of its multiples give columns that look like
    English (high IC). We pick the SHORTEST length whose average column IC
    is already close to the best one, so 5 wins over 10.
    """
    candidates = range(2, max_length + 1)
    ics = {L: _avg_column_ic(ciphertext, L) for L in candidates}
    best_ic = max(ics.values())
    # A length "explains the text" if it gets most of the way from random to the best IC
    threshold = RANDOM_IC + 0.8 * (best_ic - RANDOM_IC)
    for L in candidates:
        if ics[L] >= threshold:
            return L
    return max(ics, key=ics.get)


def _chi_squared(column: str, shift: int) -> float:
    """Distance between the column (after undoing `shift`) and English. Lower is better."""
    n = len(column)
    counts = Counter(column)
    total = 0.0
    for p in range(26):
        observed = counts.get(chr((p + shift) % 26 + A), 0)
        expected = ENGLISH[p] * n
        total += (observed - expected) ** 2 / expected
    return total


def recover_key(ciphertext: str, key_length: int) -> str:
    """Given the key length, find the key: for every column try all 26 shifts
    and keep the one whose letter distribution is closest to English."""
    key = []
    for i in range(key_length):
        column = ciphertext[i::key_length]
        shift = min(range(26), key=lambda s: _chi_squared(column, s))
        key.append(chr(shift + A))
    return "".join(key)


def kasiski_gcd(ciphertext: str, length: int = 5) -> int:
    """Helper (not tested): gcd of all distances between repeated sequences."""
    distances = [b - a for spots in find_repeats(ciphertext, length).values()
                 for a, b in zip(spots, spots[1:])]
    return reduce(gcd, distances) if distances else 0


def break_cipher(ciphertext: str) -> tuple[str, str]:
    """Full attack with no hints. Returns (key, plaintext)."""
    length = guess_key_length(ciphertext)
    key = recover_key(ciphertext, length)
    return key, decrypt(ciphertext, key)


if __name__ == "__main__":
    key, plaintext = break_cipher(load_ciphertext())
    print("key:", key)
    print(plaintext[:200])
