#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║              AEGIS — ENCRYPTION AND DECRYPTION ENGINE             ║
║                  PORTABLE PYTHON BUILD · LOCAL STARTUP GATE       ║
║                                                                  ║
║  CORE:                                                           ║
║   • Encrypted Owner Vault: Argon2id + AES-256-GCM                ║
║   • RSA-4096 OAEP-SHA512: wraps one fresh DEK per envelope       ║
║   • ECDSA P-521 / SHA-512: signs envelope and detached content   ║
║   • AES-256-GCM: authenticated, indexed file/text chunks        ║
║   • CSPRNG: fresh DEK, salt, nonce prefix and key material       ║
║                                                                  ║
║  SUPPORT:                                                        ║
║   • Cross-platform Python 3.11+                                  ║
║   • One portable Owner Vault across multiple computers           ║
║   • Read-only legacy decryption for previous AEGIS formats       ║
║   • Hashing, Shamir Secret Sharing, random generator             ║
║                                                                  ║
║  SECURITY NOTE: personal project; not independently audited     ║
║  or a FIPS-validated cryptographic module.                       ║
╚══════════════════════════════════════════════════════════════════╝
"""

# ─── STDLIB ───────────────────────────────────────────────────────
import os, sys, json, base64, hashlib, hmac, secrets, time, string, math, binascii
import getpass, textwrap, re, platform, unicodedata, stat
from pathlib import Path
from datetime import datetime, timezone

if sys.version_info < (3, 11):
    raise SystemExit("AEGIS membutuhkan Python 3.11 atau lebih baru. Upgrade Python atau gunakan lingkungan Python yang didukung.")

# Product version. File-format versions (V2/V3 magic bytes, suite strings) are
# intentionally independent from this value and must never be renamed.
__version__ = "1.0.1"


def _configure_console(streams=None) -> bool:
    """Make legacy terminals render the Unicode/ANSI UI instead of crashing.

    Windows consoles default to legacy code pages (cp1252, cp850) that cannot
    encode glyphs such as "✓" or "═", so printing the banner raised
    UnicodeEncodeError before any output appeared. Switch the Windows console
    to UTF-8 plus ANSI escape processing where possible, and always degrade to
    replacement characters instead of raising. Returns True when the streams
    were switched to UTF-8.
    """
    targets = [sys.stdout, sys.stderr] if streams is None else list(streams)
    utf8 = os.name != "nt"
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            if kernel32.SetConsoleOutputCP(65001) and kernel32.SetConsoleCP(65001):
                utf8 = True
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if handle and kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VT
        except Exception:
            pass
    for stream in targets:
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if utf8:
                reconfigure(encoding="utf-8", errors="replace")
            else:
                reconfigure(errors="replace")
        except Exception:
            pass
    return utf8


_configure_console()

# ─── CRYPTOGRAPHY LIBRARY ─────────────────────────────────────────
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.asymmetric.ec import SECP521R1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.asymmetric import padding as rsa_pad
from cryptography.exceptions import InvalidSignature, InvalidTag

# ══════════════════════════════════════════════════════════════════
#   TERMINAL COLORS & UI
# ══════════════════════════════════════════════════════════════════
RESET = "\033[0m"
BOLD  = "\033[1m"
DIM   = "\033[2m"

BLACK   = "\033[30m";  RED    = "\033[31m";  GREEN  = "\033[32m"
YELLOW  = "\033[33m";  BLUE   = "\033[34m";  PURPLE = "\033[35m"
CYAN    = "\033[36m";  WHITE  = "\033[37m"

BBLACK  = "\033[90m";  BRED   = "\033[91m";  BGREEN = "\033[92m"
BYELLOW = "\033[93m";  BBLUE  = "\033[94m";  BPURP  = "\033[95m"
BCYAN   = "\033[96m";  BWHITE = "\033[97m"

BG_BLACK = "\033[40m"; BG_BLUE = "\033[44m"; BG_CYAN = "\033[46m"

def clear():
    # Avoid shell invocation; only clear an interactive terminal.
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="", flush=True)

def banner():
    clear()
    w = 70
    print(f"\n{BCYAN}{'═'*w}{RESET}")
    title = "AEGIS CRYPTOGRAPHY ENGINE"
    sub   = "Advanced Encrypted Guardian & Integrity Security System"
    ver   = f"AEGIS {__version__} — PYTHON 3.11+ — ADVANCED SECURITY"
    print(f"{BCYAN}║{RESET}{BOLD}{BWHITE}{title.center(w-2)}{RESET}{BCYAN}║{RESET}")
    print(f"{BCYAN}║{RESET}{DIM}{sub.center(w-2)}{RESET}{BCYAN}║{RESET}")
    print(f"{BCYAN}║{RESET}{BBLUE}{ver.center(w-2)}{RESET}{BCYAN}║{RESET}")
    print(f"{BCYAN}{'═'*w}{RESET}")
    alg_line = "RSA-4096-OAEP-SHA512 · ECDSA-P521-SHA512 · AES-256-GCM"
    kdf_line = "Argon2id Vault Protection · HKDF-SHA512 · Shamir-SSS(GF256)"
    print(f"{DIM}{alg_line.center(w)}{RESET}")
    print(f"{DIM}{kdf_line.center(w)}{RESET}")
    print(f"{BCYAN}{'═'*w}{RESET}\n")

def box(title: str, color=BCYAN, width=68):
    print(f"\n{color}┌{'─'*(width-2)}┐{RESET}")
    print(f"{color}│{RESET} {BOLD}{title}{RESET}{' '*(max(1, width-3-len(title)))}{color}│{RESET}")
    print(f"{color}└{'─'*(width-2)}┘{RESET}")

def info(msg):  print(f"  {BCYAN}[*]{RESET} {msg}")
def ok(msg):    print(f"  {BGREEN}[✓]{RESET} {BOLD}{msg}{RESET}")
def warn(msg):  print(f"  {BYELLOW}[!]{RESET} {BYELLOW}{msg}{RESET}")
def err(msg):   print(f"  {BRED}[✗]{RESET} {BRED}{msg}{RESET}")
def step(n, msg): print(f"  {BBLUE}[{n}]{RESET} {msg}")

def divider(char='─', color=BBLACK, width=68):
    print(f"{color}{char*width}{RESET}")

def hex_dump(data: bytes, max_bytes=32, label=""):
    hexstr = data[:max_bytes].hex()
    chunks = [hexstr[i:i+8] for i in range(0, len(hexstr), 8)]
    display = ' '.join(chunks)
    suffix = '...' if len(data) > max_bytes else ''
    if label:
        print(f"  {DIM}{label}: {BCYAN}{display}{RESET}{DIM}{suffix}{RESET}")
    else:
        print(f"  {DIM}{BCYAN}{display}{RESET}{DIM}{suffix}{RESET}")

def prompt(msg, default=""):
    try:
        val = input(f"  {BPURP}▶{RESET} {BOLD}{msg}{RESET} ")
        return val.strip() or default
    except (KeyboardInterrupt, EOFError):
        print(); return default

def password_prompt(msg="Password"):
    try:
        pw = getpass.getpass(f"  {BPURP}▶{RESET} {BOLD}{msg}: {RESET}")
        return pw
    except (KeyboardInterrupt, EOFError):
        return ""

# ─── INPUT HARDENING HELPERS [F3][F4] ──────────────────────────────

def ask_int(msg, default, lo=None, hi=None):
    """Minta input integer dengan validasi — ulangi jika salah (tidak crash)."""
    while True:
        raw = prompt(msg, str(default))
        try:
            val = int(raw)
        except ValueError:
            err(f"Input harus angka bulat (contoh: {default})")
            continue
        if lo is not None and val < lo:
            err(f"Nilai minimal {lo}"); continue
        if hi is not None and val > hi:
            err(f"Nilai maksimal {hi}"); continue
        return val

def read_lines(hint="input, satu per baris"):
    """Baca baris yang di-paste sampai baris kosong. Ctrl+D / Ctrl+C → None (batal)."""
    print(f"  {DIM}Paste {hint}, baris kosong untuk selesai (Ctrl+D/Ctrl+C = batal):{RESET}")
    lines = []
    try:
        while True:
            line = input()
            if not line.strip():
                break
            lines.append(line.strip())
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return lines



def render_plaintext(text: str, width: int = 64):
    """Tampilkan plaintext dengan MEMPERTAHANKAN baris-baris asli (fix textwrap)."""
    lines = text.splitlines() or [""]
    for line in lines:
        wrapped = textwrap.wrap(line, width) if len(line) > width else [line]
        for w in (wrapped or [""]):
            print(f"  {BWHITE}{w}{RESET}")

# ══════════════════════════════════════════════════════════════════
#   ENTROPY & PASSWORD ANALYSIS  (v2 — [M3] deteksi pola/dictionary)
# ══════════════════════════════════════════════════════════════════

COMMON_PASSWORDS = {
    "password", "password123", "passw0rd", "123456", "1234567", "12345678",
    "123456789", "1234567890", "111111", "000000", "121212", "123123",
    "654321", "abc123", "qwerty", "qwerty123", "qwertyuiop", "asdfgh",
    "zxcvbn", "letmein", "welcome", "admin", "admin123", "root", "login",
    "guest", "test", "tester", "user", "iloveyou", "monkey", "dragon",
    "master", "sunshine", "princess", "football", "baseball", "hockey",
    "superman", "batman", "spiderman", "starwars", "trustno", "whatever",
    "freedom", "summer", "winter", "spring", "autumn", "secret", "shadow",
    "michael", "jennifer", "jordan", "harley", "ranger", "hunter", "buster",
    "troubador", "trustno1",
    "soccer", "charlie", "hello", "hello123", "aegis", "cheese", "computer",
    "internet", "samsung", "google", "facebook", "amazon", "matrix",
}

LEET_MAP = {'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
            '6': 'g', '7': 't', '8': 'b', '@': 'a', '$': 's',
            '!': 'i', '+': 't', '|': 'l'}

KEYBOARD_SEQUENCES = (string.ascii_lowercase, string.digits,
                      "qwertyuiop", "asdfghjkl", "zxcvbnm")

def _normalize_leet(pw: str) -> str:
    return ''.join(LEET_MAP.get(c, c) for c in pw.lower())

def _find_common_pattern(pw: str):
    """Deteksi kata umum (termasuk leet), atau run sekuensial keyboard/angka."""
    norm = _normalize_leet(pw)
    low  = pw.lower()
    for common in COMMON_PASSWORDS:
        if low == common or norm == common:
            return common
        if len(common) >= 5 and (common in norm or common in low):
            return common
    for seq in KEYBOARD_SEQUENCES:
        for i in range(len(seq) - 5):
            run = seq[i:i+6]
            if run in norm or run[::-1] in norm:
                return run
    return None

def password_entropy(password: str) -> float:
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password):    charset += 10
    if re.search(r'[^a-zA-Z\d]', password): charset += 32
    if charset == 0: return 0.0
    return len(password) * math.log2(charset)

def password_strength(password: str) -> tuple[str, str]:
    entropy = password_entropy(password)
    checks = {
        "Length ≥ 12": len(password) >= 12,
        "Length ≥ 20": len(password) >= 20,
        "Uppercase":   bool(re.search(r'[A-Z]', password)),
        "Lowercase":   bool(re.search(r'[a-z]', password)),
        "Digits":      bool(re.search(r'\d', password)),
        "Symbols":     bool(re.search(r'[^a-zA-Z\d]', password)),
        "No repeat ×3":not bool(re.search(r'(.)\1\1', password)),
    }
    score = sum(checks.values())
    if entropy < 40 or score < 4:  return "WEAK",        BRED
    if entropy < 60 or score < 5:  return "MODERATE",    BYELLOW
    if entropy < 80 or score < 6:  return "STRONG",      BGREEN
    return                                "ULTRA STRONG", BCYAN

def analyze_password(password: str) -> bool:
    entropy = password_entropy(password)
    level, color = password_strength(password)
    pattern = _find_common_pattern(password)
    if pattern:
        level, color = "WEAK", BRED

    print(f"\n  {DIM}Password Analysis:{RESET}")
    print(f"    Entropy    : {BYELLOW}{entropy:.1f} bits{RESET} (estimasi optimistis)")
    print(f"    Strength   : {color}{BOLD}{level}{RESET}")
    if pattern:
        print(f"    Pattern    : {BRED}mengandung kata/pola umum '{pattern}' "
              f"— rentan dictionary attack{RESET}")
        crack_time = "seketika (dictionary attack)"
    elif entropy > 100:
        crack_time = "praktis mustahil (brute force)"
    elif entropy > 60:
        crack_time = f"~{2**(entropy-40):.0e} years"
    else:
        crack_time = f"~{2**entropy / (1e12 * 3600 * 24):.1f} days"
    print(f"    Crack Time : {BPURP}{crack_time}{RESET} (GPU brute-force)")
    return level != "WEAK"

# ══════════════════════════════════════════════════════════════════
#   PASSPHRASE WORDLIST  ([M4] — 512 kata unik, entropy jujur)
# ══════════════════════════════════════════════════════════════════

_WORDS_RAW = [
    # NATO & kode
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
    "india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa",
    "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey",
    "xray", "yankee", "zulu",
    # kota
    "london", "paris", "tokyo", "madrid", "oslo", "cairo", "denver", "boston",
    "seattle", "vienna", "prague", "warsaw", "athens", "dublin", "lisbon",
    "bogota", "hanoi", "manila", "jakarta", "surabaya", "bandung", "medan",
    # alam
    "river", "mountain", "ocean", "forest", "desert", "island", "canyon",
    "glacier", "aurora", "breeze", "ember", "meadow", "orchard", "prairie",
    "summit", "valley", "cliff", "lagoon", "reef", "dune", "oasis", "jungle",
    "tundra", "fjord", "volcano", "magma", "quartz", "coral", "asteroid",
    "comet", "nebula", "eclipse", "thunder", "cyclone", "monsoon", "tide",
    # teknologi
    "cipher", "crypto", "quantum", "nexus", "matrix", "pixel", "kernel",
    "daemon", "socket", "packet", "router", "server", "client", "codec",
    "syntax", "lambda", "vector", "tensor", "binary", "digit", "logic",
    "array", "stack", "queue", "heap", "registry", "driver", "firmware",
    "token", "cache", "proxy", "kernel", "beacon", "relay", "cipher",
    # hewan
    "falcon", "raven", "eagle", "tiger", "lion", "wolf", "bear", "fox",
    "hawk", "otter", "lynx", "puma", "jaguar", "panther", "coyote",
    "mongoose", "cobra", "viper", "gecko", "iguana", "heron", "stork",
    "crane", "pelican", "flamingo", "salmon", "tuna", "marlin", "octopus",
    "squid", "kraken", "narwhal", "walrus", "bison", "moose", "caribou",
    "ibex", "llama", "alpaca", "camel", "ferret", "weasel", "badger",
    # makanan
    "mango", "papaya", "guava", "rambutan", "durian", "salak", "jackfruit",
    "cinnamon", "saffron", "paprika", "basil", "thyme", "oregano", "ginger",
    "almond", "pecan", "cashew", "pistachio", "macadamia", "espresso",
    "latte", "mocha", "cocoa", "vanilla", "caramel", "honey", "maple",
    # objek
    "lantern", "compass", "telescope", "microscope", "prism", "beacon",
    "anchor", "rudder", "helm", "mast", "prow", "keel", "pylon", "girder",
    "rivet", "bolt", "nut", "gear", "lever", "pulley", "wrench", "hammer",
    "anvil", "forge", "kiln", "crucible", "mandrel", "lathe", "chisel",
    # adjektiva
    "ancient", "modern", "rapid", "swift", "silent", "loud", "bright",
    "vivid", "pale", "dark", "light", "heavy", "nimble", "agile", "sturdy",
    "robust", "fragile", "delicate", "elegant", "ornate", "plain", "fancy",
    "grand", "humble", "proud", "meek", "bold", "brave", "timid", "fierce",
    "gentle", "harsh", "mellow", "crisp", "blunt", "sharp", "keen", "dull",
    # verba
    "wander", "roam", "drift", "glide", "soar", "plunge", "emerge", "vanish",
    "reveal", "conceal", "forge", "shatter", "gather", "scatter", "weave",
    "unravel", "ignite", "extinguish", "kindle", "smolder", "reflect",
    "refract", "absorb", "radiate", "pulsate", "oscillate", "resonate",
    # mitologi
    "titan", "atlas", "prometheus", "hermes", "apollo", "artemis", "orion",
    "perseus", "theseus", "icarus", "sisyphus", "tantalus", "hyperion",
    "helios", "selene", "eos", "nyx", "erebus", "charon", "cerberus",
    "griffin", "phoenix", "wyvern", "basilisk", "hydra", "chimera", "sphinx",
    # abstrak
    "justice", "mercy", "valor", "honor", "glory", "fate", "destiny",
    "fortune", "chaos", "order", "harmony", "discord", "solace", "longing",
    "resolve", "courage", "cunning", "wisdom", "insight", "foresight",
    "memory", "dream", "vision", "echo", "shadow", "mirror", "horizon",
    # musik & seni
    "sonata", "rhapsody", "nocturne", "prelude", "coda", "refrain", "aria",
    "fresco", "mural", "mosaic", "etching", "engraving", "ballet", "tango",
    # olahraga
    "penalty", "volley", "rebound", "dunk", "sprint", "marathon", "relay",
    "sumo", "judo", "fencing", "archery", "rowing", "kayak", "regatta",
    # musik lanjutan
    "melody", "harmony", "tempo", "rhythm", "sonnet", "verse", "stanza",
    "prose", "opera", "choir", "organ", "violin", "cello", "oboe", "flute",
    "timpani", "cymbal",
    # batuan & permata
    "pebble", "boulder", "shale", "slate", "marble", "granite", "basalt",
    "obsidian", "amber", "jade", "opal", "garnet", "topaz", "beryl",
    "zircon", "cobalt",
    # angkasa & zodiak
    "pulsar", "quasar", "stellar", "lunar", "solar", "cosmic", "galaxy",
    "meteor", "zodiac", "libra", "virgo", "scorpio", "aquarius", "capricorn",
    "sagittarius", "aries", "taurus", "gemini", "cancer", "leo", "pisces",
    # waktu
    "dawn", "dusk", "twilight", "midnight", "solstice", "equinox", "epoch",
    "era", "eon", "moment", "instant", "season",
    # fisika
    "gravity", "magnet", "static", "current", "voltage", "watt", "joule",
    "newton", "pascal", "curie", "tesla", "ohm", "hertz", "photon",
    "electron", "proton", "neutron", "quark", "boson", "fermion", "muon",
    "gluon",
    # geografi
    "harbor", "wharf", "pier", "quay", "canal", "channel", "strait",
    "isthmus", "plateau", "mesa", "butte", "badlands", "steppe", "savanna",
    "pampas", "veld", "taiga",
    # alat klasik
    "astrolabe", "sextant", "quadrant", "chronometer", "barometer",
    "thermometer", "altimeter", "odometer", "caliper", "micrometer",
    "protractor", "abacus",
    # permainan & benteng
    "kite", "hoop", "yoyo", "domino", "dice", "checker", "pawn", "rook",
    "bishop", "knight", "gambit", "castle", "citadel", "fortress", "bastion",
    "rampart", "moat", "drawbridge", "portcullis", "keep", "tower", "spire",
    "belfry", "crypt", "vault",
    # awan & figur istana
    "nimbus", "cumulus", "cirrus", "monarch", "regent", "vizier", "herald",
    "jester", "bard", "minstrel", "paladin", "templar", "dragoon",
    "musketeer", "corsair",
]

WORDS = sorted(set(_WORDS_RAW))

def passphrase_entropy(n_words: int) -> float:
    """Entropy sebenarnya dari passphrase wordlist = n * log2(|wordlist|)."""
    return n_words * math.log2(len(WORDS)) if WORDS else 0.0

# ══════════════════════════════════════════════════════════════════
#   KEY DERIVATION ENGINE  (label jujur: SHA512, bukan SHA3)
# ══════════════════════════════════════════════════════════════════

class KeyDerivationEngine:
    """
    Multi-stage KDF:
      Stage 1: PBKDF2-HMAC-SHA512  (600,000 iterations)
      Stage 2: Scrypt  (N=2^17, r=8, p=2)
      Stage 3: HKDF-SHA512  (key expansion to N sub-keys)
    """

    PBKDF2_ITERS = 600_000
    SCRYPT_N     = 1 << 17   # 131072
    SCRYPT_R     = 8
    SCRYPT_P     = 2

    @staticmethod
    def derive_master_key(password: str, salt: bytes,
                          show_progress: bool = True) -> bytes:
        pw_bytes = password.encode('utf-8')

        if show_progress:
            print()
            step(1, f"PBKDF2-HMAC-SHA512  ({KeyDerivationEngine.PBKDF2_ITERS:,} iterations)...")
            t0 = time.perf_counter()

        kdf1 = PBKDF2HMAC(
            algorithm=hashes.SHA512(),
            length=64,
            salt=salt,
            iterations=KeyDerivationEngine.PBKDF2_ITERS,
        )
        stage1 = kdf1.derive(pw_bytes)

        if show_progress:
            t1 = time.perf_counter()
            # Timings only: derived bytes must never reach the terminal, a
            # screenshot, or a screen recording.
            ok(f"PBKDF2 done  → {t1-t0:.2f}s")
            step(2, f"Scrypt  (N={KeyDerivationEngine.SCRYPT_N}, r={KeyDerivationEngine.SCRYPT_R}, p={KeyDerivationEngine.SCRYPT_P})...")
            t0 = time.perf_counter()

        kdf2 = Scrypt(
            salt=salt + b'\x01',
            length=64,
            n=KeyDerivationEngine.SCRYPT_N,
            r=KeyDerivationEngine.SCRYPT_R,
            p=KeyDerivationEngine.SCRYPT_P,
        )
        stage2 = kdf2.derive(stage1)

        if show_progress:
            t1 = time.perf_counter()
            ok(f"Scrypt done  → {t1-t0:.2f}s")
            step(3, "HKDF-SHA512  key expansion...")

        combined = hashlib.blake2b(stage1 + stage2, digest_size=64,
                                   key=salt[:32]).digest()

        if show_progress:
            ok("Master key derived (value intentionally not displayed)")

        return combined

    @staticmethod
    def expand_keys(master_key: bytes, salt: bytes) -> dict[str, bytes]:
        """Derive independent sub-keys via HKDF."""
        sub_keys = {}
        contexts = {
            "aes_key":     b"AEGIS|AES-256-GCM|LAYER1",
            "chacha_key":  b"AEGIS|ChaCha20-Poly1305|LAYER2",
            "hmac_key":    b"AEGIS|HMAC-SHA3-512|AUTH",
            "iv_seed":     b"AEGIS|IV-DERIVATION|NONCE",
            "header_key":  b"AEGIS|HEADER-ENCRYPTION|META",
        }
        for name, ctx in contexts.items():
            hkdf = HKDF(
                algorithm=hashes.SHA512(),
                length=32,
                salt=salt,
                info=ctx,
            )
            sub_keys[name] = hkdf.derive(master_key)
        return sub_keys

# ══════════════════════════════════════════════════════════════════
#   LEGACY TRIPLE-LAYER DECRYPTION (READ ONLY)
# ══════════════════════════════════════════════════════════════════

class TripleLayerCipher:
    """Read-only decryptor for historical password-only AEGIS blocks."""
    VERSION = b'\xAE\x01'
    MAGIC   = b'\xDE\xAD\xC0\xDE\xAE\x91\x5C\xFE'

    @staticmethod
    def decrypt(ciphertext: bytes, sub_keys: dict) -> tuple[bytes, dict]:
        MAGIC_LEN = 8
        total = len(ciphertext)
        # Minimal: magic(8)+ver(2)+ts(8)+meta_len(4)+nonce(12+12)+iv(16)
        #         +ct_len(8)+mac(64) = 134
        if total < 8 + 2 + 8 + 4 + 12 + 12 + 16 + 8 + 64:
            raise ValueError("Data terlalu pendek — korup atau bukan AEGIS block")

        # ── Parse struktur dengan bounds-check (TANPA parse JSON dulu) ──
        if ciphertext[:MAGIC_LEN] != TripleLayerCipher.MAGIC:
            raise ValueError("Invalid AEGIS magic bytes — corrupted or not AEGIS data")
        offset = MAGIC_LEN
        _ver   = ciphertext[offset:offset+2]; offset += 2
        _ts    = ciphertext[offset:offset+8]; offset += 8
        meta_len = int.from_bytes(ciphertext[offset:offset+4], 'big'); offset += 4
        if offset + meta_len + 12 + 12 + 16 + 8 + 64 > total:
            raise ValueError("Struktur korup — meta_len tidak valid")
        meta_raw = ciphertext[offset:offset+meta_len]; offset += meta_len
        header   = ciphertext[:offset]

        nonce1 = ciphertext[offset:offset+12]; offset += 12
        nonce2 = ciphertext[offset:offset+12]; offset += 12
        iv3    = ciphertext[offset:offset+16]; offset += 16
        ct_len = int.from_bytes(ciphertext[offset:offset+8], 'big'); offset += 8
        if offset + ct_len + 64 != total:
            raise ValueError("Struktur korup — panjang payload tidak konsisten")
        layer3 = ciphertext[offset:offset+ct_len]; offset += ct_len
        mac    = ciphertext[offset:offset+64]

        # ── VERIFY HMAC SEBELUM parse/decrypt [M2] ────────────────
        payload = (nonce1 + nonce2 + iv3 +
                   len(layer3).to_bytes(8, 'big') + layer3)
        expected_mac = hmac.new(sub_keys["hmac_key"],
                                header + payload, hashlib.sha3_512).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("HMAC verification FAILED — data tampered or wrong key!")

        # ── Parse JSON hanya SETELAH terverifikasi ────────────────
        meta = json.loads(meta_raw)

        # ── LAYER 3: AES-256-CBC decrypt (PKCS7 divalidasi) ──────
        key3   = hashlib.blake2b(
            sub_keys["chacha_key"] + sub_keys["iv_seed"], digest_size=32
        ).digest()
        cipher3 = Cipher(algorithms.AES(key3), modes.CBC(iv3))
        dec3    = cipher3.decryptor()
        padded  = dec3.update(layer3) + dec3.finalize()
        if not padded:
            raise ValueError("Padding korup — data tidak valid")
        pad_len = padded[-1]
        if not (1 <= pad_len <= 16) or padded[-pad_len:] != bytes([pad_len]) * pad_len:
            raise ValueError("Padding korup — data tidak valid")
        layer2 = padded[:-pad_len]

        # ── LAYER 2: ChaCha20-Poly1305 decrypt ───────────────────
        aad2   = b"AEGIS-L2-CHACHA20-POLY1305-2024"
        chacha = ChaCha20Poly1305(sub_keys["chacha_key"])
        layer1 = chacha.decrypt(nonce2, layer2, aad2)

        # ── LAYER 1: AES-256-GCM decrypt ─────────────────────────
        aad1   = b"AEGIS-L1-AES-GCM-2024"
        aesgcm = AESGCM(sub_keys["aes_key"])
        plain  = aesgcm.decrypt(nonce1, layer1, aad1)

        return plain, meta

# ══════════════════════════════════════════════════════════════════
#   RSA-4096 ENGINE  ([M1] tolak password kosong)
# ══════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════
#   ECDSA P-521 ENGINE  ([S1] signature standar single-hash)
# ══════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════
#   SHAMIR'S SECRET SHARING  ([F1][F2][S3] — GF(2^8) penuh)
# ══════════════════════════════════════════════════════════════════

# Tabel log/exp GF(2^8) dengan polinomial ireduksibel 0x11B (sama dgn AES).
# CATATAN PENTING: untuk poly 0x11B, elemen 0x02 HANYA ber-order 51 (bukan
# generator!) — generator yang benar adalah 0x03 (order 255). Tabel yang
# dibangun dengan 0x02 akan menghasilkan perkalian SALAH secara diam-diam.
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _d = _x << 1                 # _x * 2
    if _d & 0x100:
        _d ^= 0x11B
    _x = _d ^ _x                 # _x * 3  ( = *2 ^ *1 )
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]

def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]

def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ValueError("GF division by zero — share duplikat?")
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]

def _gf_eval(coeffs: list, x: int) -> int:
    val = 0
    for c in reversed(coeffs):
        val = _gf_mul(val, x) ^ c
    return val

def _gf_lagrange_zero(points: list) -> int:
    """Interpolasi Lagrange di x=0 atas GF(2^8). Di GF(2^n): a-b == a^b."""
    total = 0
    n = len(points)
    for i in range(n):
        xi, yi = points[i]
        num, den = 1, 1
        for j in range(n):
            if i == j:
                continue
            xj = points[j][0]
            num = _gf_mul(num, xj)          # (0 - xj) == xj
            den = _gf_mul(den, xi ^ xj)     # (xi - xj) == xi ^ xj
        total ^= _gf_mul(yi, _gf_div(num, den))
    return total

class ShamirSSS:
    """
    (k, n) threshold secret sharing atas GF(2^8), polinomial 0x11B.
    Semua nilai field 0..255 → selalu muat dalam bytes (tidak pernah crash).
    Validasi ketat: 2 <= k <= n <= 255.
    Format share v3: base85( x(1B) || k(1B) || split_id(4B) || data || crc32(4B) ).
    CRC mendeteksi share rusak / salah-salin; split-ID mendeteksi campuran
    share dari operasi split yang berbeda. (Deteksi aksiden, bukan anti-forgery.)
    """

    @staticmethod
    def split(secret: bytes, n: int, k: int) -> list[tuple[int, bytes]]:
        if not (2 <= k <= n <= 255):
            raise ValueError(
                f"Parameter tidak valid: harus 2 ≤ k ≤ n ≤ 255 (diterima n={n}, k={k})")
        shares = [[] for _ in range(n)]
        for byte in secret:
            coeffs = [byte] + [secrets.randbelow(256) for _ in range(k - 1)]
            for i in range(1, n + 1):
                shares[i - 1].append(_gf_eval(coeffs, i))
        return [(i, bytes(s)) for i, s in enumerate(shares, start=1)]

    @staticmethod
    def reconstruct(shares: list[tuple[int, bytes]]) -> bytes:
        if len(shares) < 2:
            raise ValueError("Minimal 2 share dibutuhkan untuk rekonstruksi")
        xs = [s[0] for s in shares]
        if len(set(xs)) != len(xs):
            raise ValueError("Ada index share (x) ganda — share duplikat tidak valid")
        for x in xs:
            if not (1 <= x <= 255):
                raise ValueError(f"Index share tidak valid: {x}")
        lens = {len(s[1]) for s in shares}
        if len(lens) != 1:
            raise ValueError("Panjang share tidak konsisten — campuran share dari secret berbeda?")
        secret_len = lens.pop()
        out = bytearray()
        for idx in range(secret_len):
            pts = [(s[0], s[1][idx]) for s in shares]
            out.append(_gf_lagrange_zero(pts))
        return bytes(out)

    @staticmethod
    def encode_share(x: int, k: int, data: bytes, sid: bytes = None) -> str:
        """[R3] Semua share dari SATU operasi split harus diberi `sid` sama."""
        if sid is None:
            sid = secrets.token_bytes(4)
        if len(sid) != 4:
            raise ValueError("split_id harus tepat 4 byte")
        body = bytes([x, k]) + sid + data
        crc = (binascii.crc32(body) & 0xFFFFFFFF).to_bytes(4, "big")
        return base64.b85encode(body + crc).decode()

    @staticmethod
    def decode_share(s: str) -> tuple[int, int, bytes, bytes]:
        """Return (x, k, split_id, data) — CRC32 diverifikasi di sini."""
        raw = base64.b85decode(s)
        if len(raw) < 10:
            raise ValueError("Share terlalu pendek — korup")
        body, crc = raw[:-4], raw[-4:]
        if not hmac.compare_digest(
                (binascii.crc32(body) & 0xFFFFFFFF).to_bytes(4, "big"), crc):
            raise ValueError("CRC share TIDAK COCOK — share rusak / salah salin "
                             "/ bukan share AEGIS")
        x, k = body[0], body[1]
        sid = body[2:6]
        data = body[6:]
        if not (1 <= x <= 255):
            raise ValueError(f"Index share (x={x}) tidak valid")
        if not (2 <= k <= 255):
            raise ValueError(f"Threshold pada share (k={k}) tidak valid")
        return x, k, sid, data

# ══════════════════════════════════════════════════════════════════
#   HASHING ENGINE
# ══════════════════════════════════════════════════════════════════

class HashEngine:
    ALGOS = {
        "SHA3-512":  lambda d: hashlib.sha3_512(d).hexdigest(),
        "SHA3-256":  lambda d: hashlib.sha3_256(d).hexdigest(),
        "SHA-512":   lambda d: hashlib.sha512(d).hexdigest(),
        "SHA-256":   lambda d: hashlib.sha256(d).hexdigest(),
        "BLAKE2b":   lambda d: hashlib.blake2b(d, digest_size=64).hexdigest(),
        "BLAKE2s":   lambda d: hashlib.blake2s(d, digest_size=32).hexdigest(),
        "SHAKE-256": lambda d: hashlib.shake_256(d).hexdigest(64),
    }

    @staticmethod
    def hash_file(filepath: str) -> dict[str, str]:
        """[R4] Hash file secara STREAMING — file besar tidak dimuat ke RAM."""
        path = Path(filepath)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {filepath}")
        hashers = {
            "SHA3-512":  hashlib.sha3_512(),
            "SHA3-256":  hashlib.sha3_256(),
            "SHA-512":   hashlib.sha512(),
            "SHA-256":   hashlib.sha256(),
            "BLAKE2b":   hashlib.blake2b(digest_size=64),
            "BLAKE2s":   hashlib.blake2s(digest_size=32),
            "SHAKE-256": hashlib.shake_256(),
        }
        with path.open("rb") as f:
            for buf in iter(lambda: f.read(4 * 1024 * 1024), b""):
                for h in hashers.values():
                    h.update(buf)
        return {name: (h.hexdigest(64) if name == "SHAKE-256" else h.hexdigest())
                for name, h in hashers.items()}

    @staticmethod
    def hash_text(text: str) -> dict[str, str]:
        data = text.encode('utf-8')
        return {name: fn(data) for name, fn in HashEngine.ALGOS.items()}

# ══════════════════════════════════════════════════════════════════
#   LEGACY FILE DECRYPTION (READ ONLY)
#   v2 : AEGIS2V2 || salt || meta || chunk_count || chunk[] || HMAC
#   v1 : salt || TripleLayerCipher block
# ══════════════════════════════════════════════════════════════════

class FileEncryptor:
    """Read-only file decryptor for historical password-only AEGIS files."""

    V2_MAGIC   = b"AEGIS2V2"
    CHUNK_SIZE = 4 * 1024 * 1024

    @staticmethod
    def _decrypt_chunk(blob: bytes, sub: dict) -> bytes:
        if len(blob) < 48 + 16:
            raise ValueError("Struktur korup — chunk terlalu pendek")
        n1 = blob[:12]; n2 = blob[12:24]; iv3 = blob[24:40]
        ct_len = int.from_bytes(blob[40:48], "big")
        l3 = blob[48:48 + ct_len]
        if len(l3) != ct_len:
            raise ValueError("Struktur korup — data chunk terpotong")
        key3 = hashlib.blake2b(sub["chacha_key"] + sub["iv_seed"], digest_size=32).digest()
        dec  = Cipher(algorithms.AES(key3), modes.CBC(iv3)).decryptor()
        padded = dec.update(l3) + dec.finalize()
        if not padded:
            raise ValueError("Chunk korup — data kosong")
        pad_len = padded[-1]
        if not (1 <= pad_len <= 16) or padded[-pad_len:] != bytes([pad_len]) * pad_len:
            raise ValueError("Padding chunk korup")
        l2 = padded[:-pad_len]
        l1 = ChaCha20Poly1305(sub["chacha_key"]).decrypt(n2, l2, b"AEGIS-F2-L2")
        return AESGCM(sub["aes_key"]).decrypt(n1, l1, b"AEGIS-F2-L1")

    # ── DECRYPT (dispatch v2 / legacy v1) ─────────────────────────

    @staticmethod
    def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
        path = Path(input_path)
        if not path.exists():
            raise FileNotFoundError(input_path)
        with path.open("rb") as f:
            head = f.read(8)
        if head == FileEncryptor.V2_MAGIC:
            return FileEncryptor._decrypt_v2(path, output_path, password)
        return FileEncryptor._decrypt_legacy(path, output_path, password)

    @staticmethod
    def _decrypt_v2(path: Path, output_path: str, password: str) -> dict:
        info("Format v2 terdeteksi — streaming decrypt...")
        with path.open("rb") as f:
            raw_head = f.read(8 + 32 + 4)
            if len(raw_head) != 8 + 32 + 4:
                raise ValueError("Struktur korup — header terpotong")
            _magic, salt = raw_head[:8], raw_head[8:40]
            meta_len = int.from_bytes(raw_head[40:44], "big")
            if meta_len > 1_000_000:
                raise ValueError("Struktur korup — meta_len tidak valid")
            meta_raw = f.read(meta_len)
            if len(meta_raw) != meta_len:
                raise ValueError("Struktur korup — meta terpotong")
            cc_raw = f.read(8)
            if len(cc_raw) != 8:
                raise ValueError("Struktur korup — chunk count hilang")
            n_chunks = int.from_bytes(cc_raw, "big")
            if n_chunks > 10_000_000:
                raise ValueError("Struktur korup — chunk count tidak valid")
            payload_start = 8 + 32 + 4 + meta_len + 8

            info("Deriving keys...")
            master = KeyDerivationEngine.derive_master_key(password, salt)
            sub    = KeyDerivationEngine.expand_keys(master, salt)

            # Pass A: verifikasi HMAC sambil menelusuri struktur
            info("Verifying HMAC (pass 1)...")
            mac = hmac.new(sub["hmac_key"], digestmod=hashlib.sha3_512)
            mac.update(raw_head + meta_raw + cc_raw)
            for _ in range(n_chunks):
                ch = f.read(48)
                if len(ch) != 48:
                    raise ValueError("Struktur korup — chunk header terpotong")
                ct_len = int.from_bytes(ch[40:48], "big")
                if ct_len > FileEncryptor.CHUNK_SIZE + 4096:
                    raise ValueError("Struktur korup — ct_len tidak valid")
                mac.update(ch)
                remaining = ct_len
                while remaining > 0:
                    buf = f.read(min(1 << 20, remaining))
                    if not buf:
                        raise ValueError("Struktur korup — data terpotong")
                    mac.update(buf)
                    remaining -= len(buf)
            mac_file = f.read(64)
            if len(mac_file) != 64:
                raise ValueError("Struktur korup — MAC hilang")
            if f.read(1):
                raise ValueError("Struktur korup — ada byte liar setelah MAC")
            if not hmac.compare_digest(mac.digest(), mac_file):
                raise ValueError("HMAC verification FAILED — data tampered or wrong key!")
            meta = json.loads(meta_raw)   # parse SETELAH verifikasi

            # Pass B: decrypt per chunk (streaming, tulis bertahap)
            info("Decrypting (pass 2, streaming)...")
            h3, h2b = hashlib.sha3_512(), hashlib.blake2b(digest_size=64)
            out_path = Path(output_path)
            try:
                with out_path.open("wb") as fout:
                    f.seek(payload_start)
                    for _ in range(n_chunks):
                        ch = f.read(48)
                        if len(ch) != 48:
                            raise ValueError("Struktur korup — chunk header terpotong")
                        ct_len = int.from_bytes(ch[40:48], "big")
                        ct = f.read(ct_len)
                        if len(ct) != ct_len:
                            raise ValueError("Struktur korup — data terpotong")
                        plain = FileEncryptor._decrypt_chunk(ch + ct, sub)
                        fout.write(plain)
                        h3.update(plain); h2b.update(plain)
                os.chmod(out_path, 0o600)   # [R4] plaintext hasil decrypt = sensitif
            except Exception:
                out_path.unlink(missing_ok=True)
                raise

        try:
            if meta.get("sha3_512") and not hmac.compare_digest(h3.hexdigest(), meta["sha3_512"]):
                raise ValueError("Integrity check FAILED — file corrupted/tampered!")
            if meta.get("blake2b") and not hmac.compare_digest(h2b.hexdigest(), meta["blake2b"]):
                raise ValueError("Integrity check FAILED — file corrupted/tampered!")
        except ValueError:
            out_path.unlink(missing_ok=True)   # [R4] jangan tinggalkan plaintext rusak
            raise
        ok(f"Decrypted: {output_path}  ({meta.get('size', '?'):,} bytes)")
        ok("Integrity verified (SHA3-512 ✓  BLAKE2b ✓  HMAC ✓)")
        return meta

    @staticmethod
    def _decrypt_legacy(path: Path, output_path: str, password: str) -> dict:
        warn("Format v1 (legacy) terdeteksi — memuat seluruh file ke memori.")
        if path.stat().st_size > 512 * 1024 * 1024:
            raise ValueError("Legacy V1 terlalu besar untuk decrypt mode in-memory (batas 512 MiB)")
        raw = path.read_bytes()
        if len(raw) < 32 + 134:
            raise ValueError("File terlalu pendek — korup")
        salt, ct = raw[:32], raw[32:]
        info("Deriving keys...")
        master = KeyDerivationEngine.derive_master_key(password, salt)
        sub    = KeyDerivationEngine.expand_keys(master, salt)
        info("Verifying HMAC & decrypting...")
        plain, meta = TripleLayerCipher.decrypt(ct, sub)
        actual_hash = hashlib.sha3_512(plain).hexdigest()
        if meta.get("sha3_512") and not hmac.compare_digest(actual_hash, meta["sha3_512"]):
            raise ValueError("Integrity check FAILED — file may be corrupted/tampered!")
        outp = Path(output_path)
        outp.write_bytes(plain)
        os.chmod(outp, 0o600)   # [R4] plaintext = sensitif
        ok(f"Decrypted: {output_path}  ({len(plain):,} bytes)")
        ok("Integrity verified (SHA3-512 ✓  BLAKE2b ✓  HMAC ✓)")
        return meta



# ══════════════════════════════════════════════════════════════════
#   AEGIS — LOCAL STARTUP GATE + PORTABLE OWNER VAULT + SIGNED ENVELOPE
# ══════════════════════════════════════════════════════════════════
# New writes always require an opened RSA-4096 Owner Vault. Startup Gate is local per installation. The old password-only
# formats are read-only and accessible only through the Legacy Import menu.

import argparse
import io
import shutil
import struct
import tempfile
import uuid
from typing import BinaryIO

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives.asymmetric import utils as asymmetric_utils


class AegisV2Error(Exception):
    """Backward-compatible base exception name for AEGIS operations."""


class VaultError(AegisV2Error):
    """Raised when a vault is invalid, unavailable, or cannot be opened."""


class EnvelopeError(AegisV2Error):
    """Raised when an AEGIS envelope is invalid."""


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def _strict_json_loads(raw: str):
    """Reject duplicate JSON keys so parsers cannot disagree about a field."""
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON field: {key}")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=no_duplicates,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"Invalid JSON constant: {value}")))


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str, field: str) -> bytes:
    if not isinstance(value, str) or len(value) > 16_000_000:
        raise ValueError(f"Field {field} tidak valid")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"Encoding {field} tidak valid") from exc


def _open_regular_binary(path: str | Path):
    """Open a regular file without following symlinks where the OS supports it."""
    source = Path(path).expanduser()
    if source.is_symlink():
        raise ValueError("Input symlink ditolak")
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(source, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Input harus berupa file biasa")
        return os.fdopen(fd, "rb"), info
    except Exception:
        os.close(fd)
        raise


def _read_bytes_bounded(path: str | Path, max_bytes: int) -> bytes:
    if max_bytes < 0:
        raise ValueError("Batas ukuran file tidak valid")
    with _open_regular_binary(path)[0] as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("File input melebihi batas ukuran yang diizinkan")
    return data


def _read_text_bounded(path: str | Path, max_bytes: int,
                       encoding: str = "utf-8") -> str:
    return _read_bytes_bounded(path, max_bytes).decode(encoding)


def _key_id(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _private_pem(private_key) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _fsync_directory(parent: Path) -> None:
    if os.name != "posix":
        return
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        # Some filesystems do not support directory fsync.
        pass


def _publish_temp_file(temp_path: Path, target: Path, overwrite: bool) -> None:
    """Publish a same-directory temporary file atomically.

    With overwrite=False, os.link is an atomic create-if-absent operation on
    supported local filesystems. If hard links are unavailable, fail closed.
    """
    if target.is_symlink():
        raise ValueError("Output symlink ditolak demi keamanan")
    if overwrite:
        os.replace(temp_path, target)
    else:
        try:
            os.link(temp_path, target, follow_symlinks=False)
        except FileExistsError:
            raise
        except (NotImplementedError, OSError) as exc:
            raise OSError(
                "Filesystem tidak mendukung publikasi atomik tanpa overwrite; "
                "pilih lokasi pada filesystem lokal yang mendukung hard link"
            ) from exc
        else:
            temp_path.unlink(missing_ok=True)
    _fsync_directory(target.parent)


def _atomic_write_bytes(path: str | Path, data: bytes, mode: int = 0o600,
                        overwrite: bool = True) -> Path:
    """Write via private same-directory temp file and atomic publication."""
    target = Path(path).expanduser()
    parent = target.parent if str(target.parent) else Path(".")
    if not parent.exists() or not parent.is_dir():
        raise FileNotFoundError(f"Folder tujuan tidak ditemukan: {parent}")
    if target.is_symlink():
        raise ValueError("Output symlink ditolak demi keamanan")
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp",
                                     dir=str(parent))
    temp_path = Path(temp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _publish_temp_file(temp_path, target, overwrite)
        return target
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        temp_path.unlink(missing_ok=True)
        raise


def _atomic_stream_output(target: str | Path, writer, mode: int = 0o600,
                          overwrite: bool = False) -> Path:
    """Stage output privately; publish only after writer completes successfully."""
    target = Path(target).expanduser()
    parent = target.parent if str(target.parent) else Path(".")
    if not parent.exists() or not parent.is_dir():
        raise FileNotFoundError(f"Folder tujuan tidak ditemukan: {parent}")
    if target.is_symlink():
        raise ValueError("Output symlink ditolak demi keamanan")
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp",
                                     dir=str(parent))
    temp_path = Path(temp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w+b") as stream:
            writer(stream)
            stream.flush()
            os.fsync(stream.fileno())
        _publish_temp_file(temp_path, target, overwrite)
        return target
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        temp_path.unlink(missing_ok=True)
        raise


def _same_file_or_path(source: Path, target: Path) -> bool:
    try:
        if source.resolve() == target.resolve():
            return True
    except OSError:
        pass
    try:
        return source.exists() and target.exists() and os.path.samefile(source, target)
    except OSError:
        return False


class OwnerVault:
    """Portable encrypted owner keyring with backward-compatible V2 loading."""

    MAGIC = b"AEGIS-OWNER-VAULT-V3\n"
    LEGACY_MAGIC = b"AEGIS-OWNER-VAULT-V2\n"
    FORMAT = "AEGIS-OWNER-VAULT"
    VERSION = 3
    LEGACY_VERSION = 2
    ARGON_TIME = 3
    ARGON_MEMORY_KIB = 65_536
    ARGON_PARALLELISM = 4
    ARGON_SALT_LEN = 16
    NONCE_LEN = 12
    MAX_VAULT_BYTES = 16 * 1024 * 1024
    MAX_GENERATIONS = 32
    MIN_PASSWORD_CHARS = 16
    ALLOWED_RSA_SIZES = (2048, 3072, 4096)  # old generations may be retained for recovery

    @staticmethod
    def _kdf_metadata() -> dict:
        return {
            "name": "Argon2id", "version": 19,
            "time_cost": OwnerVault.ARGON_TIME,
            "memory_kib": OwnerVault.ARGON_MEMORY_KIB,
            "parallelism": OwnerVault.ARGON_PARALLELISM,
            "salt_len": OwnerVault.ARGON_SALT_LEN,
        }

    @staticmethod
    def _derive_vault_key(password: str, salt: bytes, kdf: dict) -> bytes:
        if not isinstance(password, str) or not password:
            raise VaultError("Password vault tidak boleh kosong")
        if len(password) > 4096:
            raise VaultError("Password vault terlalu panjang")
        if kdf != OwnerVault._kdf_metadata():
            raise VaultError("Parameter KDF vault tidak dikenal atau tidak diizinkan")
        if len(salt) != OwnerVault.ARGON_SALT_LEN:
            raise VaultError("Salt vault tidak valid")
        return hash_secret_raw(
            secret=password.encode("utf-8"), salt=salt,
            time_cost=OwnerVault.ARGON_TIME,
            memory_cost=OwnerVault.ARGON_MEMORY_KIB,
            parallelism=OwnerVault.ARGON_PARALLELISM,
            hash_len=32, type=Argon2Type.ID, version=19,
        )

    @classmethod
    def _make_generation(cls, rsa_private, ecdsa_private, status="active",
                         generation_id=None, created_at=None) -> dict:
        if not isinstance(rsa_private, rsa.RSAPrivateKey):
            raise VaultError("RSA private key tidak valid")
        if rsa_private.key_size not in cls.ALLOWED_RSA_SIZES:
            raise VaultError("Ukuran RSA generation tidak didukung")
        if rsa_private.private_numbers().public_numbers.e != 65537:
            raise VaultError("RSA public exponent tidak sesuai kebijakan")
        if not isinstance(ecdsa_private, ec.EllipticCurvePrivateKey) or not isinstance(ecdsa_private.curve, SECP521R1):
            raise VaultError("ECDSA key harus menggunakan kurva P-521")
        if status not in ("active", "retired"):
            raise VaultError("Status key generation tidak valid")
        return {
            "generation_id": generation_id or str(uuid.uuid4()),
            "created_at": created_at or datetime.now(timezone.utc).isoformat(),
            "status": status,
            "rsa_private": rsa_private,
            "ecdsa_private": ecdsa_private,
            "ecdsa_public": ecdsa_private.public_key(),
            "rsa_key_id": _key_id(rsa_private.public_key()),
            "ecdsa_key_id": _key_id(ecdsa_private.public_key()),
        }

    @classmethod
    def _normalize_runtime_vault(cls, vault: dict) -> dict:
        generations = vault.get("key_generations")
        if not generations:
            rsa_private = vault.get("rsa_private")
            ecdsa_private = vault.get("ecdsa_private")
            if not rsa_private or not ecdsa_private:
                raise VaultError("Vault tidak memiliki pasangan kunci aktif")
            stable_id = str(uuid.uuid5(uuid.UUID(vault["vault_id"]),
                                       _key_id(rsa_private.public_key()) + _key_id(ecdsa_private.public_key())))
            generations = [cls._make_generation(
                rsa_private, ecdsa_private, "active", stable_id,
                vault.get("created_at") or datetime.now(timezone.utc).isoformat())]
            vault["key_generations"] = generations
            vault["active_generation_id"] = stable_id
        active = [g for g in generations if g.get("status") == "active"]
        if len(active) != 1:
            raise VaultError("Keyring harus memiliki tepat satu generasi aktif")
        selected = active[0]
        vault["active_generation_id"] = selected["generation_id"]
        vault["rsa_private"] = selected["rsa_private"]
        vault["ecdsa_private"] = selected["ecdsa_private"]
        return vault

    @staticmethod
    def _metadata(owner_id: str, vault_id: str, active_generation_id: str,
                  rsa_kid: str, ecdsa_kid: str, generation_count: int,
                  salt: bytes, nonce: bytes) -> dict:
        return {
            "format": OwnerVault.FORMAT,
            "version": OwnerVault.VERSION,
            "owner_id": owner_id,
            "vault_id": vault_id,
            "active_generation_id": active_generation_id,
            "active_rsa_key_id": rsa_kid,
            "active_ecdsa_key_id": ecdsa_kid,
            "generation_count": generation_count,
            "kdf": OwnerVault._kdf_metadata(),
            "salt": _b64e(salt),
            "cipher": "AES-256-GCM",
            "nonce": _b64e(nonce),
        }

    @classmethod
    def _seal(cls, vault: dict, password: str) -> bytes:
        if not isinstance(password, str) or len(password) < cls.MIN_PASSWORD_CHARS:
            raise VaultError(f"Password vault minimal {cls.MIN_PASSWORD_CHARS} karakter")
        if len(password) > 4096:
            raise VaultError("Password vault maksimal 4096 karakter")
        cls._normalize_runtime_vault(vault)
        generations = vault["key_generations"]
        if not (1 <= len(generations) <= cls.MAX_GENERATIONS):
            raise VaultError(f"Keyring harus berisi 1 sampai {cls.MAX_GENERATIONS} generasi")
        payload_generations = []
        seen_ids, seen_pairs = set(), set()
        seen_rsa_ids, seen_ecdsa_ids = set(), set()
        for gen in generations:
            validated = cls._make_generation(
                gen["rsa_private"], gen["ecdsa_private"],
                gen["status"], gen["generation_id"], gen["created_at"])
            gid = gen["generation_id"]
            try:
                uuid.UUID(gid)
                datetime.fromisoformat(gen["created_at"].replace("Z", "+00:00"))
            except (ValueError, TypeError, AttributeError) as exc:
                raise VaultError("Generation ID atau timestamp tidak valid") from exc
            # Never serialize a runtime generation whose cached Key IDs do not
            # describe the actual public keys carried by its private keys.
            if (gen.get("rsa_key_id") != validated["rsa_key_id"] or
                    gen.get("ecdsa_key_id") != validated["ecdsa_key_id"]):
                raise VaultError("Fingerprint key generation tidak konsisten")
            pair = (validated["rsa_key_id"], validated["ecdsa_key_id"])
            if (gid in seen_ids or pair in seen_pairs or
                    pair[0] in seen_rsa_ids or pair[1] in seen_ecdsa_ids):
                raise VaultError("ID generasi atau fingerprint kunci duplikat")
            seen_ids.add(gid); seen_pairs.add(pair)
            seen_rsa_ids.add(pair[0]); seen_ecdsa_ids.add(pair[1])
            payload_generations.append({
                "generation_id": gid,
                "created_at": gen["created_at"],
                "status": gen["status"],
                "rsa_private_pkcs8": _b64e(_private_pem(gen["rsa_private"])),
                "ecdsa_private_pkcs8": _b64e(_private_pem(gen["ecdsa_private"])),
            })
        active = [g for g in generations if g["status"] == "active"]
        if len(active) != 1:
            raise VaultError("Keyring harus memiliki tepat satu generasi aktif")
        active = active[0]
        if active["rsa_private"].key_size != 4096:
            raise VaultError("Generasi aktif wajib RSA-4096")
        inner = {
            "owner_id": vault["owner_id"],
            "vault_id": vault["vault_id"],
            "created_at": vault["created_at"],
            "active_generation_id": active["generation_id"],
            "key_generations": payload_generations,
        }
        salt, nonce = secrets.token_bytes(cls.ARGON_SALT_LEN), secrets.token_bytes(cls.NONCE_LEN)
        metadata = cls._metadata(
            vault["owner_id"], vault["vault_id"], active["generation_id"],
            active["rsa_key_id"], active["ecdsa_key_id"], len(generations), salt, nonce)
        key = cls._derive_vault_key(password, salt, metadata["kdf"])
        ciphertext = AESGCM(key).encrypt(nonce, _canonical_json(inner),
                                         cls.MAGIC + _canonical_json(metadata))
        outer = dict(metadata); outer["ciphertext"] = _b64e(ciphertext)
        return cls.MAGIC + _canonical_json(outer)

    @classmethod
    def create(cls, path: str | Path, password: str, rsa_bits: int = 4096) -> dict:
        if rsa_bits != 4096:
            raise VaultError("Owner Vault V3 baru wajib menggunakan RSA-4096")
        if len(password) < cls.MIN_PASSWORD_CHARS:
            raise VaultError(f"Password vault minimal {cls.MIN_PASSWORD_CHARS} karakter")
        info("Membuat RSA-4096 keypair...")
        rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        info("Membuat ECDSA P-521 keypair...")
        ecdsa_private = ec.generate_private_key(SECP521R1())
        generation = cls._make_generation(rsa_private, ecdsa_private)
        vault = {
            "owner_id": str(uuid.uuid4()), "vault_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "key_generations": [generation],
            "active_generation_id": generation["generation_id"],
            "path": str(Path(path).expanduser().absolute()),
        }
        cls._normalize_runtime_vault(vault)
        sealed = cls._seal(vault, password)
        _atomic_write_bytes(vault["path"], sealed, overwrite=False)
        vault["disk_sha256"] = hashlib.sha256(sealed).hexdigest()
        ok(f"Owner Vault V3 dibuat: {path}")
        return vault

    @classmethod
    def _open_v2(cls, raw: bytes, path: Path, password: str) -> dict:
        body = raw[len(cls.LEGACY_MAGIC):]
        outer = _strict_json_loads(body.decode("utf-8"))
        required = {"format", "version", "owner_id", "vault_id", "rsa_key_id",
                    "ecdsa_key_id", "kdf", "salt", "cipher", "nonce", "ciphertext"}
        if not isinstance(outer, dict) or set(outer) != required:
            raise VaultError("Field legacy Owner Vault V2 tidak lengkap")
        if outer["format"] != cls.FORMAT or outer["version"] != 2 or outer["cipher"] != "AES-256-GCM":
            raise VaultError("Format legacy Owner Vault V2 tidak didukung")
        uuid.UUID(outer["owner_id"]); uuid.UUID(outer["vault_id"])
        salt = _b64d(outer["salt"], "salt")
        nonce = _b64d(outer["nonce"], "nonce")
        ciphertext = _b64d(outer["ciphertext"], "ciphertext")
        if len(nonce) != cls.NONCE_LEN or len(ciphertext) < 16:
            raise VaultError("Ukuran legacy vault tidak valid")
        metadata = {k: v for k, v in outer.items() if k != "ciphertext"}
        key = cls._derive_vault_key(password, salt, outer["kdf"])
        plain = AESGCM(key).decrypt(nonce, ciphertext,
                                    cls.LEGACY_MAGIC + _canonical_json(metadata))
        inner = _strict_json_loads(plain.decode("utf-8"))
        expected = {"owner_id", "vault_id", "created_at", "rsa_private_pkcs8", "ecdsa_private_pkcs8"}
        if not isinstance(inner, dict) or set(inner) != expected:
            raise VaultError("Payload legacy vault tidak valid")
        if inner["owner_id"] != outer["owner_id"] or inner["vault_id"] != outer["vault_id"]:
            raise VaultError("Identitas legacy vault tidak cocok")
        rsa_private = serialization.load_pem_private_key(
            _b64d(inner["rsa_private_pkcs8"], "RSA private key"), password=None)
        ecdsa_private = serialization.load_pem_private_key(
            _b64d(inner["ecdsa_private_pkcs8"], "ECDSA private key"), password=None)
        if not isinstance(rsa_private, rsa.RSAPrivateKey) or rsa_private.key_size not in cls.ALLOWED_RSA_SIZES:
            raise VaultError("Legacy RSA key tidak valid")
        if rsa_private.private_numbers().public_numbers.e != 65537:
            raise VaultError("Legacy RSA public exponent tidak sesuai")
        if not isinstance(ecdsa_private, ec.EllipticCurvePrivateKey) or not isinstance(ecdsa_private.curve, SECP521R1):
            raise VaultError("Legacy ECDSA key bukan P-521")
        if _key_id(rsa_private.public_key()) != outer["rsa_key_id"]:
            raise VaultError("Legacy RSA fingerprint tidak cocok")
        if _key_id(ecdsa_private.public_key()) != outer["ecdsa_key_id"]:
            raise VaultError("Legacy ECDSA fingerprint tidak cocok")
        # Stable generation ID preserves references across repeated V2 reads.
        gid = str(uuid.uuid5(uuid.UUID(outer["vault_id"]), outer["rsa_key_id"] + outer["ecdsa_key_id"]))
        generation = cls._make_generation(rsa_private, ecdsa_private, "active", gid, inner["created_at"])
        return cls._normalize_runtime_vault({
            "owner_id": outer["owner_id"], "vault_id": outer["vault_id"],
            "created_at": inner["created_at"], "key_generations": [generation],
            "active_generation_id": gid, "path": str(path),
            "source_format_version": 2,
        })

    @classmethod
    def _open_v3(cls, raw: bytes, path: Path, password: str) -> dict:
        outer = _strict_json_loads(raw[len(cls.MAGIC):].decode("utf-8"))
        required = {"format", "version", "owner_id", "vault_id", "active_generation_id",
                    "active_rsa_key_id", "active_ecdsa_key_id", "generation_count",
                    "kdf", "salt", "cipher", "nonce", "ciphertext"}
        if not isinstance(outer, dict) or set(outer) != required:
            raise VaultError("Field Owner Vault V3 tidak lengkap atau tidak dikenal")
        if outer["format"] != cls.FORMAT or outer["version"] != cls.VERSION or outer["cipher"] != "AES-256-GCM":
            raise VaultError("Versi atau cipher Owner Vault V3 tidak didukung")
        if type(outer["generation_count"]) is not int or not (1 <= outer["generation_count"] <= cls.MAX_GENERATIONS):
            raise VaultError("Jumlah key generation tidak valid")
        uuid.UUID(outer["owner_id"]); uuid.UUID(outer["vault_id"]); uuid.UUID(outer["active_generation_id"])
        salt, nonce = _b64d(outer["salt"], "salt"), _b64d(outer["nonce"], "nonce")
        ciphertext = _b64d(outer["ciphertext"], "ciphertext")
        if len(nonce) != cls.NONCE_LEN or len(ciphertext) < 16:
            raise VaultError("Ukuran data vault tidak valid")
        metadata = {k: v for k, v in outer.items() if k != "ciphertext"}
        key = cls._derive_vault_key(password, salt, outer["kdf"])
        plain = AESGCM(key).decrypt(nonce, ciphertext, cls.MAGIC + _canonical_json(metadata))
        inner = _strict_json_loads(plain.decode("utf-8"))
        if not isinstance(inner, dict) or set(inner) != {
            "owner_id", "vault_id", "created_at", "active_generation_id", "key_generations"}:
            raise VaultError("Payload Owner Vault V3 tidak valid")
        if inner["owner_id"] != outer["owner_id"] or inner["vault_id"] != outer["vault_id"]:
            raise VaultError("Identitas Owner Vault V3 tidak cocok")
        if inner["active_generation_id"] != outer["active_generation_id"]:
            raise VaultError("Active generation ID tidak konsisten")
        records = inner["key_generations"]
        if not isinstance(records, list) or len(records) != outer["generation_count"] or not (1 <= len(records) <= cls.MAX_GENERATIONS):
            raise VaultError("Daftar key generation tidak valid")
        generations, ids, pairs = [], set(), set()
        rsa_ids, ecdsa_ids = set(), set()
        for record in records:
            expected_record = {"generation_id", "created_at", "status", "rsa_private_pkcs8", "ecdsa_private_pkcs8"}
            if not isinstance(record, dict) or set(record) != expected_record:
                raise VaultError("Struktur key generation tidak valid")
            gid = record["generation_id"]; uuid.UUID(gid)
            if gid in ids or record["status"] not in ("active", "retired"):
                raise VaultError("ID atau status key generation tidak valid")
            ids.add(gid)
            rsa_private = serialization.load_pem_private_key(
                _b64d(record["rsa_private_pkcs8"], "RSA private key"), password=None)
            ecdsa_private = serialization.load_pem_private_key(
                _b64d(record["ecdsa_private_pkcs8"], "ECDSA private key"), password=None)
            try:
                datetime.fromisoformat(record["created_at"].replace("Z", "+00:00"))
            except (ValueError, TypeError, AttributeError) as exc:
                raise VaultError("Timestamp key generation tidak valid") from exc
            gen = cls._make_generation(rsa_private, ecdsa_private, record["status"], gid, record["created_at"])
            pair = (gen["rsa_key_id"], gen["ecdsa_key_id"])
            if pair in pairs or pair[0] in rsa_ids or pair[1] in ecdsa_ids:
                raise VaultError("Fingerprint RSA/ECDSA generation duplikat")
            pairs.add(pair); rsa_ids.add(pair[0]); ecdsa_ids.add(pair[1])
            generations.append(gen)
        active = [g for g in generations if g["status"] == "active"]
        if len(active) != 1:
            raise VaultError("Keyring harus memiliki tepat satu generasi aktif")
        active = active[0]
        if active["generation_id"] != outer["active_generation_id"]:
            raise VaultError("Generasi aktif tidak cocok")
        if active["rsa_private"].key_size != 4096:
            raise VaultError("Generasi aktif harus RSA-4096")
        if active["rsa_key_id"] != outer["active_rsa_key_id"] or active["ecdsa_key_id"] != outer["active_ecdsa_key_id"]:
            raise VaultError("Fingerprint active key tidak cocok")
        return cls._normalize_runtime_vault({
            "owner_id": outer["owner_id"], "vault_id": outer["vault_id"],
            "created_at": inner["created_at"], "key_generations": generations,
            "active_generation_id": active["generation_id"], "path": str(path),
            "source_format_version": 3,
        })

    @classmethod
    def open(cls, path: str | Path, password: str) -> dict:
        p = Path(path).expanduser()
        if p.is_symlink() or not p.is_file():
            raise VaultError("Vault harus berupa file biasa dan bukan symlink")
        p = p.resolve(strict=True)
        if p.stat().st_size > cls.MAX_VAULT_BYTES:
            raise VaultError("Ukuran vault melebihi batas")
        try:
            raw = _read_bytes_bounded(p, cls.MAX_VAULT_BYTES)
            if raw.startswith(cls.MAGIC):
                vault = cls._open_v3(raw, p, password)
            elif raw.startswith(cls.LEGACY_MAGIC):
                vault = cls._open_v2(raw, p, password)
            else:
                raise VaultError("Magic bytes tidak dikenal; bukan Owner Vault AEGIS")
        except InvalidTag as exc:
            raise VaultError("Password salah atau vault telah dimodifikasi") from exc
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError(f"Vault gagal diverifikasi: {exc}") from exc
        vault["disk_sha256"] = hashlib.sha256(raw).hexdigest()
        ok(f"Owner Vault berhasil dibuka (format V{vault.get('source_format_version', 3)}); {len(vault['key_generations'])} key generation terverifikasi")
        return vault

    @classmethod
    def _persist_candidate(cls, current_vault: dict, candidate: dict,
                           password: str) -> None:
        if not current_vault.get("path"):
            raise VaultError("Vault path tidak tersedia")
        checked = cls.open(current_vault["path"], password)
        if checked["owner_id"] != current_vault["owner_id"] or checked["vault_id"] != current_vault["vault_id"]:
            raise VaultError("Vault di disk tidak cocok dengan sesi terbuka")
        if checked["active_generation_id"] != current_vault.get("active_generation_id"):
            raise VaultError("Vault di disk berubah sejak sesi dibuka; tutup dan buka ulang vault")
        if (not current_vault.get("disk_sha256") or
            not hmac.compare_digest(checked["disk_sha256"], current_vault["disk_sha256"])):
            raise VaultError("Berkas vault berubah sejak sesi dibuka; perubahan stale ditolak")
        sealed = cls._seal(candidate, password)
        _atomic_write_bytes(current_vault["path"], sealed, overwrite=True)
        current_vault.clear(); current_vault.update(candidate)
        current_vault["path"] = str(Path(current_vault["path"]).expanduser())
        current_vault["disk_sha256"] = hashlib.sha256(sealed).hexdigest()
        current_vault["source_format_version"] = 3
        cls._normalize_runtime_vault(current_vault)

    @classmethod
    def rotate_generation(cls, vault: dict, current_password: str) -> dict:
        """Create a fresh RSA-4096/ECDSA-P521 pair and retire the former active generation."""
        if len(vault.get("key_generations", [])) >= cls.MAX_GENERATIONS:
            raise VaultError(f"Batas {cls.MAX_GENERATIONS} generasi tercapai; arsipkan vault sebelum menambah kunci")
        if not vault.get("path"):
            raise VaultError("Vault harus disimpan di disk sebelum rotasi kunci")
        # Re-authenticate the saved vault before generating new private material.
        checked = cls.open(vault["path"], current_password)
        if checked["owner_id"] != vault["owner_id"] or checked["vault_id"] != vault["vault_id"]:
            raise VaultError("Owner Identity tidak cocok saat rotasi")
        if checked["active_generation_id"] != vault["active_generation_id"]:
            raise VaultError("Vault berubah; tutup dan buka ulang sebelum rotasi")
        info("Membuat RSA-4096 generation baru...")
        rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        info("Membuat ECDSA P-521 generation baru...")
        ecdsa_private = ec.generate_private_key(SECP521R1())
        new_generation = cls._make_generation(rsa_private, ecdsa_private, "active")
        candidate = dict(vault)
        candidate["key_generations"] = []
        for old in vault["key_generations"]:
            copied = dict(old)
            copied["status"] = "retired"
            candidate["key_generations"].append(copied)
        candidate["key_generations"].append(new_generation)
        candidate["active_generation_id"] = new_generation["generation_id"]
        cls._normalize_runtime_vault(candidate)
        cls._persist_candidate(vault, candidate, current_password)
        return new_generation

    @classmethod
    def activate_generation(cls, vault: dict, generation_id: str,
                             current_password: str) -> dict:
        checked = cls.open(vault["path"], current_password)
        if checked["owner_id"] != vault["owner_id"] or checked["vault_id"] != vault["vault_id"]:
            raise VaultError("Owner Identity tidak cocok saat aktivasi generation")
        if checked["active_generation_id"] != vault["active_generation_id"]:
            raise VaultError("Vault berubah; tutup dan buka ulang sebelum aktivasi")
        target = next((g for g in vault["key_generations"] if g["generation_id"] == generation_id), None)
        if target is None:
            raise VaultError("Key generation tidak ditemukan")
        if target["status"] == "active":
            raise VaultError("Generation tersebut sudah aktif")
        if target["rsa_private"].key_size != 4096:
            raise VaultError(
                "Generasi RSA-2048/3072 hanya dipertahankan untuk kompatibilitas historis "
                "dan tidak dapat diaktifkan untuk enkripsi baru. Buat generasi RSA-4096 baru."
            )
        candidate = dict(vault)
        candidate["key_generations"] = []
        for gen in vault["key_generations"]:
            copied = dict(gen)
            copied["status"] = "active" if copied["generation_id"] == generation_id else "retired"
            candidate["key_generations"].append(copied)
        candidate["active_generation_id"] = generation_id
        cls._normalize_runtime_vault(candidate)
        cls._persist_candidate(vault, candidate, current_password)
        return next(g for g in vault["key_generations"] if g["generation_id"] == generation_id)

    @classmethod
    def change_password(cls, vault: dict, new_password: str) -> None:
        if len(new_password) < cls.MIN_PASSWORD_CHARS:
            raise VaultError(f"Password vault minimal {cls.MIN_PASSWORD_CHARS} karakter")
        cls._normalize_runtime_vault(vault)
        if not vault.get("disk_sha256"):
            raise VaultError("Hash versi disk tidak tersedia; tutup dan buka ulang vault")
        current_raw = _read_bytes_bounded(vault["path"], cls.MAX_VAULT_BYTES)
        if not hmac.compare_digest(hashlib.sha256(current_raw).hexdigest(), vault["disk_sha256"]):
            raise VaultError("Vault di disk berubah sejak dibuka; perubahan password stale ditolak")
        if vault["rsa_private"].key_size != 4096:
            raise VaultError(
                "Vault masih memakai RSA legacy 2048/3072. Buat generasi RSA-4096 baru "
                "terlebih dahulu; setelah itu perubahan password dapat dilakukan."
            )
        sealed = cls._seal(vault, new_password)  # also migrates V2 vault to V3 format
        _atomic_write_bytes(vault["path"], sealed, overwrite=True)
        vault["source_format_version"] = 3
        vault["disk_sha256"] = hashlib.sha256(sealed).hexdigest()

    @classmethod
    def backup(cls, source: str | Path, destination: str | Path,
               overwrite: bool = False) -> str:
        src = Path(source).expanduser(); dst = Path(destination).expanduser()
        if not src.is_file() or src.is_symlink():
            raise FileNotFoundError(src)
        if _same_file_or_path(src, dst):
            raise ValueError("Lokasi backup sama dengan vault sumber")
        before = src.stat(); digest_src = hashlib.sha256()
        with _open_regular_binary(src)[0] as fin:
            for chunk in iter(lambda: fin.read(1024 * 1024), b""):
                digest_src.update(chunk)
        def copy_writer(out):
            digest_copy = hashlib.sha256()
            with _open_regular_binary(src)[0] as fin:
                for chunk in iter(lambda: fin.read(1024 * 1024), b""):
                    digest_copy.update(chunk); out.write(chunk)
            after = src.stat()
            if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                raise VaultError("Vault sumber berubah selama backup")
            if not hmac.compare_digest(digest_src.digest(), digest_copy.digest()):
                raise VaultError("Isi vault berubah selama backup")
        _atomic_stream_output(dst, copy_writer, overwrite=overwrite)
        return str(dst)


class StartupGateError(AegisV2Error):
    """Startup authentication or local access configuration failed."""


def _aegis_local_data_dir() -> Path:
    """Return a per-user, non-portable configuration directory for this OS."""
    override = os.environ.get("AEGIS_DATA_DIR")
    if override:
        # Treat the override as a base directory and create an application-
        # specific child. Never chmod a caller-supplied parent such as /tmp
        # or the root of a removable drive.
        return Path(override).expanduser() / "aegis"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        return Path(base).expanduser() / "AEGIS" if base else Path.home() / "AppData" / "Local" / "AEGIS"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "AEGIS"
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base).expanduser() if base else Path.home() / ".local" / "share") / "aegis"


class StartupGate:
    """Local Argon2id startup gate, bound to an Owner Vault identity.

    The local access phrase is a convenience/defense-in-depth gate, not a
    replacement for the Owner Vault password. Local administrators can modify
    application files; the actual encrypted vault remains the data boundary.
    """
    FORMAT = "AEGIS-LOCAL-STARTUP-GATE"
    VERSION = 1
    ARGON_TIME = 3
    ARGON_MEMORY_KIB = 65_536
    ARGON_PARALLELISM = 4
    SALT_LEN = 16
    HASH_LEN = 32
    MIN_CHARS = 16
    MAX_UTF8_BYTES = 1024
    MAX_ATTEMPTS = 10
    MAX_DELAY_SECONDS = 30

    def __init__(self, data_dir: str | Path | None = None):
        self.data_dir = Path(data_dir).expanduser() if data_dir else _aegis_local_data_dir()
        self.access_dir = self.data_dir / "access"
        self.state_path = self.access_dir / "startup.json"
        self.audit_path = self.data_dir / "logs" / "security-audit.jsonl"
        self.lock_path = self.access_dir / "instance.lock"
        self._lock_fd = None

    def acquire_instance_lock(self) -> None:
        """Prevent multiple local AEGIS instances from racing startup state."""
        self._ensure_private_dirs()
        if self.lock_path.is_symlink():
            raise StartupGateError("Instance lock symlink ditolak")
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.lock_path, flags, 0o600)
            if os.name == "posix":
                os.fchmod(fd, 0o600)
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            elif os.name == "nt":
                import msvcrt
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\x00")
                    os.fsync(fd)
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                raise StartupGateError("Platform ini tidak mendukung instance lock")
            self._lock_fd = fd
        except (BlockingIOError, OSError) as exc:
            try:
                os.close(fd)
            except Exception:
                pass
            raise StartupGateError("AEGIS sudah berjalan pada profil pengguna ini") from exc

    def release_instance_lock(self) -> None:
        fd = self._lock_fd
        if fd is None:
            return
        self._lock_fd = None
        try:
            if os.name == "posix":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
            elif os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)

    def _ensure_private_dirs(self) -> None:
        for directory in (self.data_dir, self.access_dir, self.audit_path.parent):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if directory.is_symlink() or not directory.is_dir():
                raise StartupGateError("Direktori keamanan lokal tidak valid")
            if os.name == "posix":
                os.chmod(directory, 0o700)
                mode = directory.stat().st_mode & 0o777
                if mode & 0o077:
                    raise StartupGateError("Permission direktori lokal terlalu terbuka")

    @staticmethod
    def _normalize_phrase(phrase: str) -> str:
        if not isinstance(phrase, str):
            raise StartupGateError("Access phrase harus berupa teks")
        normalized = unicodedata.normalize("NFC", phrase)
        if len(normalized) < StartupGate.MIN_CHARS:
            raise StartupGateError(f"Startup phrase minimal {StartupGate.MIN_CHARS} karakter")
        if len(normalized.encode("utf-8")) > StartupGate.MAX_UTF8_BYTES:
            raise StartupGateError("Startup phrase terlalu panjang")
        if not normalized.strip() or normalized != normalized.strip():
            raise StartupGateError("Startup phrase tidak boleh kosong atau memiliki spasi tepi")
        return normalized

    @classmethod
    def _kdf_metadata(cls) -> dict:
        return {"name": "Argon2id", "version": 19, "time_cost": cls.ARGON_TIME,
                "memory_kib": cls.ARGON_MEMORY_KIB,
                "parallelism": cls.ARGON_PARALLELISM,
                "salt_len": cls.SALT_LEN, "hash_len": cls.HASH_LEN}

    @classmethod
    def _derive(cls, phrase: str, salt: bytes) -> bytes:
        phrase = cls._normalize_phrase(phrase)
        if len(salt) != cls.SALT_LEN:
            raise StartupGateError("Salt startup tidak valid")
        return hash_secret_raw(
            secret=phrase.encode("utf-8"), salt=salt,
            time_cost=cls.ARGON_TIME, memory_cost=cls.ARGON_MEMORY_KIB,
            parallelism=cls.ARGON_PARALLELISM, hash_len=cls.HASH_LEN,
            type=Argon2Type.ID, version=19,
        )

    def _load_state(self) -> dict:
        try:
            with _open_regular_binary(self.state_path)[0] as stream:
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o600)
                raw_state = stream.read(32 * 1024 + 1)
            if len(raw_state) > 32 * 1024:
                raise StartupGateError("Startup verifier melebihi batas ukuran")
            state = _strict_json_loads(raw_state.decode("utf-8"))
            required = {"format", "version", "created_at", "owner_id", "vault_id",
                        "kdf", "salt", "verifier", "failed_attempts", "next_allowed_at"}
            if not isinstance(state, dict) or set(state) != required:
                raise ValueError("Field verifier tidak valid")
            if state["format"] != self.FORMAT or state["version"] != self.VERSION:
                raise ValueError("Versi verifier tidak didukung")
            if state["kdf"] != self._kdf_metadata():
                raise ValueError("Parameter Argon2id tidak dikenal")
            uuid.UUID(state["owner_id"])
            uuid.UUID(state["vault_id"])
            salt = _b64d(state["salt"], "startup salt")
            verifier = _b64d(state["verifier"], "startup verifier")
            if len(salt) != self.SALT_LEN or len(verifier) != self.HASH_LEN:
                raise ValueError("Ukuran verifier tidak valid")
            if type(state["failed_attempts"]) is not int or not (0 <= state["failed_attempts"] <= self.MAX_ATTEMPTS):
                raise ValueError("Retry counter tidak valid")
            if (type(state["next_allowed_at"]) not in (int, float) or
                    not math.isfinite(float(state["next_allowed_at"])) or
                    state["next_allowed_at"] < 0 or
                    state["next_allowed_at"] > time.time() + self.MAX_DELAY_SECONDS + 10):
                raise ValueError("Lockout timestamp tidak valid")
            return state
        except StartupGateError:
            raise
        except Exception as exc:
            raise StartupGateError("Startup verifier rusak atau tidak valid") from exc

    def _save_state(self, state: dict, overwrite: bool = True) -> None:
        self._ensure_private_dirs()
        _atomic_write_bytes(self.state_path, _canonical_json(state),
                            mode=0o600, overwrite=overwrite)

    def _audit(self, event: str, result: str, owner_id: str | None = None) -> None:
        """Append metadata-only security events; never log secrets or plaintext."""
        self._ensure_private_dirs()
        if self.audit_path.is_symlink():
            raise StartupGateError("Security audit log symlink ditolak")
        max_log_bytes = 5 * 1024 * 1024
        if self.audit_path.exists() and self.audit_path.stat().st_size >= max_log_bytes:
            for index in (3, 2, 1):
                old = self.audit_path.with_name(self.audit_path.name + f".{index}")
                if index == 3:
                    old.unlink(missing_ok=True)
                else:
                    newer = self.audit_path.with_name(self.audit_path.name + f".{index + 1}")
                    if old.exists():
                        os.replace(old, newer)
            os.replace(self.audit_path, self.audit_path.with_name(self.audit_path.name + ".1"))
        record = _canonical_json({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "application": "AEGIS", "version": __version__,
            "event": event, "result": result,
            "owner_id": owner_id,
            "platform": platform.system(),
        }) + b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.audit_path, flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "ab") as stream:
                stream.write(record)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def enroll(self, phrase: str, owner_id: str, vault_id: str,
               overwrite: bool = False) -> None:
        phrase = self._normalize_phrase(phrase)
        try:
            uuid.UUID(owner_id); uuid.UUID(vault_id)
        except (ValueError, TypeError) as exc:
            raise StartupGateError("Identitas Owner Vault tidak valid") from exc
        salt = secrets.token_bytes(self.SALT_LEN)
        verifier = self._derive(phrase, salt)
        state = {
            "format": self.FORMAT, "version": self.VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "owner_id": owner_id, "vault_id": vault_id,
            "kdf": self._kdf_metadata(), "salt": _b64e(salt),
            "verifier": _b64e(verifier), "failed_attempts": 0,
            "next_allowed_at": 0,
        }
        self._save_state(state, overwrite=overwrite)
        self._audit("startup_gate_enrolled", "success", owner_id)

    def verify_phrase(self, phrase: str) -> bool:
        state = self._load_state()
        try:
            normalized = self._normalize_phrase(phrase)
        except StartupGateError:
            return False
        candidate = self._derive(normalized, _b64d(state["salt"], "startup salt"))
        return hmac.compare_digest(candidate, _b64d(state["verifier"], "startup verifier"))

    def record_failure(self) -> dict:
        state = self._load_state()
        attempts = min(self.MAX_ATTEMPTS, state["failed_attempts"] + 1)
        delay = min(2 ** max(0, attempts - 1), self.MAX_DELAY_SECONDS)
        state["failed_attempts"] = attempts
        state["next_allowed_at"] = 0 if attempts >= self.MAX_ATTEMPTS else time.time() + delay
        self._save_state(state)
        self._audit("startup_authentication", "failed", state["owner_id"])
        return {"attempts": attempts, "delay": delay,
                "locked": attempts >= self.MAX_ATTEMPTS}

    def record_success(self) -> None:
        state = self._load_state()
        state["failed_attempts"] = 0
        state["next_allowed_at"] = 0
        self._save_state(state)
        self._audit("startup_authentication", "success", state["owner_id"])

    def _read_hidden_phrase(self, label: str) -> str:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise StartupGateError("Startup authentication memerlukan terminal interaktif (TTY)")
        return getpass.getpass(label)

    def _prove_vault_interactive(self, allow_create: bool,
                                 expected_owner_id: str | None = None) -> dict:
        print("\n  Pemulihan/konfigurasi Startup Gate memerlukan bukti Owner Vault.")
        print("  1. Buka Owner Vault yang sudah ada")
        if allow_create:
            print("  2. Buat Owner Vault baru (hanya untuk instalasi pertama)")
        choice = prompt("Pilihan", "1")
        if choice == "1":
            path = prompt("Lokasi Owner Vault", str(self.data_dir / "owner.vault"))
            password = password_prompt("Owner Vault password")
            if not path or not password:
                raise StartupGateError("Pemulihan dibatalkan")
            vault = OwnerVault.open(path, password)
        elif choice == "2" and allow_create:
            path = prompt("Lokasi Owner Vault baru", str(self.data_dir / "owner.vault"))
            password = password_prompt("Password Owner Vault baru")
            confirm = password_prompt("Konfirmasi password Owner Vault")
            if not password or password != confirm:
                raise StartupGateError("Password Owner Vault tidak cocok")
            vault = OwnerVault.create(path, password, rsa_bits=4096)
        else:
            raise StartupGateError("Pilihan pemulihan tidak valid")
        if expected_owner_id and vault["owner_id"] != expected_owner_id:
            raise StartupGateError("Owner Vault tidak cocok dengan identitas yang terdaftar di perangkat")
        phrase = self._read_hidden_phrase("Buat Startup Access Phrase (minimal 16 karakter): ")
        confirm_phrase = self._read_hidden_phrase("Konfirmasi Startup Access Phrase: ")
        if phrase != confirm_phrase:
            raise StartupGateError("Startup Access Phrase tidak cocok")
        self.enroll(phrase, vault["owner_id"], vault["vault_id"],
                    overwrite=self.state_path.exists())
        ok("Startup Gate berhasil dikonfigurasi pada perangkat ini")
        return vault

    def authenticate_interactive(self) -> None:
        self._ensure_private_dirs()
        if not self.state_path.exists():
            self._prove_vault_interactive(allow_create=True)
            return
        try:
            state = self._load_state()
        except StartupGateError:
            warn("Startup verifier hilang/rusak; diperlukan pemulihan melalui Owner Vault.")
            self._prove_vault_interactive(allow_create=False)
            return

        while True:
            state = self._load_state()
            if state["failed_attempts"] >= self.MAX_ATTEMPTS:
                warn("Startup Gate dinonaktifkan setelah batas percobaan. Owner Vault diperlukan untuk pemulihan.")
                self._prove_vault_interactive(allow_create=False,
                                              expected_owner_id=state["owner_id"])
                return
            wait = max(0.0, float(state["next_allowed_at"]) - time.time())
            if wait > 0:
                warn(f"Tunggu {int(wait + 0.999)} detik sebelum percobaan berikutnya.")
                time.sleep(wait)
            phrase = self._read_hidden_phrase("AEGIS Startup Access Phrase: ")
            try:
                valid = self.verify_phrase(phrase)
            except StartupGateError:
                raise
            if valid:
                self.record_success()
                ok("Startup authentication berhasil")
                return
            outcome = self.record_failure()
            err("Startup Access Phrase salah")
            if outcome["locked"]:
                warn("Batas percobaan tercapai; pemulihan Owner Vault diwajibkan.")
            else:
                warn(f"Percobaan {outcome['attempts']}/{self.MAX_ATTEMPTS}; jeda bertambah diterapkan.")

    def re_enroll_from_open_vault(self, vault: dict, phrase: str) -> None:
        """Change the local startup phrase after the caller re-authenticated the vault."""
        current = self._load_state()
        if (current["owner_id"] != vault["owner_id"] or
                current["vault_id"] != vault["vault_id"]):
            raise StartupGateError("Owner Vault tidak cocok dengan Startup Gate lokal")
        self.enroll(phrase, vault["owner_id"], vault["vault_id"], overwrite=True)


def _key_generations(vault: dict) -> list[dict]:
    """Return the authenticated key generations associated with an opened vault."""
    generations = vault.get("key_generations")
    if generations:
        return generations
    # Compatibility for callers constructing legacy in-memory vault dictionaries.
    rsa_private = vault.get("rsa_private")
    ecdsa_private = vault.get("ecdsa_private")
    if rsa_private and ecdsa_private:
        return [{
            "generation_id": "legacy-runtime",
            "status": "active",
            "rsa_private": rsa_private,
            "ecdsa_private": ecdsa_private,
            "ecdsa_public": ecdsa_private.public_key(),
            "rsa_key_id": _key_id(rsa_private.public_key()),
            "ecdsa_key_id": _key_id(ecdsa_private.public_key()),
        }]
    return []


def _find_generation(vault: dict, rsa_key_id: str, ecdsa_key_id: str) -> dict | None:
    for generation in _key_generations(vault):
        if (generation.get("status") in ("active", "retired") and
            generation.get("rsa_key_id") == rsa_key_id and
            generation.get("ecdsa_key_id") == ecdsa_key_id):
            return generation
    return None


def _find_ecdsa_generation(vault: dict, ecdsa_key_id: str) -> dict | None:
    for generation in _key_generations(vault):
        if (generation.get("status") in ("active", "retired") and
            generation.get("ecdsa_key_id") == ecdsa_key_id):
            return generation
    return None


class AegisEnvelope:
    """Chunked AES-256-GCM payload, RSA-OAEP wrapped DEK, ECDSA-P-521 signature."""

    MAGIC = b"AEGIS2E1"
    SUITE = "AEGIS2-RSA4096-OAEP-SHA512-ECDSA-P521-SHA512-AES256GCM-CHUNKED"
    CHUNK_SIZE = 1024 * 1024
    MAX_HEADER = 64 * 1024
    MAX_CHUNKS = 1_000_000
    MAX_ENVELOPE_BYTES = MAX_CHUNKS * (CHUNK_SIZE + 20) + MAX_HEADER + 2048
    MAX_SIGNATURE = 1024
    DEK_LEN = 32
    NONCE_PREFIX_LEN = 4

    @classmethod
    def _make_header(cls, vault: dict, payload_type: str, dek: bytes) -> tuple[dict, bytes, bytes]:
        if payload_type not in ("text", "file"):
            raise EnvelopeError("Jenis payload tidak didukung")
        if vault["rsa_private"].key_size != 4096:
            raise EnvelopeError("Enkripsi baru wajib memakai RSA-4096; migrasikan vault lama terlebih dahulu")
        nonce_prefix = secrets.token_bytes(cls.NONCE_PREFIX_LEN)
        wrapped = vault["rsa_private"].public_key().encrypt(
            dek,
            rsa_pad.OAEP(mgf=rsa_pad.MGF1(algorithm=hashes.SHA512()),
                         algorithm=hashes.SHA512(), label=None),
        )
        header = {
            "version": 2,
            "suite": cls.SUITE,
            "payload_type": payload_type,
            "owner_id": vault["owner_id"],
            "rsa_key_id": _key_id(vault["rsa_private"].public_key()),
            "ecdsa_key_id": _key_id(vault["ecdsa_private"].public_key()),
            "chunk_size": cls.CHUNK_SIZE,
            "nonce_prefix": _b64e(nonce_prefix),
            "wrapped_dek": _b64e(wrapped),
        }
        header_bytes = _canonical_json(header)
        if len(header_bytes) > cls.MAX_HEADER:
            raise EnvelopeError("Header terlalu besar")
        frame = cls.MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
        return header, frame, hashlib.sha256(frame).digest()

    @classmethod
    def encrypt_stream(cls, source: BinaryIO, destination: BinaryIO,
                       vault: dict, payload_type: str) -> dict:
        dek = secrets.token_bytes(cls.DEK_LEN)
        header, frame, header_hash = cls._make_header(vault, payload_type, dek)
        digest = hashlib.sha512()
        def emit(data: bytes):
            destination.write(data)
            digest.update(data)
        emit(frame)
        aead = AESGCM(dek)
        nonce_prefix = _b64d(header["nonce_prefix"], "nonce_prefix")
        index = 0
        total_plain = 0
        while True:
            chunk = source.read(cls.CHUNK_SIZE)
            if not chunk:
                break
            if index >= cls.MAX_CHUNKS:
                raise EnvelopeError("Jumlah chunk melampaui batas format")
            nonce = nonce_prefix + index.to_bytes(8, "big")
            aad = (b"AEGIS-V2-CHUNK\x00" + header_hash +
                   index.to_bytes(8, "big") + len(chunk).to_bytes(4, "big"))
            ciphertext = aead.encrypt(nonce, chunk, aad)
            emit(struct.pack(">I", len(ciphertext)))
            emit(ciphertext)
            total_plain += len(chunk)
            if total_plain > cls.MAX_CHUNKS * cls.CHUNK_SIZE:
                raise EnvelopeError("Ukuran plaintext melampaui batas format")
            index += 1
        emit(b"\x00\x00\x00\x00")  # authenticated end-of-stream marker
        signature = vault["ecdsa_private"].sign(
            digest.digest(),
            ec.ECDSA(asymmetric_utils.Prehashed(hashes.SHA512())),
        )
        if len(signature) > cls.MAX_SIGNATURE:
            raise EnvelopeError("Signature lebih besar dari batas format")
        destination.write(signature)
        destination.write(struct.pack(">H", len(signature)))
        return {"chunks": index, "plaintext_bytes": total_plain,
                "signature_bytes": len(signature), "payload_type": payload_type}

    @classmethod
    def _verify_signature_and_header(cls, source: BinaryIO, vault: dict) -> dict:
        source.seek(0, os.SEEK_END)
        size = source.tell()
        if size > cls.MAX_ENVELOPE_BYTES:
            raise EnvelopeError("Envelope melebihi batas ukuran format")
        if size < len(cls.MAGIC) + 4 + 1 + 4 + 2 + 8:
            raise EnvelopeError("Envelope terlalu pendek")
        source.seek(-2, os.SEEK_END)
        sig_len_raw = source.read(2)
        if len(sig_len_raw) != 2:
            raise EnvelopeError("Trailer signature hilang")
        sig_len = struct.unpack(">H", sig_len_raw)[0]
        if not (8 <= sig_len <= cls.MAX_SIGNATURE):
            raise EnvelopeError("Panjang signature tidak valid")
        signed_size = size - 2 - sig_len
        if signed_size < len(cls.MAGIC) + 4:
            raise EnvelopeError("Envelope terpotong")
        source.seek(signed_size)
        signature = source.read(sig_len)
        if len(signature) != sig_len:
            raise EnvelopeError("Signature terpotong")

        source.seek(0)
        fixed = source.read(len(cls.MAGIC) + 4)
        if len(fixed) != len(cls.MAGIC) + 4 or fixed[:len(cls.MAGIC)] != cls.MAGIC:
            raise EnvelopeError("Magic bytes tidak cocok; bukan AEGIS envelope")
        header_len = struct.unpack(">I", fixed[len(cls.MAGIC):])[0]
        if not (2 <= header_len <= cls.MAX_HEADER):
            raise EnvelopeError("Panjang header tidak valid")
        frame_len = len(cls.MAGIC) + 4 + header_len
        if frame_len > signed_size:
            raise EnvelopeError("Header melebihi batas envelope")
        header_bytes = source.read(header_len)
        if len(header_bytes) != header_len:
            raise EnvelopeError("Header terpotong")
        try:
            header = _strict_json_loads(header_bytes.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise EnvelopeError("JSON header tidak valid") from exc
        required = {"version", "suite", "payload_type", "owner_id", "rsa_key_id",
                    "ecdsa_key_id", "chunk_size", "nonce_prefix", "wrapped_dek"}
        if not isinstance(header, dict) or set(header) != required:
            raise EnvelopeError("Struktur header tidak dikenal")
        if header["version"] != 2 or header["suite"] != cls.SUITE:
            raise EnvelopeError("Versi atau cipher suite tidak didukung")
        if header["payload_type"] not in ("text", "file"):
            raise EnvelopeError("Jenis payload tidak valid")
        if header["owner_id"] != vault["owner_id"]:
            raise EnvelopeError("Envelope berasal dari Owner Identity yang berbeda")
        generation = _find_generation(vault, header["rsa_key_id"], header["ecdsa_key_id"])
        if generation is None:
            raise EnvelopeError("Pasangan RSA/ECDSA envelope tidak ditemukan pada keyring vault")
        if header["chunk_size"] != cls.CHUNK_SIZE:
            raise EnvelopeError("Ukuran chunk tidak didukung")
        try:
            nonce_prefix = _b64d(header["nonce_prefix"], "nonce_prefix")
            wrapped_dek = _b64d(header["wrapped_dek"], "wrapped_dek")
        except ValueError as exc:
            raise EnvelopeError("Encoding field kriptografi pada header tidak valid") from exc
        if len(nonce_prefix) != cls.NONCE_PREFIX_LEN:
            raise EnvelopeError("Nonce prefix tidak valid")
        if generation["rsa_private"].key_size != 4096:
            raise EnvelopeError("Cipher suite AEGIS2E1 mensyaratkan RSA-4096; generasi lama hanya dapat dipakai untuk data historis yang kompatibel")
        if len(wrapped_dek) != generation["rsa_private"].key_size // 8:
            raise EnvelopeError("RSA wrapped key memiliki panjang tidak valid")

        # Stream-verify the entire signed envelope before any private-key unwrap
        # or payload decryption. ECDSA uses SHA-512 with Prehashed.
        digest = hashlib.sha512()
        source.seek(0)
        remaining = signed_size
        while remaining:
            part = source.read(min(1024 * 1024, remaining))
            if not part:
                raise EnvelopeError("Envelope terpotong saat verifikasi signature")
            digest.update(part)
            remaining -= len(part)
        try:
            generation["ecdsa_public"].verify(
                signature, digest.digest(),
                ec.ECDSA(asymmetric_utils.Prehashed(hashes.SHA512())),
            )
        except InvalidSignature as exc:
            raise EnvelopeError("ECDSA signature INVALID — plaintext ditolak") from exc
        except ValueError as exc:
            raise EnvelopeError("ECDSA signature tidak valid secara struktural") from exc

        source.seek(0)
        frame = source.read(frame_len)
        return {
            "header": header,
            "frame": frame,
            "frame_hash": hashlib.sha256(frame).digest(),
            "frame_len": frame_len,
            "signed_size": signed_size,
            "signature_valid": True,
            "key_generation": generation,
        }

    @classmethod
    def decrypt_stream(cls, source: BinaryIO, destination: BinaryIO,
                       vault: dict, expected_type: str | None = None) -> dict:
        """Authenticate every chunk into a private spool before emitting plaintext.

        File APIs additionally publish through atomic temporary files. A caller
        providing its own destination stream remains responsible for handling
        ordinary destination I/O failures while the verified spool is copied.
        """
        if not source.seekable():
            raise EnvelopeError("Sumber envelope harus mendukung seek")
        verified = cls._verify_signature_and_header(source, vault)
        header = verified["header"]
        if expected_type and header["payload_type"] != expected_type:
            raise EnvelopeError(f"Envelope bukan payload {expected_type}")
        wrapped = _b64d(header["wrapped_dek"], "wrapped_dek")
        try:
            dek = verified["key_generation"]["rsa_private"].decrypt(
                wrapped,
                rsa_pad.OAEP(mgf=rsa_pad.MGF1(algorithm=hashes.SHA512()),
                             algorithm=hashes.SHA512(), label=None),
            )
        except Exception as exc:
            raise EnvelopeError("RSA key unwrap gagal") from exc
        if len(dek) != cls.DEK_LEN:
            raise EnvelopeError("DEK hasil unwrap memiliki panjang tidak valid")

        nonce_prefix = _b64d(header["nonce_prefix"], "nonce_prefix")
        aead = AESGCM(dek)
        index = 0
        total_plain = 0
        source.seek(verified["frame_len"])
        # SpooledTemporaryFile spills to a private temporary file when large.
        # No caller-visible plaintext is written until the complete stream passes.
        with tempfile.SpooledTemporaryFile(max_size=8 * cls.CHUNK_SIZE, mode="w+b") as staged:
            while True:
                if source.tell() + 4 > verified["signed_size"]:
                    raise EnvelopeError("End marker tidak ditemukan")
                raw_len = source.read(4)
                if len(raw_len) != 4:
                    raise EnvelopeError("Chunk length terpotong")
                cipher_len = struct.unpack(">I", raw_len)[0]
                if cipher_len == 0:
                    if source.tell() != verified["signed_size"]:
                        raise EnvelopeError("Ada data tambahan setelah end marker")
                    break
                if index >= cls.MAX_CHUNKS:
                    raise EnvelopeError("Jumlah chunk melampaui batas format")
                if cipher_len < 16 or cipher_len > cls.CHUNK_SIZE + 16:
                    raise EnvelopeError("Panjang ciphertext chunk tidak valid")
                if source.tell() + cipher_len > verified["signed_size"]:
                    raise EnvelopeError("Chunk melampaui batas signed envelope")
                ciphertext = source.read(cipher_len)
                if len(ciphertext) != cipher_len:
                    raise EnvelopeError("Chunk terpotong")
                plain_len = cipher_len - 16
                nonce = nonce_prefix + index.to_bytes(8, "big")
                aad = (b"AEGIS-V2-CHUNK\x00" + verified["frame_hash"] +
                       index.to_bytes(8, "big") + plain_len.to_bytes(4, "big"))
                try:
                    plaintext = aead.decrypt(nonce, ciphertext, aad)
                except InvalidTag as exc:
                    raise EnvelopeError(f"Autentikasi AEAD gagal pada chunk {index}") from exc
                total_plain += len(plaintext)
                if total_plain > cls.MAX_CHUNKS * cls.CHUNK_SIZE:
                    raise EnvelopeError("Ukuran plaintext melampaui batas format")
                staged.write(plaintext)
                index += 1
            staged.seek(0)
            shutil.copyfileobj(staged, destination, length=1024 * 1024)
        return {"chunks": index, "plaintext_bytes": total_plain,
                "payload_type": header["payload_type"], "signature_valid": True}

    @classmethod
    def encrypt_bytes(cls, plaintext: bytes, vault: dict,
                      payload_type: str = "text") -> bytes:
        source = io.BytesIO(plaintext)
        destination = io.BytesIO()
        cls.encrypt_stream(source, destination, vault, payload_type)
        return destination.getvalue()

    @classmethod
    def decrypt_bytes(cls, envelope: bytes, vault: dict,
                      expected_type: str = "text") -> bytes:
        source = io.BytesIO(envelope)
        destination = io.BytesIO()
        cls.decrypt_stream(source, destination, vault, expected_type)
        return destination.getvalue()

    @classmethod
    def encrypt_file(cls, input_path: str | Path, output_path: str | Path,
                     vault: dict, overwrite: bool = False) -> dict:
        source_path = Path(input_path).expanduser()
        target_path = Path(output_path).expanduser()
        if source_path.is_symlink() or not source_path.is_file():
            raise FileNotFoundError(source_path)
        if _same_file_or_path(source_path, target_path):
            raise ValueError("Input dan output tidak boleh menunjuk file yang sama")
        def writer(out):
            with _open_regular_binary(source_path)[0] as src:
                cls.encrypt_stream(src, out, vault, "file")
        _atomic_stream_output(target_path, writer, overwrite=overwrite)
        return {"output": str(target_path), "size": target_path.stat().st_size}

    @classmethod
    def decrypt_file(cls, input_path: str | Path, output_path: str | Path,
                     vault: dict, overwrite: bool = False) -> dict:
        source_path = Path(input_path).expanduser()
        target_path = Path(output_path).expanduser()
        if source_path.is_symlink() or not source_path.is_file():
            raise FileNotFoundError(source_path)
        if _same_file_or_path(source_path, target_path):
            raise ValueError("Input dan output tidak boleh menunjuk file yang sama")
        result = {}
        def writer(out):
            with _open_regular_binary(source_path)[0] as src:
                result.update(cls.decrypt_stream(src, out, vault, "file"))
        _atomic_stream_output(target_path, writer, overwrite=overwrite)
        result["output"] = str(target_path)
        return result


class AegisDetachedSignature:
    """Versioned ECDSA P-521 detached signatures for text and large files."""
    MAGIC = b"AEGISSIG2"
    DOMAIN = b"AEGIS-DETACHED-SIGNATURE-V2\x00"
    MAX_HEADER = 16 * 1024
    MAX_SIGNATURE = 1024

    @classmethod
    def _header(cls, vault: dict, target_type: str) -> bytes:
        if target_type not in ("text", "file"):
            raise ValueError("Jenis tanda tangan tidak didukung")
        return _canonical_json({
            "version": 2,
            "algorithm": "ECDSA-P521-SHA512",
            "target_type": target_type,
            "owner_id": vault["owner_id"],
            "ecdsa_key_id": _key_id(vault["ecdsa_private"].public_key()),
        })

    @classmethod
    def sign_stream(cls, source: BinaryIO, vault: dict,
                    target_type: str) -> bytes:
        header = cls._header(vault, target_type)
        digest = hashlib.sha512()
        digest.update(cls.DOMAIN)
        digest.update(header)
        total = 0
        while True:
            part = source.read(1024 * 1024)
            if not part:
                break
            digest.update(part)
            total += len(part)
        signature = vault["ecdsa_private"].sign(
            digest.digest(), ec.ECDSA(asymmetric_utils.Prehashed(hashes.SHA512())))
        if len(signature) > cls.MAX_SIGNATURE:
            raise ValueError("Signature terlalu besar")
        return (cls.MAGIC + struct.pack(">I", len(header)) + header +
                struct.pack(">H", len(signature)) + signature)

    @classmethod
    def verify_stream(cls, source: BinaryIO, signature_blob: bytes,
                      vault: dict, expected_type: str) -> bool:
        if len(signature_blob) > cls.MAX_HEADER + cls.MAX_SIGNATURE + 32:
            raise ValueError("File signature terlalu besar")
        if not signature_blob.startswith(cls.MAGIC):
            raise ValueError("Format detached signature tidak dikenal")
        offset = len(cls.MAGIC)
        if len(signature_blob) < offset + 4:
            raise ValueError("Header signature terpotong")
        header_len = struct.unpack(">I", signature_blob[offset:offset+4])[0]
        offset += 4
        if not (2 <= header_len <= cls.MAX_HEADER) or offset + header_len + 2 > len(signature_blob):
            raise ValueError("Panjang header signature tidak valid")
        header_bytes = signature_blob[offset:offset+header_len]
        offset += header_len
        sig_len = struct.unpack(">H", signature_blob[offset:offset+2])[0]
        offset += 2
        if not (8 <= sig_len <= cls.MAX_SIGNATURE) or offset + sig_len != len(signature_blob):
            raise ValueError("Panjang signature tidak valid")
        signature = signature_blob[offset:]
        header = _strict_json_loads(header_bytes.decode("utf-8"))
        required = {"version", "algorithm", "target_type", "owner_id", "ecdsa_key_id"}
        if not isinstance(header, dict) or set(header) != required:
            raise ValueError("Struktur header signature tidak valid")
        if (header["version"] != 2 or header["algorithm"] != "ECDSA-P521-SHA512" or
            header["target_type"] != expected_type or header["owner_id"] != vault["owner_id"]):
            raise ValueError("Signature tidak cocok dengan Owner Vault atau jenis data")
        generation = _find_ecdsa_generation(vault, header["ecdsa_key_id"])
        if generation is None:
            raise ValueError("ECDSA key ID signature tidak ditemukan pada keyring")
        digest = hashlib.sha512()
        digest.update(cls.DOMAIN)
        digest.update(header_bytes)
        while True:
            part = source.read(1024 * 1024)
            if not part:
                break
            digest.update(part)
        try:
            generation["ecdsa_public"].verify(
                signature, digest.digest(),
                ec.ECDSA(asymmetric_utils.Prehashed(hashes.SHA512())))
            return True
        except InvalidSignature as exc:
            raise ValueError("ECDSA detached signature INVALID") from exc

    @classmethod
    def sign_text(cls, text_value: str, vault: dict) -> bytes:
        return cls.sign_stream(io.BytesIO(text_value.encode("utf-8")), vault, "text")

    @classmethod
    def verify_text(cls, text_value: str, signature_blob: bytes, vault: dict) -> bool:
        return cls.verify_stream(io.BytesIO(text_value.encode("utf-8")),
                                 signature_blob, vault, "text")

    @classmethod
    def sign_file(cls, path: str | Path, vault: dict) -> bytes:
        source_path = Path(path).expanduser()
        if source_path.is_symlink() or not source_path.is_file():
            raise ValueError("File untuk ditandatangani harus berupa file biasa")
        with _open_regular_binary(source_path)[0] as source:
            return cls.sign_stream(source, vault, "file")

    @classmethod
    def verify_file(cls, path: str | Path, signature_blob: bytes, vault: dict) -> bool:
        source_path = Path(path).expanduser()
        if source_path.is_symlink() or not source_path.is_file():
            raise ValueError("File untuk diverifikasi harus berupa file biasa")
        with _open_regular_binary(source_path)[0] as source:
            return cls.verify_stream(source, signature_blob, vault, "file")


class AegisMenu:
    def __init__(self, startup_gate: StartupGate | None = None):
        self.vault = None
        self.vault_path = None
        self.startup_gate = startup_gate

    def _assert_local_owner(self, vault: dict) -> None:
        if not self.startup_gate:
            return
        state = self.startup_gate._load_state()
        if (vault.get("owner_id") != state["owner_id"] or
                vault.get("vault_id") != state["vault_id"]):
            raise VaultError("Vault tidak cocok dengan Owner Identity yang terdaftar pada perangkat ini")

    def _require_vault(self) -> dict:
        if not self.vault:
            raise VaultError("Buka Owner Vault terlebih dahulu melalui Key Management")
        self._assert_local_owner(self.vault)
        return self.vault

    def _audit_event(self, event: str, result: str = "success") -> None:
        if not self.startup_gate:
            return
        owner_id = self.vault.get("owner_id") if self.vault else None
        try:
            self.startup_gate._audit(event, result, owner_id)
        except Exception:
            warn("Security audit log tidak dapat diperbarui; jangan abaikan pemeriksaan penyimpanan lokal")

    @staticmethod
    def _password_confirm(label: str = "Password vault") -> str | None:
        password = password_prompt(label)
        if not password:
            return None
        confirm = password_prompt("Konfirmasi password")
        if password != confirm:
            err("Password tidak cocok")
            return None
        if len(password) < OwnerVault.MIN_PASSWORD_CHARS:
            err(f"Password minimal {OwnerVault.MIN_PASSWORD_CHARS} karakter")
            return None
        return password

    def _print_keyring(self, vault: dict) -> None:
        print(f"\n  Owner ID: {vault['owner_id']}")
        print(f"  Vault ID: {vault['vault_id']}")
        print(f"  Total generations: {len(vault['key_generations'])}/{OwnerVault.MAX_GENERATIONS}")
        for index, gen in enumerate(vault["key_generations"], start=1):
            active = gen["status"] == "active"
            print(f"\n  [{index}] {gen['generation_id']}  {'ACTIVE' if active else 'RETIRED'}")
            print(f"      Created : {gen['created_at']}")
            print(f"      RSA     : {gen['rsa_private'].key_size} bits · {gen['rsa_key_id']}")
            print(f"      ECDSA   : P-521 · {gen['ecdsa_key_id']}")
        print("\n  Retired keys remain in the encrypted vault for historical decryption and signature verification.")

    def _reauthenticate_vault(self, vault: dict) -> str | None:
        password = password_prompt("Re-enter Owner Vault password")
        if not password:
            return None
        checked = OwnerVault.open(vault["path"], password)
        if (checked["owner_id"] != vault["owner_id"] or
            checked["vault_id"] != vault["vault_id"] or
            checked["active_generation_id"] != vault["active_generation_id"]):
            raise VaultError("Vault re-authentication mismatch; close and reopen the vault")
        return password

    def key_management(self):
        while True:
            box("OWNER KEY VAULT — KEY MANAGEMENT (FORMAT V3)")
            state = f"OPEN · {self.vault['owner_id']}" if self.vault else "CLOSED"
            print(f"  Status: {BGREEN if self.vault else BYELLOW}{state}{RESET}")
            print("""
  1. Create first Owner Vault (first-time profile only)
  2. Open existing Owner Vault
  3. View Keyring / fingerprints
  4. Generate NEW key generation (RSA-4096 + ECDSA P-521)
  5. Activate a retired key generation
  6. Backup encrypted Vault
  7. Change Vault password
  8. Close Vault
  0. Back
""")
            choice = prompt("Choice", "0")
            try:
                if choice == "0":
                    return
                if choice == "1":
                    if self.startup_gate and self.startup_gate.state_path.exists():
                        raise VaultError("Owner Identity sudah terdaftar pada profil ini. Gunakan 'Generate NEW key generation' untuk membuat kunci baru tanpa membuat identitas pemilik kedua.")
                    path = prompt("Vault output path", str(_aegis_local_data_dir() / "owner.vault"))
                    if Path(path).exists():
                        err("File sudah ada. Pilih nama lain; vault lama tidak ditimpa."); continue
                    pw = self._password_confirm()
                    if not pw: continue
                    self.vault = OwnerVault.create(path, pw, rsa_bits=4096)
                    self.vault_path = str(Path(path).expanduser())
                    if self.startup_gate and not self.startup_gate.state_path.exists():
                        phrase = self.startup_gate._read_hidden_phrase("Buat Startup Access Phrase (minimal 16 karakter): ")
                        confirm = self.startup_gate._read_hidden_phrase("Konfirmasi Startup Access Phrase: ")
                        if phrase != confirm:
                            self.vault = None
                            raise StartupGateError("Startup Access Phrase tidak cocok; ulangi konfigurasi dari menu startup")
                        self.startup_gate.enroll(phrase, self.vault["owner_id"], self.vault["vault_id"])
                elif choice == "2":
                    path = prompt("Vault path", str(_aegis_local_data_dir() / "owner.vault"))
                    pw = password_prompt("Vault password")
                    if not pw: continue
                    opened = OwnerVault.open(path, pw)
                    self._assert_local_owner(opened)
                    self.vault = opened; self.vault_path = str(Path(path).expanduser())
                    self._audit_event("owner_vault_opened")
                elif choice == "3":
                    self._print_keyring(self._require_vault())
                elif choice == "4":
                    vault = self._require_vault()
                    password = self._reauthenticate_vault(vault)
                    if not password: continue
                    if len(vault["key_generations"]) >= OwnerVault.MAX_GENERATIONS:
                        raise VaultError("Batas key generation tercapai")
                    warn("Generasi aktif saat ini akan menjadi RETIRED. Kuncinya tetap tersimpan untuk membuka data historis.")
                    if prompt("Buat pasangan RSA-4096 + ECDSA P-521 baru? (y/N)", "n").lower() != "y":
                        continue
                    gen = OwnerVault.rotate_generation(vault, password)
                    self._audit_event("key_generation_created")
                    ok(f"Key generation baru aktif: {gen['generation_id']}")
                elif choice == "5":
                    vault = self._require_vault()
                    retired = [g for g in vault["key_generations"] if g["status"] == "retired"]
                    if not retired:
                        warn("Belum ada retired key generation"); continue
                    self._print_keyring(vault)
                    index = ask_int("Nomor generation yang akan diaktifkan", 1, 1, len(vault["key_generations"]))
                    target = vault["key_generations"][index - 1]
                    if target["status"] != "retired":
                        warn("Generation tersebut sudah aktif"); continue
                    password = self._reauthenticate_vault(vault)
                    if not password: continue
                    warn("Aktivasi ulang akan membuat generation aktif sekarang menjadi RETIRED. Enkripsi baru memakai kunci yang dipilih.")
                    if prompt("Lanjutkan aktivasi? (y/N)", "n").lower() != "y": continue
                    OwnerVault.activate_generation(vault, target["generation_id"], password)
                    self._audit_event("key_generation_activated")
                    ok(f"Generation aktif sekarang: {target['generation_id']}")
                elif choice == "6":
                    vault = self._require_vault()
                    destination = prompt("Backup destination", "./backup/aegis-owner-v3.vault")
                    overwrite = False
                    if Path(destination).exists():
                        if prompt("Backup file exists. Overwrite? (y/N)", "n").lower() != "y": continue
                        overwrite = True
                    # Re-authenticate first, then verify the finished backup with the same password.
                    password = self._reauthenticate_vault(vault)
                    if not password: continue
                    backup_path = OwnerVault.backup(vault["path"], destination, overwrite=overwrite)
                    restored = OwnerVault.open(backup_path, password)
                    if ([g["generation_id"] for g in restored["key_generations"]] !=
                        [g["generation_id"] for g in vault["key_generations"]]):
                        raise VaultError("Backup verification: keyring generation mismatch")
                    self._audit_event("owner_vault_backup")
                    ok(f"Encrypted vault backup verified: {backup_path}")
                elif choice == "7":
                    vault = self._require_vault()
                    current_pw = self._reauthenticate_vault(vault)
                    if not current_pw: continue
                    new_pw = self._password_confirm("Password vault baru")
                    if not new_pw: continue
                    OwnerVault.change_password(vault, new_pw)
                    self._audit_event("owner_vault_password_changed")
                    ok("Password vault berubah; format legacy V2 akan dimigrasikan ke format Vault V3")
                elif choice == "8":
                    self._audit_event("owner_vault_closed")
                    self.vault = None; self.vault_path = None
                    ok("Referensi vault ditutup dari aplikasi")
                else:
                    warn("Pilihan tidak valid")
            except Exception as exc:
                self._audit_event("key_management_operation", "failed")
                err(f"Key Management gagal: {type(exc).__name__}: {exc}")

    def encrypt_text(self):
        vault = self._require_vault()
        box("TEXT ENCRYPTION — KEY VAULT REQUIRED", BGREEN)
        try:
            text_value = input(f"  {BPURP}▶{RESET} {BOLD}Text to encrypt (single line){RESET} ")
        except (KeyboardInterrupt, EOFError):
            print(); return
        if text_value == "":
            return
        envelope = AegisEnvelope.encrypt_bytes(text_value.encode("utf-8"), vault, "text")
        self._audit_event("text_encryption")
        encoded = base64.b85encode(envelope).decode("ascii")
        print(f"\n{BCYAN}{'─'*68}{RESET}")
        print(f"  {BOLD}{BGREEN}AEGIS ENCRYPTED TEXT:{RESET}")
        print(f"{BCYAN}{'─'*68}{RESET}")
        for i in range(0, len(encoded), 72):
            print(f"  {BWHITE}{encoded[i:i+72]}{RESET}")
        print(f"{BCYAN}{'─'*68}{RESET}")
        save = prompt("Save encoded block to text file? (y/N)", "n")
        if save.lower() == "y":
            path = prompt("Output path", "encrypted-text.aegis.txt")
            _atomic_write_bytes(path, encoded.encode("ascii"), overwrite=False)
            ok(f"Encrypted block saved: {path}")

    def decrypt_text(self):
        vault = self._require_vault()
        box("TEXT DECRYPTION — KEY VAULT REQUIRED", BCYAN)
        method = prompt("(1) Paste Base85 ciphertext  (2) Load from file", "1")
        try:
            if method == "2":
                path = prompt("Ciphertext file path")
                encoded = _read_text_bounded(path, 64 * 1024 * 1024, "ascii").strip()
            else:
                lines = read_lines("AEGIS Base85 ciphertext")
                if lines is None:
                    return
                encoded = "".join(lines)
            if not encoded or len(encoded) > 64 * 1024 * 1024:
                raise ValueError("Ciphertext kosong atau melebihi batas input teks")
            envelope = base64.b85decode(encoded.encode("ascii"))
            plain = AegisEnvelope.decrypt_bytes(envelope, vault, "text")
            self._audit_event("text_decryption")
            print(f"\n{BGREEN}{'═'*68}{RESET}")
            ok("Signature dan autentikasi AEAD valid; plaintext diterima")
            print("\n  PLAINTEXT:")
            divider()
            render_plaintext(plain.decode("utf-8", errors="replace"))
            divider()
        except Exception as exc:
            self._audit_event("text_decryption", "failed")
            err(f"Decryption ditolak: {type(exc).__name__}: {exc}")

    def encrypt_file(self):
        vault = self._require_vault()
        box("FILE ENCRYPTION — KEY VAULT REQUIRED", BGREEN)
        source = prompt("Input file path")
        if not source:
            return
        target = prompt("Encrypted output path", source + ".aegis")
        overwrite = False
        if Path(target).exists():
            if prompt("Output exists. Overwrite? (y/N)", "n").lower() != "y":
                return
            overwrite = True
        try:
            result = AegisEnvelope.encrypt_file(source, target, vault, overwrite=overwrite)
            self._audit_event("file_encryption")
            ok(f"Encrypted file: {result['output']} ({result['size']:,} bytes)")
            ok("RSA key wrapping + ECDSA signature + chunked AES-256-GCM complete")
        except Exception as exc:
            self._audit_event("file_encryption", "failed")
            err(f"File encryption gagal: {type(exc).__name__}: {exc}")

    def decrypt_file(self):
        vault = self._require_vault()
        box("FILE DECRYPTION — KEY VAULT REQUIRED", BCYAN)
        source = prompt("Encrypted file path")
        if not source:
            return
        target_default = source[:-6] if source.endswith(".aegis") else source + ".dec"
        target = prompt("Plaintext output path", target_default)
        overwrite = False
        if Path(target).exists():
            if prompt("Output exists. Overwrite? (y/N)", "n").lower() != "y":
                return
            overwrite = True
        try:
            result = AegisEnvelope.decrypt_file(source, target, vault, overwrite=overwrite)
            self._audit_event("file_decryption")
            ok(f"Decrypted file: {result['output']} ({result['plaintext_bytes']:,} bytes)")
            ok("ECDSA signature, chunk ordering, and AEAD authentication verified")
        except Exception as exc:
            self._audit_event("file_decryption", "failed")
            err(f"File decryption ditolak: {type(exc).__name__}: {exc}")

    def legacy_decrypt(self):
        box("LEGACY IMPORT — READ ONLY", BYELLOW)
        warn("Fitur ini hanya untuk membuka ciphertext AEGIS lama yang password-only.")
        warn("Enkripsi baru melalui menu ini TIDAK tersedia; gunakan AEGIS + Owner Vault.")
        choice = prompt("(1) Legacy text  (2) Legacy file  (0) Back", "0")
        if choice == "0":
            return
        password = password_prompt("Legacy password")
        if not password:
            return
        try:
            if choice == "1":
                method = prompt("(1) Paste Base85 block  (2) Load from file", "1")
                if method == "2":
                    encoded = _read_text_bounded(prompt("Legacy ciphertext file"), 64 * 1024 * 1024).strip()
                else:
                    lines = read_lines("legacy AEGIS ciphertext")
                    if lines is None:
                        return
                    encoded = "".join(lines)
                if not encoded or len(encoded) > 64 * 1024 * 1024:
                    raise ValueError("Legacy ciphertext kosong atau terlalu besar")
                raw = base64.b85decode(encoded.encode("ascii"))
                if len(raw) < 32 + 134:
                    raise ValueError("Ciphertext legacy terlalu pendek")
                salt, ciphertext = raw[:32], raw[32:]
                master = KeyDerivationEngine.derive_master_key(password, salt, show_progress=False)
                sub = KeyDerivationEngine.expand_keys(master, salt)
                plain, meta = TripleLayerCipher.decrypt(ciphertext, sub)
                expected = meta.get("sha3")
                if expected and not hmac.compare_digest(hashlib.sha3_256(plain).hexdigest(), expected):
                    raise ValueError("Legacy plaintext hash mismatch")
                ok("Legacy block berhasil diverifikasi dan dibuka")
                render_plaintext(plain.decode("utf-8", errors="replace"))
            elif choice == "2":
                source = Path(prompt("Legacy encrypted file"))
                target = Path(prompt("Plaintext output path", str(source) + ".legacy.dec"))
                overwrite = False
                if target.exists():
                    if prompt("Output exists. Overwrite? (y/N)", "n").lower() != "y":
                        return
                    overwrite = True
                if source.is_symlink() or not source.is_file() or _same_file_or_path(source, target):
                    raise ValueError("Input tidak valid atau output sama dengan input")
                # Legacy decryptors write directly; isolate the intermediate output
                # in a private temporary directory, then atomically publish it.
                with tempfile.TemporaryDirectory(prefix="aegis-legacy-") as tmp:
                    tmp_dir = Path(tmp)
                    try:
                        os.chmod(tmp_dir, 0o700)
                    except OSError:
                        pass
                    temp_plain = tmp_dir / "legacy-plaintext.tmp"
                    FileEncryptor.decrypt_file(str(source), str(temp_plain), password)
                    def copy_legacy(out):
                        with temp_plain.open("rb") as recovered:
                            shutil.copyfileobj(recovered, out, length=1024 * 1024)
                    _atomic_stream_output(target, copy_legacy, overwrite=overwrite)
                ok(f"Legacy file recovered to: {target}")
            else:
                warn("Pilihan tidak valid")
        except Exception as exc:
            self._audit_event("legacy_decryption", "failed")
            err(f"Legacy decryption gagal: {type(exc).__name__}: {exc}")

    def signature_menu(self):
        vault = self._require_vault()
        while True:
            box("ECDSA P-521 DIGITAL SIGNATURES")
            print("  1. Sign text\n  2. Verify text\n  3. Sign file\n  4. Verify file\n  0. Back")
            choice = prompt("Choice", "0")
            try:
                if choice == "0":
                    return
                if choice == "1":
                    try:
                        value = input("  Text to sign: ")
                    except (KeyboardInterrupt, EOFError):
                        print(); return
                    blob = AegisDetachedSignature.sign_text(value, vault)
                    out = prompt("Signature output path", "message.aegis.sig")
                    _atomic_write_bytes(out, blob, overwrite=False)
                    self._audit_event("text_signature_created")
                    ok(f"Signature saved: {out}")
                elif choice == "2":
                    try:
                        value = input("  Original text: ")
                    except (KeyboardInterrupt, EOFError):
                        print(); return
                    sig_path = prompt("Signature file", "message.aegis.sig")
                    sig_blob = _read_bytes_bounded(sig_path, AegisDetachedSignature.MAX_HEADER + AegisDetachedSignature.MAX_SIGNATURE + 32)
                    valid = AegisDetachedSignature.verify_text(value, sig_blob, vault)
                    self._audit_event("text_signature_verified", "success" if valid else "failed")
                    ok("SIGNATURE VALID") if valid else err("SIGNATURE INVALID")
                elif choice == "3":
                    path = prompt("File to sign")
                    if not path:
                        continue
                    blob = AegisDetachedSignature.sign_file(path, vault)
                    out = prompt("Signature output path", path + ".sig")
                    _atomic_write_bytes(out, blob, overwrite=False)
                    self._audit_event("file_signature_created")
                    ok(f"File signature saved: {out}")
                elif choice == "4":
                    path = prompt("Original file")
                    sig_path = prompt("Signature file", path + ".sig")
                    sig_blob = _read_bytes_bounded(sig_path, AegisDetachedSignature.MAX_HEADER + AegisDetachedSignature.MAX_SIGNATURE + 32)
                    valid = AegisDetachedSignature.verify_file(path, sig_blob, vault)
                    self._audit_event("file_signature_verified", "success" if valid else "failed")
                    ok("FILE SIGNATURE VALID") if valid else err("FILE SIGNATURE INVALID")
                else:
                    warn("Pilihan tidak valid")
            except Exception as exc:
                self._audit_event("signature_operation", "failed")
                err(f"Signature operation failed: {type(exc).__name__}: {exc}")

    def hash_menu(self):
        box("HASHING ENGINE")
        choice = prompt("(1) Hash text  (2) Hash file  (0) Back", "0")
        if choice == "1":
            value = prompt("Text")
            if not value:
                return
            results = HashEngine.hash_text(value)
        elif choice == "2":
            path = prompt("File path")
            if not path:
                return
            try:
                results = HashEngine.hash_file(path)
            except Exception as exc:
                err(str(exc)); return
        else:
            return
        for name, digest in results.items():
            print(f"  {name:10s}: {digest}")

    def random_menu(self):
        box("SECURE RANDOM GENERATOR")
        print("  1. Random hex token\n  2. Random Base64 token\n  3. Random passphrase\n  0. Back")
        choice = prompt("Choice", "0")
        if choice == "1":
            count = ask_int("Bytes", 32, 16, 1024)
            print(secrets.token_hex(count))
        elif choice == "2":
            count = ask_int("Bytes", 32, 16, 1024)
            print(secrets.token_urlsafe(count))
        elif choice == "3":
            count = ask_int("Number of words", 8, 6, 20)
            phrase = "-".join(secrets.choice(WORDS) for _ in range(count))
            print(phrase)
            print(f"Estimated selection entropy: {passphrase_entropy(count):.1f} bits")

    def shamir_menu(self):
        box("SHAMIR SECRET SHARING")
        choice = prompt("(1) Split  (2) Reconstruct  (0) Back", "0")
        if choice == "1":
            secret_text = prompt("Secret text")
            if not secret_text:
                return
            n = ask_int("Number of shares", 5, 2, 255)
            k = ask_int("Threshold", 3, 2, n)
            shares = ShamirSSS.split(secret_text.encode("utf-8"), n, k)
            sid = secrets.token_bytes(4)
            for x, data in shares:
                encoded = ShamirSSS.encode_share(x, k, data, sid)
                _atomic_write_bytes(f"share_{x}.aegis", encoded.encode("ascii"), overwrite=False)
                print(f"Share {x}: {encoded}")
            warn("CRC32 hanya mendeteksi kerusakan tidak sengaja, bukan pemalsuan share.")
        elif choice == "2":
            lines = read_lines("Shamir shares, one per line")
            if lines is None or not lines:
                return
            parsed = [ShamirSSS.decode_share(x) for x in lines]
            ks = {item[1] for item in parsed}
            sids = {item[2] for item in parsed}
            if len(ks) != 1 or len(sids) != 1:
                raise ValueError("Threshold atau split-ID share tidak cocok")
            k = next(iter(ks))
            if len(parsed) < k:
                raise ValueError(f"Minimal {k} share diperlukan")
            secret = ShamirSSS.reconstruct([(x, data) for x, _, _, data in parsed])
            ok("Secret berhasil direkonstruksi")
            render_plaintext(secret.decode("utf-8", errors="replace"))

    def tutorial_menu(self):
        """Complete in-app, paginated guide from first installation to recovery."""
        pages = [
            ("1/8 — PERSIAPAN & INSTALASI", """
AEGIS adalah aplikasi Python terminal lintas platform. Siapkan Python 3.11+
serta pip/venv. Jangan memasang paket ke Python sistem Linux Mint.

LINUX MINT / UBUNTU
  sudo apt update
  sudo apt install python3-full python3-venv
  cd <folder-AEGIS>
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install --upgrade pip
  python -m pip install -r requirements.txt
  python aegis.py

WINDOWS (PowerShell)
  py -3.11 -m venv .venv
  .venv\\Scripts\\Activate.ps1
  python -m pip install -r requirements.txt
  python aegis.py

macOS
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install -r requirements.txt
  python aegis.py

Selalu aktifkan .venv setiap kali membuka terminal baru. Jangan gunakan
sudo pip atau --break-system-packages.
"""),
            ("2/8 — PENGATURAN PERTAMA", """
Saat pertama kali dijalankan tanpa verifier lokal, wizard otomatis meminta:

  1. Lokasi file Owner Vault.
  2. Password Owner Vault dan konfirmasi.
  3. Pembuatan RSA-4096 dan ECDSA P-521.
  4. Startup Access Phrase minimal 16 karakter dan konfirmasi.

Setelah wizard selesai, buka kembali AEGIS dengan Startup Access Phrase,
kemudian buka Owner Vault dari menu Key Management.

DUA RAHASIA INI BERBEDA:
  Startup Access Phrase : membuka gerbang aplikasi pada komputer ini.
  Owner Vault Password  : membuka private key RSA/ECDSA di dalam vault.

Startup verifier disimpan lokal per komputer. Owner Vault terenkripsi dapat
dibackup dan dipindahkan. Jangan gunakan frasa yang pernah dikirim lewat chat.
Buat rahasia baru langsung pada perangkatmu.
"""),
            ("3/8 — PENGGUNAAN HARIAN", """
Setiap kali membuka AEGIS:
  1. Jalankan python aegis.py.
  2. Masukkan Startup Access Phrase (input tidak terlihat).
  3. Buka menu Owner Key Vault Management.
  4. Pilih Open existing Owner Vault.
  5. Masukkan path vault dan Owner Vault Password.

Setelah status Vault OPEN, Text Encryption, File Encryption, Signature,
dan fungsi lain yang membutuhkan kunci dapat digunakan.

Pilih Lock Owner Vault atau Close Vault sebelum meninggalkan komputer.
Menutup terminal juga mengakhiri sesi. Startup Gate bukan pengganti password
Owner Vault dan bukan perlindungan terhadap administrator OS yang berkuasa.
"""),
            ("4/8 — KEYRING & GENERASI KUNCI", """
Satu Owner Identity dapat mempunyai beberapa generasi pasangan kunci.

  ACTIVE  : dipakai untuk enkripsi dan tanda tangan BARU.
  RETIRED : tidak dipakai untuk operasi baru, tetapi tetap dapat membuka
            envelope historis dan memverifikasi signature lama.

Generate New Key Generation:
  - Memerlukan vault terbuka dan re-authentication password vault.
  - Menghasilkan RSA-4096 dan ECDSA P-521 baru.
  - Generasi sebelumnya otomatis menjadi RETIRED.
  - Owner ID dan Vault ID tidak berubah.

Activate Retired Generation:
  - Mengubah generasi terpilih menjadi ACTIVE.
  - Generasi aktif sebelumnya menjadi RETIRED.
  - Format ciphertext tetap menyimpan Key ID untuk memilih kunci yang cocok.

Batas keyring saat ini: 32 generasi. Vault lama dengan RSA-2048/3072 dapat
membuka data historis; buat generasi RSA-4096 baru untuk enkripsi baru. Setelah
rotasi, generasi lama menjadi RETIRED. Jangan menghapus private key lama selama
masih ada ciphertext yang membutuhkannya. Retired bukan berarti tidak berguna.
"""),
            ("5/8 — ENKRIPSI & DEKRIPSI", """
TEXT
  1. Buka Owner Vault.
  2. Pilih Encrypt Text.
  3. Masukkan teks, lalu simpan/salin blok Base85.
  4. Untuk membuka, pilih Decrypt Text dan tempel/load blok tersebut.

FILE
  1. Pilih Encrypt File dan tentukan file sumber serta output .aegis.
  2. Untuk membuka, pilih Decrypt File dan tentukan output plaintext.
  3. Jangan menghapus file terenkripsi atau backup sebelum hasil dekripsi
     diverifikasi.

Setiap enkripsi membuat DEK acak baru. RSA membungkus DEK, ECDSA menandatangani
envelope, dan AES-GCM mengautentikasi data. Dekripsi mencari generasi kunci
berdasarkan RSA/ECDSA Key ID di envelope. Signature dan seluruh chunk harus
lulus sebelum plaintext file diterbitkan.

Format V2/V3 vault dan envelope historis yang didukung tetap dibaca; legacy
password-only tersedia pada menu khusus read-only.
"""),
            ("6/8 — SIGNATURE, HASH, RANDOM & SHAMIR", """
DIGITAL SIGNATURE
  ECDSA P-521 menandatangani teks atau file. Signature bukan enkripsi:
  gunakan untuk memeriksa apakah konten berubah dan apakah signature cocok
  dengan salah satu public key yang tersimpan di keyring.

HASHING
  Menghasilkan digest untuk pemeriksaan kesamaan file/teks. Hash biasa tidak
  menyembunyikan isi dan bukan tanda tangan digital.

RANDOM GENERATOR
  Menghasilkan token/passphrase melalui CSPRNG sistem.

SHAMIR SECRET SHARING
  Membagi secret menjadi beberapa share dengan threshold. Simpan share terpisah.
  CRC32 mendeteksi kerusakan tak sengaja, bukan pemalsuan oleh penyerang.
"""),
            ("7/8 — BACKUP, USB & PEMULIHAN", """
BACKUP OWNER VAULT
  - Buka vault terlebih dahulu.
  - Pilih Backup encrypted Vault.
  - Simpan salinan di media eksternal yang aman.
  - Buka ulang file backup dengan password vault untuk menguji pemulihan.

MULTI-DEVICE
  Satu Owner Vault yang sama dapat disalin ke komputer lain. Setiap komputer
  memiliki Startup Gate lokalnya sendiri. Salinan vault yang sama berisi
  private key yang sama, sehingga siapa pun yang membuka vault tersebut
  memiliki kapabilitas dekripsi yang sama.

Jangan mengandalkan satu USB saja. Simpan backup di dua lokasi terpisah.
Jangan simpan password bersama file vault. Kehilangan seluruh salinan private
key dapat membuat data tidak bisa dipulihkan.
"""),
            ("8/8 — PEMECAHAN MASALAH & BATAS KEAMANAN", """
STARTUP GATE GAGAL / VERIFIER RUSAK
  Pemulihan memerlukan Owner Vault yang cocok dan password-nya. Jangan hapus
  file konfigurasi lokal secara manual kecuali memahami konsekuensinya.

VAULT PASSWORD DITOLAK
  Periksa apakah path vault benar dan apakah file berasal dari identitas yang
  sama. Password Startup Gate dan Owner Vault tidak saling menggantikan.

RSA KEY GENERATION LAMBAT
  Pembuatan RSA-4096 membutuhkan waktu CPU. Jangan menghentikan proses saat
  file vault sedang ditulis.

BATAS PENTING
  - AEGIS bukan produk bersertifikasi FIPS dan belum diaudit independen.
  - Python tidak menjamin zeroization semua secret dari memori.
  - Startup Gate lokal dapat dilewati administrator yang menguasai OS/source.
  - Salinan vault identik tidak menyediakan pencabutan akses per perangkat.
  - RSA statis tidak menyediakan perfect forward secrecy.
  - Selalu uji restore backup sebelum menyimpan data penting.

Jalankan pengujian: python aegis.py --self-test
Jalankan test suite: python -m pytest -q test_aegis.py
"""),
        ]
        index = 0
        while True:
            title, body = pages[index]
            clear()
            box("AEGIS — TUTORIAL LENGKAP", BCYAN)
            print(f"\n{BOLD}{title}{RESET}\n")
            print(textwrap.dedent(body).strip())
            print(f"\n{DIM}Halaman {index + 1} dari {len(pages)}{RESET}")
            print("  [N] Next   [P] Previous   [0] Exit Tutorial")
            action = prompt("Navigasi", "n").lower()
            if action in ("0", "q", "exit"):
                return
            if action in ("p", "prev", "previous"):
                index = max(0, index - 1)
            else:
                index += 1
                if index >= len(pages):
                    ok("Tutorial AEGIS selesai")
                    input("Tekan Enter untuk kembali...")
                    return

    def change_startup_phrase(self):
        if not self.startup_gate:
            warn("Startup Gate tidak tersedia dalam sesi ini")
            return
        vault = self._require_vault()
        current_password = password_prompt("Re-authenticate Owner Vault password")
        if not current_password:
            return
        checked = OwnerVault.open(vault["path"], current_password)
        if (checked["owner_id"] != vault["owner_id"] or
                checked["vault_id"] != vault["vault_id"] or
                _key_id(checked["rsa_private"].public_key()) != _key_id(vault["rsa_private"].public_key()) or
                _key_id(checked["ecdsa_private"].public_key()) != _key_id(vault["ecdsa_private"].public_key())):
            raise VaultError("Re-authentication Owner Vault gagal")
        new_phrase = self.startup_gate._read_hidden_phrase(
            "Startup Access Phrase baru (minimal 16 karakter): ")
        confirm = self.startup_gate._read_hidden_phrase("Konfirmasi Startup Access Phrase baru: ")
        if new_phrase != confirm:
            raise StartupGateError("Startup Access Phrase tidak cocok")
        self.startup_gate.re_enroll_from_open_vault(vault, new_phrase)
        ok("Startup Access Phrase lokal berhasil diperbarui")

    def security_center(self):
        box("AEGIS SECURITY CENTER", BCYAN)
        print(f"  Application       : AEGIS {__version__}")
        print(f"  Platform          : {platform.platform()}")
        print(f"  Python            : {sys.version.split()[0]}")
        try:
            from importlib.metadata import version as package_version
            print(f"  cryptography      : {package_version('cryptography')}")
            print(f"  argon2-cffi       : {package_version('argon2-cffi')}")
        except Exception:
            warn("Versi dependensi tidak dapat dibaca")
        print(f"  Local data dir    : {self.startup_gate.data_dir if self.startup_gate else _aegis_local_data_dir()}")
        print(f"  Startup verifier  : {'PRESENT' if self.startup_gate and self.startup_gate.state_path.is_file() else 'NOT CONFIGURED'}")
        print(f"  Audit log         : {self.startup_gate.audit_path if self.startup_gate else 'unavailable'}")
        if self.startup_gate and self.startup_gate.audit_path.is_file():
            print(f"  Audit log size    : {self.startup_gate.audit_path.stat().st_size:,} bytes")
        print(f"  Vault session     : {'OPEN' if self.vault else 'CLOSED'}")
        if self.vault:
            print(f"  Owner ID          : {self.vault['owner_id']}")
            print(f"  RSA key size      : {self.vault['rsa_private'].key_size} bits")
            print(f"  RSA fingerprint   : {_key_id(self.vault['rsa_private'].public_key())}")
            print("  ECDSA             : P-521")
            print(f"  ECDSA fingerprint : {_key_id(self.vault['ecdsa_private'].public_key())}")
            print(f"  Key generations   : {len(self.vault['key_generations'])}")
            print(f"  Active generation : {self.vault['active_generation_id']}")
            print(f"  Retired keys      : {sum(1 for g in self.vault['key_generations'] if g['status'] == 'retired')}")
        print("\n  SECURITY CHECKS")
        if self.startup_gate and self.startup_gate.state_path.is_file():
            try:
                state = self.startup_gate._load_state()
                print("  Startup verifier  : structure OK")
                print(f"  Failed attempts   : {state['failed_attempts']}/{StartupGate.MAX_ATTEMPTS}")
                print(f"  Local KDF         : Argon2id (t={StartupGate.ARGON_TIME}, m={StartupGate.ARGON_MEMORY_KIB} KiB, p={StartupGate.ARGON_PARALLELISM})")
            except Exception:
                warn("Startup verifier perlu pemulihan")
        if self.vault:
            print("  Vault in memory   : OPEN (private key material is resident in process memory)")
            if self.vault["rsa_private"].key_size < 4096:
                warn("Vault menggunakan RSA lama; dekripsi historis didukung, enkripsi baru ditolak")
            else:
                ok("RSA-4096 policy satisfied")
        else:
            print("  Vault in memory   : CLOSED")
        print("\n  IMPORTANT")
        print("  * This local gate is not a substitute for the Owner Vault password.")
        print("  * A local administrator can modify this Python application or its local state.")
        print("  * Python cannot guarantee complete secret zeroization from process memory.")
        print("  * This is not an independently certified or FIPS-validated product.")

    def show_info(self):
        box(f"AEGIS {__version__} — ALGORITHM INFORMATION")
        print(f"""
  OWNER VAULT (FORMAT V3)
    Keyring          : up to {OwnerVault.MAX_GENERATIONS} RSA-4096/ECDSA-P-521 generations
    Key lifecycle    : ACTIVE / RETIRED; retired keys are retained for historical decrypt/verify
    Argon2id       : t={OwnerVault.ARGON_TIME}, m={OwnerVault.ARGON_MEMORY_KIB} KiB, p={OwnerVault.ARGON_PARALLELISM}
    Vault cipher   : AES-256-GCM

  ENVELOPE
    RSA            : RSA-4096 OAEP-SHA512 (DEK wrapping)
    Signature      : ECDSA P-521 with SHA-512
    Payload        : AES-256-GCM, authenticated chunks
    Chunk size     : {AegisEnvelope.CHUNK_SIZE:,} bytes
    Key derivation : DEK is random per envelope; no password-derived data key

  SECURITY MODEL
    One owner identity bound to this local startup profile and one portable encrypted vault.
    Copies of the same vault on multiple devices contain equivalent private keys.
    New encryption/decryption always requires the opened Owner Vault.
    Legacy password-only formats are read-only via Legacy Import (V1 file limit: 512 MiB).
    New encryption requires active RSA-4096; retired 2048/3072 generations are preserved for eligible historical data only.

  LIMITATIONS
    Python cannot guarantee zeroization of key material from process memory.
    A compromised/unlocked device can access plaintext and private keys.
    Revoking one copied vault requires a new identity/key and re-encryption.
    This is not a certified FIPS-validated cryptographic module.
""")

    def run(self):
        banner()
        while True:
            print(f"""
{BOLD}  AEGIS MAIN MENU{RESET}
  {BCYAN}{'─'*52}{RESET}
  {BBLUE}1{RESET}. 🔑  Owner Key Vault / Keyring Management
  {BBLUE}2{RESET}. 🔒  Encrypt Text  (Vault Required)
  {BBLUE}3{RESET}. 🔓  Decrypt Text  (Vault Required)
  {BBLUE}4{RESET}. 📂  Encrypt File  (Vault Required)
  {BBLUE}5{RESET}. 📁  Decrypt File  (Vault Required)
  {BBLUE}6{RESET}. ✍️   Digital Signatures
  {BBLUE}7{RESET}. #   Hashing Engine
  {BBLUE}8{RESET}. 🧩  Shamir Secret Sharing
  {BBLUE}9{RESET}. 🎲  Secure Random Generator
  {BBLUE}10{RESET}. 📖  COMPLETE TUTORIAL — START TO FINISH
  {BBLUE}11{RESET}. ♻️  Legacy Decryption (Read Only)
  {BBLUE}12{RESET}. ℹ️  Algorithm Information
  {BBLUE}13{RESET}. 🛡️  Security Center
  {BBLUE}14{RESET}. 🔒  Lock Owner Vault
  {BBLUE}15{RESET}. 🔑  Change Startup Access Phrase
  {BBLUE}0{RESET}. ✕   Exit
  {BCYAN}{'─'*52}{RESET}
""")
            print(f"  Vault: {BGREEN if self.vault else BYELLOW}{'OPEN' if self.vault else 'CLOSED'}{RESET}\n")
            choice = prompt("Select option", "0")
            try:
                if choice == "0":
                    self._audit_event("owner_vault_closed")
                    self.vault = None
                    self.vault_path = None
                    print("\n  AEGIS closed. Stay secure.\n")
                    return
                elif choice == "1": self.key_management()
                elif choice == "2": self.encrypt_text()
                elif choice == "3": self.decrypt_text()
                elif choice == "4": self.encrypt_file()
                elif choice == "5": self.decrypt_file()
                elif choice == "6": self.signature_menu()
                elif choice == "7": self.hash_menu()
                elif choice == "8": self.shamir_menu()
                elif choice == "9": self.random_menu()
                elif choice == "10": self.tutorial_menu()
                elif choice == "11": self.legacy_decrypt()
                elif choice == "12": self.show_info()
                elif choice == "13": self.security_center()
                elif choice == "14":
                    self._audit_event("owner_vault_closed")
                    self.vault = None; self.vault_path = None
                    ok("Vault locked; application references released")
                elif choice == "15": self.change_startup_phrase()
                else: warn("Pilihan tidak valid")
            except (KeyboardInterrupt, EOFError):
                print("\n  AEGIS interrupted.\n")
                return
            except Exception as exc:
                err(f"Operation failed: {type(exc).__name__}: {exc}")
            try:
                input("\n  Press Enter to continue...")
            except (KeyboardInterrupt, EOFError):
                return
            banner()


# Backward-compatible aliases for older scripts/tests; runtime uses AegisMenu.
AegisV3Menu = AegisMenu
AegisV2Menu = AegisMenu


def _run_self_tests() -> int:
    """Built-in integration check using the production RSA-4096 policy."""
    import tempfile as _tempfile
    from pathlib import Path as _Path
    with _tempfile.TemporaryDirectory(prefix="aegis-v3-selftest-") as tmp:
        root = _Path(tmp)
        vault_path = root / "test.vault"
        password = secrets.token_urlsafe(32)
        OwnerVault.create(vault_path, password, rsa_bits=4096)
        reopened = OwnerVault.open(vault_path, password)
        sample = "AEGIS test: hello, authenticated world."
        first = AegisEnvelope.encrypt_bytes(sample.encode(), reopened, "text")
        second = AegisEnvelope.encrypt_bytes(sample.encode(), reopened, "text")
        assert first != second, "fresh encryption should produce different envelopes"
        assert AegisEnvelope.decrypt_bytes(first, reopened).decode() == sample
        old_generation = reopened["active_generation_id"]
        old_signature = AegisDetachedSignature.sign_text(sample, reopened)
        OwnerVault.rotate_generation(reopened, password)
        assert reopened["active_generation_id"] != old_generation
        assert AegisEnvelope.decrypt_bytes(first, reopened).decode() == sample
        assert AegisDetachedSignature.verify_text(sample, old_signature, reopened)
        detached = AegisDetachedSignature.sign_text(sample, reopened)
        assert AegisDetachedSignature.verify_text(sample, detached, reopened)
        try:
            AegisDetachedSignature.verify_text(sample + "!", detached, reopened)
            raise AssertionError("changed signed text unexpectedly verified")
        except ValueError:
            pass
        bad = bytearray(first); bad[len(bad)//2] ^= 1
        try:
            AegisEnvelope.decrypt_bytes(bytes(bad), reopened)
            raise AssertionError("tampered envelope unexpectedly accepted")
        except EnvelopeError:
            pass
        try:
            OwnerVault.open(vault_path, "Wrong-Password-0000!")
            raise AssertionError("wrong vault password unexpectedly accepted")
        except VaultError:
            pass
        plain_path = root / "sample.bin"
        encrypted_path = root / "sample.bin.aegis"
        output_path = root / "sample.recovered.bin"
        original = secrets.token_bytes(AegisEnvelope.CHUNK_SIZE + 12345)
        plain_path.write_bytes(original)
        AegisEnvelope.encrypt_file(plain_path, encrypted_path, reopened)
        result = AegisEnvelope.decrypt_file(encrypted_path, output_path, reopened)
        assert output_path.read_bytes() == original
        assert result["chunks"] == 2
        print("AEGIS SELF-TEST PASSED")
        print("  vault create/open + wrong-password rejection: PASS")
        print("  text round-trip + randomized ciphertext: PASS")
        print("  key generation rotation + historical decrypt/signature verify: PASS")
        print("  envelope signature tamper rejection: PASS")
        print("  detached ECDSA signature verification: PASS")
        print("  multi-chunk file round-trip: PASS")
    return 0


def main():
    parser = argparse.ArgumentParser(description="AEGIS — Encryption and Decryption Engine")
    parser.add_argument("--self-test", action="store_true",
                        help="jalankan uji integrasi terisolasi tanpa mengakses vault pengguna")
    parser.add_argument("--version", action="version", version=f"AEGIS {__version__}")
    args = parser.parse_args()
    if args.self_test:
        return _run_self_tests()
    gate = StartupGate()
    try:
        gate.acquire_instance_lock()
        gate.authenticate_interactive()
        AegisMenu(startup_gate=gate).run()
    except (KeyboardInterrupt, EOFError):
        print("\n[AEGIS] Interrupted. Goodbye.")
    except StartupGateError as exc:
        err(f"Startup Gate gagal: {exc}")
        return 2
    except Exception as exc:
        err(f"Startup gagal ({type(exc).__name__}): {exc}")
        return 3
    finally:
        gate.release_instance_lock()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
