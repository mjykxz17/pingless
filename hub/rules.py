"""What may not pass through the hub: text that looks like a secret, and characters that could
act on a screen or a terminal. Also the one way two secrets are compared."""

import hmac
import math
import re
import unicodedata

from collections import Counter


# Keep in step with `patterns()` in agent/src/filter.rs: the information agent
# checks each line before it leaves a machine, and the hub checks again with the
# same list on arrival (live.py), so neither side is the only guard.
#
# Unlike the agent's, Python's pattern matcher goes back over text it has already read
# when a match fails part-way, and here that happens on the hub's one event loop. Written
# without care, 60,000 characters of "pwdpwdpwd..." took half a minute, with every member
# waiting. So that a scan takes time in step with the length of the text and no worse:
#   - a repeat that many starting points can share has a ceiling, set far above anything
#     honest: 30 characters of scheme, 40 more of a name after the tell-tale word, 512 for
#     the first part of a signed token, 2,000 for a token;
#   - a repeat that could never match by giving a character back keeps what it took
#     ("*+", "++"), and upper and lower case are spelled out in the sets, which is faster
#     than asking for either case everywhere.
# The shapes caught are the agent's, up to those ceilings.
SECRET_PATTERNS = {
    # Keep in step with patterns() in agent/src/filter.rs. Every repeat here is
    # bounded or possessive, so a long hostile line cannot make a pattern slow.
    'a private key': r'-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----',
    'an API key or token': (
        r'\b(sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'
        r'|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}'
        r'|AGE-SECRET-KEY-1[0-9A-Z]{20,}|[sr]k_(live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,})'
    ),
    'a signed token': r'\beyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}',
    # The name before the colon may be empty, as in redis://:password@host.
    'an address with a password in it': r'[A-Za-z][A-Za-z0-9+.-]{0,30}+://[^\s/:@]*+:[^\s/@]++@',
    # The label may sit inside a longer name (DB_PASSWORD, client_secret) and may be quoted.
    'a password or secret': (
        r'(?i:pass(word|wd|phrase|code)|pwd|secret|api[_ -]?key|(private|master|encryption|signing)[_ -]?key'
        r'|access[_ -]?(key|token)|auth[_ -]?token)'
        r"""[A-Za-z0-9_-]{0,40}["'*`]*+\s*+((?i:is)\b|[:=])\s*+\S+"""
    ),
    'a password in a short name': r"""(?i:[a-z0-9][_.-](pass|pw))["'*`]*+\s*+[:=]\s*+\S+""",
    'a key written in hex': (
        r"""(?i:key|secret|token|salt|seed)[A-Za-z0-9_-]{0,40}["'*`]*+\s*+[:=]\s*+["']?[0-9A-Fa-f]{20,}\b"""
    ),
    'a sign-in header': r"""(?i:authorization)["']?\s*+[:=]\s*+["']?(?i:basic|digest|negotiate)\s++[A-Za-z0-9+/=_-]{8,}""",
    # "token" alone is too common a word, so it counts only next to a long value.
    'a token': r"""\b((?i:token)["']?\s*+[:=]|(?i:bearer))\s*+["']?[A-Za-z0-9._~+/=-]{16,2000}+(["'\s,;)]|$)""",
    'an NRIC/FIN number': r'\b[STFGM]\d{7}[A-Z]\b',
}


RANDOM_RUN = re.compile(r'[A-Za-z0-9+/_-]{32,}')


def drawn_at_random(run: str) -> bool:
    """True for a long run that looks like a generated secret, not a word or a path.

    The same test as drawn_at_random() in agent/src/filter.rs: it must mix lower
    case, upper case and digits, switch between them often, and spread its
    characters like a random draw. A commit id, a UUID or a long name fails one
    of the three.
    """
    kinds = [1 if c.islower() else 2 if c.isupper() else 3 for c in run if c.isalnum()]
    if set(kinds) != {1, 2, 3}:
        return False
    changes = sum(a != b for a, b in zip(kinds, kinds[1:])) / (len(kinds) - 1)
    length = len(run)
    entropy = -sum(n / length * math.log2(n / length) for n in Counter(run).values())
    return entropy >= min(4.35 + 0.02 * (length - 32), 4.9) and changes >= 0.35


def find_secret(text: str) -> str | None:
    """Name of the first secret-looking thing in the text, or None."""
    for name, pattern in SECRET_PATTERNS.items():
        if re.search(pattern, text):
            return name
    if any(drawn_at_random(run) for run in RANDOM_RUN.findall(text)):
        return 'a long random-looking string'
    return None


# ------------------------------------- text from outside, made plain

# What a terminal would act on rather than show: colour and cursor codes (CSI),
# title and link codes (OSC, which run to a bell or a string terminator), the
# other string codes, and two-character escapes. An unfinished one is removed to
# the end of the text, which is as far as a terminal would have swallowed it.
ESCAPES = re.compile(
    r'(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?'
    r'|(?:\x1b[\]PX^_]|[\x9d\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?'
    r'|\x1b[ -/]*[0-~]?'
)
# Unicode's control, format, surrogate, private-use and unassigned characters, and
# the two separators that act as line breaks. Format covers the invisible ones:
# zero-width, direction overrides (which reorder what a reader sees), tag characters.
UNSEEN = ('Cc', 'Cf', 'Cs', 'Co', 'Cn', 'Zl', 'Zp')


def plain(text: str, one_line: bool = False) -> str:
    """Text made safe to keep, show or pass on: no terminal escape sequences and no
    control or invisible characters. Newline and tab survive unless `one_line`, where
    every control character becomes a space so that words do not run together."""
    text = ESCAPES.sub('', text.replace('\r\n', '\n').replace('\r', '\n'))
    if one_line:
        text = ''.join(' ' if unicodedata.category(ch) == 'Cc' else ch for ch in text)
    return ''.join(ch for ch in text if ch in '\n\t ' or unicodedata.category(ch) not in UNSEEN)


def same_secret(given: str, kept: str) -> bool:
    """Compare a secret someone presented with the one on file, taking the same time
    wherever they differ, so that timing says nothing about how close a guess was.
    Any text can be compared. JSON can spell half of a character pair on its own
    ("\\ud800"), which plain UTF-8 refuses to encode, so those are encoded as they
    stand: a guess like that is simply wrong, not a crash."""
    return hmac.compare_digest(given.encode('utf-8', 'surrogatepass'), kept.encode('utf-8', 'surrogatepass'))
