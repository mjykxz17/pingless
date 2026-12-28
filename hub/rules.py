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
        r"""[A-Za-z0-9_-]{0,40}["'*`]*+\s*+[:=]\s*+\S+"""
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


# ------------------------------------- a password or code in an ordinary sentence
#
# "The door code for the second floor is 4821." The words are everyday words, so what
# decides is the shape of what stands near them. Same steps and same lists as `told_in_words`
# in agent/src/filter.rs; hub/secret_lines.json holds examples that both must judge alike.
# Each label is looked at with a fixed stretch of text on either side, so the work stays in
# step with the length of the text.

AFTER, BEFORE, WORDS_AFTER = 100, 60, 14

LABEL = re.compile(
    r"(?i)(?:\b|_)(?:(?P<password>pass(?:word|wd|phrase|code)s?|pwd|pw)"
    r"|(?P<both>credentials?|creds)"
    r"|(?P<key>secret|otp|(?:api|access|private|master|encryption|signing|wi-?fi|network|wpa2?)[ _-]?key|ssid:? \S{1,32} key"
    r"|(?:api|access|auth|bearer|session|refresh)[ _-]?token)"
    r"|(?P<code>(?:access|demo|invite|invitation|join|door|gate|lift|entry|entrance|log-?in|sign-?in|unlock|building"
    r"|locker|safe|alarm|wi-?fi|security|verification|activation|backup|recovery|admin|staff|guest|meeting|one-time"
    r"|pin|secret)[ _-]?codes?|(?:(?:the|our|your|this|that|new) )?codes? (?:for|to)|(?:the|your|my|our|door|gate|lift|card|phone) pin|(?-i:PINs?))"
    r"|(?P<any>(?:the|our|your|new|this|that|today's) code|pin|pass))(?:\b|_)"
)
LABEL_ZH = re.compile(
    r"(?:密码|密碼|密钥|密鑰|口令|验证码|驗證碼|邀请码|邀請碼|访问码|訪問碼|门禁码|門禁碼|提取码|登录码|暗号|PIN码|PIN碼)"
    r"(?: ?[(（][^)）]{0,20}[)）])?([^\x00-\x7f。，；！？]{0,8}(?:，(?:现在|現在|新的|改成|改为)[^\x00-\x7f。，；！？]{0,4})?)"
    r"([ :=\"'`*]{0,6})([\x21-\x7e]{4,64})"
)
# "Use 4821 to get in": no label, but it says what it opens.
OPENS = re.compile(
    r"(?i)\b(?:use|enter|type|key in|punch in|press|dial)\s+(\S{4,40})\s+(?:to|at|for|on)\s+(?:the\s+)?"
    r"(?:get in|unlock|open|enter|log ?in|sign ?in|access|door|gate|lift|alarm|safe|keypad)\b"
)
# "Log in with admin / hunter3": a name and a password side by side.
SIGN_IN = re.compile(r"(?i)\b(?:log(?:ged)?[ -]?in|sign(?:ed)?[ -]?in|account|credentials?|creds|wi-?fi|ssid)\b")
PAIR = re.compile(r"(?:^|[\s(\"'`])[A-Za-z0-9._@+-]{2,40}(?: ?/ ?|:)([^\s/:]{4,40})(?:\s|$)")
EMAIL_AND = re.compile(r"[^\s@,;|]{1,60}@[^\s@,;|/]{1,60}\.[A-Za-z]{2,12}\s{0,3}[/,:|]\s{0,3}(\S{4,40})")
# The same with a password of letters only, where the words around it leave no doubt.
NAME_AND_WORD = re.compile(
    r"(?i)\b(?:credentials?|creds)\s?[:=]\s?\S{1,40} ?/ ?(\S{4,40})\s*$"
    r"|\buser(?:name)?:? \S{1,40} ?[,;/] ?(?:and |with )?(?:the )?(?:password|passcode|pwd|pw)(?: is)? (\S{4,40})\s*(?:$|[.,;)])"
    r"|(?:账号|帳號|用户名|用戶名)[:： ]{0,2}[\x21-\x7e]{1,40}[ ，,;/]{1,3}(?:密码|密碼)[:： ]{0,2}([\x21-\x7e]{4,40})"
)
PHRASE = re.compile(r"(?i)\b(?:seed|recovery|mnemonic|backup) (?:phrase|words)\s?(?:is|:|=)\s?(?:[a-z]{3,12}[ ,]{1,2}){4,}[a-z]{3,12}")
# "The door code was changed. It's 4821 now."
AND_THEN = re.compile(r"(?i)^\s*(?:now )?(?:it['’]?s|it is|the new one is|the new one['’]s)\b")
SHORT_DATE = re.compile(r"^\d{2}-\d{2}-\d{2}$")
TICKETS = frozenset('ticket issue bug task pr case jira story card'.split())
IN_A_LINK = re.compile(
    r"(?i)[?&#](?:access_?|invite_?|auth_?|secret_?|api_?)?(?:code|pass|passwd|password|passcode|pwd|pin|key|token|secret"
    r"|invite|access|auth|otp|sig|signature)=([^\s&#\"'`<>)]{4,200})"
)
# "Hunter3 is the password": what stands before the label, with only small words between.
SAID_BEFORE = re.compile(
    r"(?i)(?:^|\s)(\S{4,40})\s+(?:is|was|as|=)\s+(?:(?:the|our|my|your|its|a|an|new|old|current|temporary|temp|default"
    r"|staging|demo|admin|guest|test|shared|main|wifi)\s+){0,4}$"
)
DIGIT_GROUPS = re.compile(r"^\W{0,4}\d{1,4}(?: \d{1,4}){1,5}\b")

TIES = frozenset('is are was be been to as now still not'.split())
SIGNS = frozenset([':', '=', '->', '=>', '→', '-', '–', '—', ','])
WRAP = ' \t"\'`*_“”‘’「」『』()[]{}<>,.;:!?=|。，；：！？'
# Words that follow "the password is" without being one. So does any word with one of these endings.
SAID_OF_IT = frozenset("""
a above all already also always an any as asked at available based below blank both by case checked common compulsory
confidential correct different done due easy empty enough exactly fine for free from good hard here how important in
incorrect inside invalid it kept known less like local long longer lost mandatory more never no none not now null off ok
okay old on once one one-time one-use only optional or our out over per personal plain private public ready right safe
same sent set short similar simple single so stale still strong that the their there this to too unique unknown unset
up valid very weak what when where with wrong yes yet your yours case-sensitive read-only write-only per-member per-user
per-project password passwords passcode username user email string text varchar number boolean false true tbd todo
pending expired forgotten hidden read part then minimum maximum whatever plaintext great live done ready broken currently
temporarily finally usually normally really actually probably simply automatically properly correctly likely apparently
clearly partly mostly fully entirely rarely string text varchar integer boolean
""".split())
ENDINGS = ('ed', 'ing', 'able', 'ible', 'ten')
# Letters and digits together that are not a code: a unit, a date, a version, a numbered thing, a known name.
NOT_A_CODE = re.compile(
    r"(?i)^(?:\d+(?:st|nd|rd|th|ms|s|secs?|mins?|h|hrs?|d|days?|w|weeks?|x|k|m|b|kb|mb|gb|tb|px|pt|r?em|bits?|bytes?|[gmk]?hz|[gmk]bps|am|pm|chars?|%)"
    r"|\d+-[a-z]+(?:-[a-z]+)?|v?\d+(?:\.\d+)+[a-z0-9.+-]*|v\d+|rfc-?\d+"
    r"|\d{1,4}[-/.]\d{1,2}(?:[-/.]\d{1,4})?|\d{1,2}:\d{2}(?::\d{2})?(?:am|pm)?"
    r"|(?:phase|week|step|part|task|day|sprint|version|level|round|stage|chapter|lab|tutorial|lecture|item|issue|pr|ticket"
    r"|release|test|case|option|plan|tier|table|figure|fig|room|page|slide|unit|section|sem|year|group|team|node|server|gpu"
    r"|port|line|row|col|field|form|screen|build|draft|rev|hub|app|api|web|db|prod|dev|staging|sg|us|eu|ap"
    r"|python|java|php|vue|react|next|nuxt|angular|bootstrap|postgres|postgresql|mysql|redis|mongo|django|rails|laravel"
    r"|spring|ubuntu|debian|windows|win|ios|macos|h|q|y|p|t|m|s|es|hs|rs|ps)-?\d{1,2}"
    r"|(?:saml|sso|argon2|bcrypt|scrypt|pbkdf2|sha|aes|rsa|md|crc|base|utf|http|ipv|oauth|ed25519|x25519|x509|mp|es|hs|rs)-?\d{0,4}(?:[a-z]{1,3})?(?:\.\d)?"
    r"|1password|2fa|k8s|i18n|l10n|a11y|totp|web3|auth0|neo4j|log4j)$"
)
SETTING = re.compile(r'^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$')
TICKET = re.compile(r'^(?:[A-Z]{2,10}-\d{1,6}|[A-Z]{2,4}\d{4}[A-Z]?|[0-9a-f]{7,40})$')
A_PLACE = re.compile(
    r"(?i)^(?:https?:|/|\./|~/|@|#)|^[^@\s]+@[^@\s]+\.[a-z]{2,}$"
    r"|\.(?:md|txt|py|rs|js|jsx|ts|tsx|json|ya?ml|toml|html?|css|sh|pdf|docx?|xlsx?|pptx?|csv|env|png|jpe?g|com|org|net|io|ai|dev)$"
)
UNITS = re.compile(
    r"(?i)^\s*(?:more |fewer |new )?(?:characters?|chars?|letters?|digits?|bits?|bytes?|lines?|users?|rows?|times?|tokens?|days?"
    r"|hours?|weeks?|months?|years?|minutes?|mins?|seconds?|secs?|people|words?|files?|percent|%|dollars?|requests?|attempts?"
    r"|tries|steps?|pages?|sent|used|left|sold|loc|calls?|tests?|commits?|位|秒|分|个|次|天|字)"
)


# Full-width digits and letters, as typed with a Chinese keyboard, are read as the plain ones.
WIDE = {wide: wide - 0xFEE0 for first, last in ('０９', 'ＡＺ', 'ａｚ') for wide in range(ord(first), ord(last) + 1)}


def codelike(word: str, tie: int) -> bool:
    """Whether a word looks like a password or a code. `tie` is how firmly it is joined to its
    label: 2 by "is", ":" or standing next to it, 1 by something looser, 0 by nothing, and
    then it has to look very little like a word."""
    if not 4 <= len(word) <= 200 or not word.isascii() or '(' in word or word[0] in '<%{$':
        return False
    if NOT_A_CODE.match(word) or SETTING.match(word) or A_PLACE.search(word):
        return False
    digits, letters = sum(c.isdigit() for c in word), sum(c.isalpha() for c in word)
    if not letters:
        return tie > 0 and 4 <= digits <= 12 and digits >= len(word) - 3
    if tie < 2 and TICKET.match(word):
        return False
    if tie:
        return digits > 0 or tie == 2 and bool(re.fullmatch(r'[A-Za-z]+[!@#$%^*]+[A-Za-z!@#$%^*]*', word))
    kinds = [c.isdigit() for c in word if c.isalnum()]
    return digits > 0 and len(word) >= 8 and sum(a != b for a, b in zip(kinds, kinds[1:])) >= 3


def a_plain_word(word: str) -> bool:
    """A word that says something about a password, rather than being one."""
    lower = word.lower()
    return (
        not word.isascii() or len(word) < 4 or lower in SAID_OF_IT or lower.endswith(ENDINGS)
        or bool(SETTING.match(word) or A_PLACE.search(word) or NOT_A_CODE.match(word)) or word[0] in '<%{$'
    )


def told_after(tail: str, kind: str, letters: bool = True) -> bool:
    """Whether a value for the label just before `tail` stands in the same sentence, or in
    a next one that starts "It's ...". `letters`: a value may be a word of letters only."""
    # "Door code (level 2) 4821", and "the password's hunter3".
    if tail.lstrip()[:1] == '(' and ')' in tail:
        tail = tail.partition(')')[2]
    if tail[:3] in ("'s ", '’s '):
        tail = f' is{tail[2:]}'
    first, _, rest = tail.partition('\n')
    # A value may sit on the line below its label, when the label ends the way a label does.
    if first.rstrip(' \t"\'`*').endswith((':', '=')):
        first = f'{first} {rest.lstrip().partition(chr(10))[0]}'
    # `said`: the word before was "is" or a colon, so even a word of letters only can be the value.
    tie, said, colon, fillers, cells, about, last = 2, False, False, 0, 0, False, ''
    for count, found in enumerate(re.finditer(r'\S+', first)):
        if count == WORDS_AFTER:
            break
        raw, after = found[0], first[found.end():]
        word = raw.strip(WRAP)
        if not any(c.isalnum() for c in word):
            word = ''
        if raw[0] in ':=' or raw[0] == '：':
            tie, said, colon = 2, True, True
        if not word:
            if raw == '|':
                cells += 1
                tie = 1 if cells == 1 else 0
            elif raw in SIGNS:
                tie = max(tie, 1)
            continue
        if kind == 'any' and not (fillers == 0 and (word.lower() in ('is', 'was') or said)):
            return False
        if tie and DIGIT_GROUPS.match(first[found.start():]) and not UNITS.match(after):
            group = DIGIT_GROUPS.match(first[found.start():])
            if sum(c.isdigit() for c in group[0]) >= 5 and not UNITS.match(first[found.start() + group.end():]):
                return True
        if kind == 'code' and tie == 2 and word[0] == '#':
            word = word[1:]
        if kind == 'code' and said and fillers == 0 and SHORT_DATE.match(word):
            return True
        firmness = min(tie, 1) if kind == 'any' or last in TICKETS else tie
        if codelike(word, firmness) and not (word.isdigit() and UNITS.match(after)):
            return True
        # A value of letters only: "password is sunshine", "Access code: sunrise", "is `sunrise`".
        if letters and said and (fillers == 0 or about) and kind != 'any' and not a_plain_word(word):
            quoted = raw.lstrip('([*:=：')[:1] in ('"', "'", '`', '“', '‘')
            ends = not after.strip(' *|"\'`') or raw.rstrip('*"\'`”’')[-1:] in '.!,;。'
            if quoted or (kind == 'password' and not colon) or ends:
                return True
        if raw[0] == '(' and raw[-1] == ')':
            continue  # an aside, as in "Password (staging) ..."
        lower = word.lower()
        was_said, said = said, False
        if raw[-1] in ':=：':
            tie, said, colon, fillers = 2, True, True, fillers + 1
        elif lower in ('is', 'was', 'are'):
            tie, said = 2, True
        elif lower in TIES:
            tie = max(tie, 1) if tie and fillers == 0 and count else 1
            said = was_said and lower in ('now', 'still')
        elif kind == 'both' and colon:
            pass  # "credentials: admin hunter3"
        else:
            if fillers == 0:
                about = lower in ('for', 'to', 'of', 'on', 'at')
            fillers, tie, colon, last = fillers + 1, 0, False, lower
        if raw.rstrip('"\'`*)”’')[-1:] in tuple('.!?;。！？；'):
            then = AND_THEN.match(after) if kind != 'any' and letters else None
            return bool(then) and told_after(f' is{after[then.end():]}', kind, letters=False)
    return False


def told_in_words(text: str) -> bool:
    """Whether a sentence gives away a password, a PIN or an access code."""
    text = text.translate(WIDE)
    if any(codelike(found[1].strip(WRAP), 2) for found in IN_A_LINK.finditer(text)):
        return True
    if any(codelike(word, 2) and sum(c.isdigit() for c in word) > 1 for word in (one[1].strip(WRAP) for one in OPENS.finditer(text))):
        return True
    if PHRASE.search(text) or any(
        codelike(word, 1) and not word.isdigit() for word in (one[1].strip(WRAP) for one in EMAIL_AND.finditer(text))
    ):
        return True
    if any(not a_plain_word((one[1] or one[2] or one[3]).strip(WRAP)) for one in NAME_AND_WORD.finditer(text)):
        return True
    for found in SIGN_IN.finditer(text):
        near = text[found.end():found.end() + AFTER].partition('\n')[0]
        for pair in PAIR.finditer(near):
            word = pair[1].strip(WRAP)
            if codelike(word, 1) and not word.isdigit():
                return True
    for found in LABEL.finditer(text):
        if told_after(text[found.end():found.end() + AFTER], found.lastgroup):
            return True
        before = SAID_BEFORE.search(text[max(0, found.start() - BEFORE):found.start()].rpartition('\n')[2])
        if before and found.lastgroup != 'any' and codelike(before[1].strip(WRAP), 1):
            return True
    for found in LABEL_ZH.finditer(text):
        word = found[3].strip(WRAP)
        if '错误' in found[1] or '返回' in found[1]:
            continue
        if codelike(word, 2) and not (word.isdigit() and UNITS.match(text[found.end():found.end() + 12])):
            return True
        if (found[1][-1:] in tuple('是为為：') or set(found[2]) & {':', '='}) and not a_plain_word(word):
            return True
    return False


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
    if told_in_words(text):
        return 'a password or code in a sentence'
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
