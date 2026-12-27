"""Accounts: who a person is on the hub, and how they prove it.

A person gets an account by opening an invite link and choosing a name and a
password, or by running the one command in an invite, which connects their folder and
makes an account that has no password (`arrive`). After that they prove who they are
in one of two ways:

    a session         what a browser holds after signing in with the password
    a personal token  what a tool holds ('hub_…'), made by its owner, good for 90 days

On a hub that is reached over Tailscale (HUB_SIGNIN=tailscale, see hub.py) there are no
passwords, invites to make an account, or sessions: Tailscale has already settled who each
request is from, and an account is made the first time someone comes (`by_login`).

Nothing here speaks HTTP. hub.py calls this store and decides what to send.

What is enforced here:

    1. A code is what lets a new name in. While there are no accounts at all, one
       standing "setup" code (new every start, kept only in memory here; hub.py
       puts the link in a file only its user can read) lets the first person in. After that only a project's manager can make a code, it joins
       that one project, works once, and lasts 3 days. A code whose maker is no
       longer the project's manager stops working, and the manager can cancel one.
    2. A password is never kept, only a slow hash of it (scrypt). The slow part,
       hash_password and verify_password, touches nothing shared, so the hub can
       run it on another thread while everything else stays quick.
    3. Guessing is slowed, by counting wrong tries only: for one name from one
       address, for one name, and for one address. A right try costs nothing.
       The count for one name is what a stranger could use to keep that person
       out, so it does not apply from an address the person has signed in from
       before (the last few are kept with the account): there only the count
       for that name from that address stands. A try is counted when it ends;
       hub.py lets the tries at one name through one at a time, so tries sent
       at the same moment cannot get past the count.
    4. A name that does not exist is treated like one that does: the same slow
       check against a made-up hash, the same limits, the same "no".
    5. Sessions, tokens and invites are kept only as SHA-256, so the files cannot
       give one back, and a presented value is compared with every one on file,
       so the time taken says nothing about a near miss.
    6. A token may start projects and invite people only if it was made for that
       (`manage`). Any other token, and every one made before there was a choice, may not.

Kept in the state folder as plain JSON, each file readable by its owner only:
    accounts.json   name -> the password's hash (or their Tailscale login) and when the account was made
    sessions.json   sha256(session value) -> whose, when it started, when last used
    tokens.json     sha256(token) -> whose, its label, whether it may manage, when made, last used, when it ends
    invites.json    sha256(code) -> which project, who made it, who it is meant for, when it ends
    projects.json   the hub's projects: id -> manager and members

A file that is missing is an empty one. A file that is there and cannot be read
stops the hub from starting: starting empty would write over it at the next change.

The counts of wrong tries are in memory only. A restart forgets them, which errs
towards letting people in.
"""

import base64
import functools
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import unicodedata

from collections import deque
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from rules import same_secret


NAME = re.compile(r'[a-z0-9][a-z0-9_.-]{1,31}')  # a person's name on the hub and a project id: 2 to 32 characters
MAX_NAME_CHARS = 32

MIN_PASSWORD_CHARS, MAX_PASSWORD_CHARS = 12, 200
MIN_DIFFERENT_CHARS = 5
# The passwords of 12 characters or more that guessing lists try first. Short ones need no
# list: the length rule already refuses them. Compared without regard to case.
COMMON_PASSWORDS = frozenset({
    'password1234', 'password12345', 'password123456', 'password123!', 'password1234!', 'passwordpassword',
    'p@ssw0rd1234', 'passw0rd1234', 'mypassword123', 'yourpassword', 'thisismypassword', 'changeme1234',
    'changemeplease', 'letmein12345', 'letmeinplease', 'welcome12345', 'administrator', 'administrator1',
    'iloveyou1234', 'iloveyou12345', 'iloveyouforever', 'trustno1trustno1', 'unbelievable', 'correcthorsebatterystaple',
    '123456789012', '1234567890123', '12345678901234', '1234567890qw', '1234567890-=', '1234567890abc',
    '123456789abc', 'abc123456789', 'abcd12345678', 'qwerty123456', 'qwerty1234567', 'qwertyuiop12', 'qwertyuiop123',
    'qwertyuiop[]', 'qwertyuiopas', 'qwertyuiopasdf', 'qwertyuiopasdfghjkl', 'asdfghjkl123', 'asdfghjklqwe',
    'asdfghjkl;\'\\', 'zxcvbnm12345', '1q2w3e4r5t6y', '1qaz2wsx3edc', 'zaq12wsxcde3', 'qazwsxedcrfv', 'q1w2e3r4t5y6',
    'abcdefghijkl', 'abcdefghijklm', 'abcdefghijklmnop', 'abcdefghijklmnopqrstuvwxyz', 'abcdefgh1234', 'a1b2c3d4e5f6',
    'football1234', 'baseball1234', 'superman1234', 'sunshine1234', 'princess1234', 'dragon123456', 'monkey123456',
    'master123456', 'michael12345', 'jennifer1234', 'liverpool123', 'manchesterunited', 'testpassword', 'test12345678',
    'secretpassword', 'defaultpassword', 'temporarypassword',
})

# scrypt, at about a tenth of a second and 32 MB a try on a laptop. Each hash carries its own
# numbers, so these can be raised later without breaking the hashes already on file.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 3
SANE_N = frozenset(2**power for power in range(10, 18))  # what verify_password agrees to work through
SANE_P = range(1, 5)
SALT_BYTES, KEY_BYTES = 16, 32
MAX_STORED_CHARS = 300  # a hash string as written here is under 100

DAY_S = 24 * 60 * 60
INVITE_PREFIX = 'join_'  # so it never starts with '-', and can be told from an agent's connect code (live.py)
INVITE_TTL_S = 3 * DAY_S
MAX_INVITES_PER_PROJECT = 20  # open ones; every unused code is one more right answer for someone guessing
MAX_PROJECTS_MANAGED = 20
SESSION_TTL_S = 30 * DAY_S  # from when it started, however much it is used
SESSION_IDLE_S = 7 * DAY_S  # ...and this long unused ends it sooner
MAX_SESSIONS_PER_PERSON = 10
TOKEN_PREFIX = 'hub_'  # so a token can be told from other secrets on sight, by people and by secret scanners
TOKEN_TTL_S = 90 * DAY_S
MAX_TOKENS_PER_PERSON = 10
MAX_LABEL_CHARS = 60
MAX_RAW_LABEL_CHARS = 1000  # a label longer than this, as it arrived, is cut before it is read
# "Last used" is written to the file this often for one session or token, not on every request:
# otherwise every page load would rewrite a file.
NOTE_EVERY_S = 10 * 60
# Nothing this module hands out is longer than 47 characters. Anything presented that is longer
# than this is not looked at, so nobody can make the hub hash a megabyte to say "no".
MAX_SECRET_CHARS = 200
MAX_ADDRESS_CHARS = 64  # an IPv6 address is at most 45

# Wrong tries at a password. (how many, in how many seconds) for each thing counted.
QUARTER_S, HOUR_S = 15 * 60, 60 * 60
TRIES_PER_NAME_AND_ADDRESS = (5, QUARTER_S)
TRIES_PER_NAME = (20, HOUR_S)
TRIES_PER_ADDRESS = (30, QUARTER_S)
# Names and addresses are whatever a stranger sends, so each of the three counts holds at most
# this many of them: about 10,000 in all.
MAX_TRY_KEYS = 3333
# How many of the addresses a person last signed in from are remembered (see signin_begin).
KNOWN_ADDRESSES = 5

OWN_FILES = ('accounts', 'sessions', 'tokens', 'invites', 'projects')
# What each file's entries hold: (text fields, times). Anything else in an entry is not kept.
SHAPES = {
    'accounts': (('password',), ('created',)),
    'sessions': (('name',), ('started', 'used')),
    'tokens': (('id', 'name', 'label'), ('created', 'last_used', 'expires')),
    'invites': (('project', 'by'), ('made', 'expires')),
}
MAY_BE_EMPTY = ('last_used',)  # a token nobody has used yet
MOMENT = '%Y-%m-%dT%H:%M:%SZ'


def moment(seconds: float) -> str:
    """Clock seconds as the text shown to people and written to the files: 2026-12-01T09:30:00Z."""
    return datetime.fromtimestamp(seconds, UTC).strftime(MOMENT)


def seconds_of(text: str) -> int:
    return int(datetime.strptime(text, MOMENT).replace(tzinfo=UTC).timestamp())


def digest(value: str) -> str:
    """What is kept in place of a session value, token or code. Half a character pair, which JSON
    can spell and UTF-8 cannot, is hashed as it stands: such a value is simply wrong, not a crash."""
    return hashlib.sha256(value.encode('utf-8', 'surrogatepass')).hexdigest()


def find(kept: dict[str, dict], value) -> str | None:
    """The key under which a presented session value, token or code is kept, or None."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_SECRET_CHARS:
        return None
    given = digest(value)
    # Compared with every one on file, not looked up, so the time taken says nothing about a near miss.
    match = [key for key in kept if same_secret(given, key)]
    return match[0] if match else None


def no(error: str) -> dict:
    return {'ok': False, 'error': error}


# ------------------------------------------------------------- the files


def load(path: Path):
    """What a state file holds, or None if there is no such file. A file that is there and is not
    JSON raises: the caller would otherwise start empty and write over it."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (ValueError, RecursionError):  # not UTF-8 is a ValueError too
        pass
    # Raised out here, not in the handler: json's own error carries the whole file with it.
    raise ValueError(f'{path.name} is there but is not JSON. Mend it or move it away; the hub will not write over it.')


def store(path: Path, data) -> None:
    """Write the whole file beside the old one, then swap, so a crash never leaves half a file.
    It is the owner's alone from the moment it exists, and on the disk before it takes the old one's place."""
    fresh = path.with_name(path.name + '.tmp')
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as out:
        os.chmod(fresh, 0o600)  # one left behind by a crash keeps the mode it had
        out.write(json.dumps(data, indent=2) + '\n')
        out.flush()
        os.fsync(out.fileno())
    os.replace(fresh, path)


def read(path: Path, what: str) -> dict[str, dict]:
    """One of this module's files as {key: entry}, with its times as clock seconds. An entry of the
    wrong shape raises, for the same reason as a file that is not JSON."""
    data = load(path)
    if data is None:
        return {}
    texts, times = SHAPES[what]
    entries: dict[str, dict] = {}
    try:
        for key, kept in data.items():
            entry = {name: kept[name] for name in texts}
            if not all(isinstance(value, str) for value in entry.values()):
                raise TypeError
            for name in times:
                empty = name in MAY_BE_EMPTY and kept.get(name) is None
                entry[name] = None if empty else seconds_of(kept[name])
            if what == 'accounts':
                # The addresses this person last signed in from. Older files have none.
                known = kept.get('known', [])
                if not isinstance(known, list) or not all(isinstance(a, str) and len(a) <= MAX_ADDRESS_CHARS for a in known):
                    raise TypeError
                entry['known'] = known[:KNOWN_ADDRESSES]
                entry['login'] = kept.get('login', '')  # their Tailscale login, for an account made that way
                if not isinstance(entry['login'], str):
                    raise TypeError
            if what == 'tokens':
                entry['manage'] = kept.get('manage', False)  # older files do not say, and those tokens may not
                if not isinstance(entry['manage'], bool):
                    raise TypeError
            if what == 'invites':
                # Older files have neither. The id made up here is the same at every start, and
                # is not a piece of the code's hash.
                entry['id'], entry['for'] = kept.get('id', digest(key)[:8]), kept.get('for', '')
                if not isinstance(entry['id'], str) or not isinstance(entry['for'], str):
                    raise TypeError
            entries[key] = entry
        return entries
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        pass
    raise ValueError(f'{path.name} is JSON but not what the hub writes there. Mend it or move it away.')


def read_projects(path: Path) -> dict[str, dict]:
    """The projects file, checked the same way: id -> {'manager': name, 'members': [names]}."""
    data = load(path)
    if data is None:
        return {}
    good = isinstance(data, dict) and all(
        isinstance(info, dict) and isinstance(info.get('manager'), str) and isinstance(info.get('members'), list)
        and all(isinstance(member, str) for member in info['members'])
        for info in data.values()
    )
    if not good:
        raise ValueError(f'{path.name} is JSON but not what the hub writes there. Mend it or move it away.')
    return {project: {'manager': info['manager'], 'members': info['members']} for project, info in data.items()}


# ----------------------------------------------------------- passwords


def password_problem(password, name) -> str | None:
    """None if the password will do, else one sentence saying what to change. Length is what makes
    a password hard to guess, so that is most of the rule; the rest only turns away the few long
    passwords that are still easy."""
    if not isinstance(password, str):
        return 'A password has to be text.'
    if len(password) < MIN_PASSWORD_CHARS:
        return f'Use at least {MIN_PASSWORD_CHARS} characters.'
    if len(password) > MAX_PASSWORD_CHARS:
        return f'Use at most {MAX_PASSWORD_CHARS} characters.'
    lowered = password.casefold()
    if isinstance(name, str) and name and name.casefold() in lowered:
        return 'Leave your name out of the password.'
    if len(set(password)) < MIN_DIFFERENT_CHARS:
        return f'Use at least {MIN_DIFFERENT_CHARS} different characters.'
    if lowered in COMMON_PASSWORDS:
        return 'That is one of the most common passwords, so choose another.'
    return None


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int, size: int) -> bytes:
    # The same letter can arrive as one character or as two (é, typed on a Mac or on a phone).
    # Made one way here, so the same password typed on another machine is still the same password.
    typed = unicodedata.normalize('NFKC', password).encode('utf-8', 'surrogatepass')
    # scrypt refuses to start above `maxmem`, and its own default is just under what n=2**15 needs.
    return hashlib.scrypt(typed, salt=salt, n=n, r=r, p=p, maxmem=132 * r * (n + p + 2), dklen=size)


def hash_password(password: str, *, n: int = SCRYPT_N) -> str:
    """A password as it is kept: 'scrypt$<n>$<r>$<p>$<salt>$<key>'. Slow on purpose, so that
    someone who gets hold of accounts.json still has to pay for every guess. Touches nothing
    shared, so it can run on another thread. `n` is there for tests, which use a small one.

    Raises ValueError for something that could never be verified (not text, too long, an `n`
    that verify_password would refuse). The message never holds the password."""
    if not isinstance(password, str) or len(password) > MAX_PASSWORD_CHARS:
        raise ValueError(f'a password is text of at most {MAX_PASSWORD_CHARS} characters')
    if type(n) is not int or n not in SANE_N:
        raise ValueError('n must be a power of two from 2**10 to 2**17')
    salt = secrets.token_bytes(SALT_BYTES)
    key = _scrypt(password, salt, n, SCRYPT_R, SCRYPT_P, KEY_BYTES)
    written = (base64.b64encode(part).decode() for part in (salt, key))
    return '$'.join(['scrypt', str(n), str(SCRYPT_R), str(SCRYPT_P), *written])


def unpack(stored) -> tuple[int, int, int, bytes, bytes] | None:
    """(n, r, p, salt, key) from a hash string, or None if it is not one this module would work
    through. The numbers come from a file, and they decide how long a check takes and how much
    memory it needs: outside a sane range they are refused, so a damaged file cannot stall the hub."""
    if not isinstance(stored, str) or len(stored) > MAX_STORED_CHARS:
        return None
    parts = stored.split('$')
    if len(parts) != 6 or parts[0] != 'scrypt':
        return None
    if not all(part.isascii() and part.isdigit() and len(part) <= 6 for part in parts[1:4]):
        return None
    n, r, p = (int(part) for part in parts[1:4])
    if n not in SANE_N or r != SCRYPT_R or p not in SANE_P:
        return None
    try:
        salt, key = (base64.b64decode(part, validate=True) for part in parts[4:])
    except ValueError:
        return None
    if not 8 <= len(salt) <= 64 or len(key) != KEY_BYTES:
        return None
    return n, r, p, salt, key


def verify_password(stored: str, password: str) -> bool:
    """True if this is the password the hash was made from. As slow as hash_password, and safe on
    another thread for the same reason. False, never an exception, for anything else at all."""
    parts = unpack(stored)
    if parts is None or not isinstance(password, str) or len(password) > MAX_PASSWORD_CHARS:
        return False
    n, r, p, salt, key = parts
    try:
        made = _scrypt(password, salt, n, r, p, len(key))
    except Exception:  # noqa: BLE001  no memory, or an OpenSSL that refuses: either way the answer is no
        return False
    return hmac.compare_digest(made, key)


_dummy: str | None = None
_dummy_lock = threading.Lock()


def dummy_hash() -> str:
    """The hash that a name with no account is checked against, so that "no such name" takes as
    long as "wrong password". Of a random password nobody knows, so it never verifies. Made on
    first use, once for the process, and that first call is as slow as any hash_password."""
    global _dummy
    with _dummy_lock:
        if _dummy is None:
            _dummy = hash_password(secrets.token_urlsafe(32))
        return _dummy


def clean_label(label) -> str:
    """A token's label, or who an invite is for, made fit to keep and show: one line of visible
    characters, at most 60."""
    if not isinstance(label, str):
        return ''
    # A line break or tab becomes a space, so words do not run together; what cannot be seen at all goes.
    raw = label[:MAX_RAW_LABEL_CHARS]
    seen = ''.join(' ' if ch.isspace() else ch for ch in raw if ch.isspace() or ch.isprintable())
    return ' '.join(seen.split())[:MAX_LABEL_CHARS].strip()


# ----------------------------------------------------------- wrong tries


class Tries:
    """At most `limit` wrong tries in any `window_s` seconds, for each key. In memory, and by
    the clock it is given (live.Budget is the same idea on a clock that tests cannot move)."""

    def __init__(self, limit: int, window_s: float, clock: Callable[[], float], max_keys: int = MAX_TRY_KEYS) -> None:
        self.limit, self.window_s, self.max_keys = limit, window_s, max_keys
        self._clock = clock
        self._when: dict[object, deque[float]] = {}  # key -> when, oldest first

    def wait(self, key) -> float:
        """Seconds until one more try would fit for this key; 0 if it fits now. Counts nothing."""
        recent = self._recent(key)
        if len(recent) < self.limit:
            return 0.0
        if self.limit <= 0:
            return float(self.window_s)  # a limit of nothing: waiting will not make it fit
        return max(recent[len(recent) - self.limit] + self.window_s - self._clock(), 0.001)

    def add(self, key) -> None:
        if key not in self._when and len(self._when) >= self.max_keys:
            self._make_room()
        self._when[key] = self._recent(key)
        self._when[key].append(self._clock())

    def _recent(self, key) -> deque[float]:
        """This key's tries still inside the window, oldest first. Looking does not make a key."""
        times = self._when.get(key)
        if times is None:
            return deque()
        while times and times[0] <= self._clock() - self.window_s:
            times.popleft()
        return times

    def _make_room(self) -> None:
        """Keys are what strangers typed, so they must not pile up. First the ones with nothing
        recent go. If it is still full, the tenth that has been quiet longest goes: that forgets
        some counts early, which is better than refusing everybody or growing without end. A
        tenth at a time, so that a flood of new keys pays for this once in a few hundred tries."""
        for key in list(self._when):
            if not self._recent(key):
                del self._when[key]
        if len(self._when) >= self.max_keys:
            quietest = sorted(self._when, key=lambda key: self._when[key][-1])
            for key in quietest[: max(1, self.max_keys // 10)]:
                del self._when[key]


# ------------------------------------------------------------- the store


def locked(method):
    """One caller at a time. The hub's event loop needs no lock, but a route written as a plain
    function runs on a worker thread, and two of those must not change the store at once."""
    @functools.wraps(method)
    def one_at_a_time(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return one_at_a_time


class Accounts:
    """Accounts, invites, sessions and personal tokens, and the changes to projects that go with them.

    `projects` and `people` are the hub's own objects, shared with the rest of it: they are only
    ever changed in place. A name in `people` that has no account is a demo member (members.json):
    its name cannot be taken, and it may hold sessions and tokens, but it has no password here.
    """

    def __init__(
        self, state_dir: Path, projects: dict, people: set, reserved: Iterable[str] = (),
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._projects, self._people, self._clock = projects, people, clock
        # Nobody may be called what one of this module's files is called, nor may a project.
        given = [reserved] if isinstance(reserved, str) else reserved
        self._reserved = {name for name in given if isinstance(name, str)} | set(OWN_FILES)
        self._lock = threading.RLock()

        folder = Path(state_dir)
        folder.mkdir(parents=True, exist_ok=True)
        self._files = {stem: folder / f'{stem}.json' for stem in OWN_FILES}
        self._accounts = read(self._files['accounts'], 'accounts')  # name -> {password, created}
        self._sessions = read(self._files['sessions'], 'sessions')  # sha256(value) -> {name, started, used}
        self._tokens = read(self._files['tokens'], 'tokens')  # sha256(token) -> {id, name, label, manage, created, ...}
        self._invites = read(self._files['invites'], 'invites')  # sha256(code) -> {id, project, by, for, made, expires}
        # Once projects.json exists it is the truth about the projects in it: what the hub was
        # started with (the demo file) is from before anyone was invited or removed.
        projects.update(read_projects(self._files['projects']))
        people.update(self._accounts)
        for entry in (*self._sessions.values(), *self._tokens.values()):
            entry['noted'] = self._now()  # when its "last used" was last in step with the file

        self.setup_code: str | None = None if self._accounts else secrets.token_urlsafe(24)
        self._tries = [
            Tries(*TRIES_PER_NAME_AND_ADDRESS, clock), Tries(*TRIES_PER_NAME, clock), Tries(*TRIES_PER_ADDRESS, clock),
        ]

    # ------------------------------------------------------------ plumbing

    def _now(self) -> int:
        return int(self._clock())

    def _save(self, what: str) -> None:
        if what == 'projects':
            store(self._files[what], self._projects)
            return
        entries = {
            'accounts': self._accounts, 'sessions': self._sessions, 'tokens': self._tokens, 'invites': self._invites,
        }[what]
        texts, times = SHAPES[what]
        store(self._files[what], {
            key: {
                **{name: entry[name] for name in texts},
                **{name: None if entry[name] is None else moment(entry[name]) for name in times},
                **({'known': entry.get('known', [])} if what == 'accounts' else {}),
                **({'login': entry['login']} if entry.get('login') else {}),
                **({'manage': entry['manage']} if what == 'tokens' else {}),
                **({'id': entry['id'], 'for': entry['for']} if what == 'invites' else {}),
            }
            for key, entry in entries.items()
        })
        for entry in entries.values():
            entry['noted'] = self._now()  # its "last used" is in the file as of now

    def _known(self, name) -> bool:
        """On the hub at all: an account or a demo member."""
        return isinstance(name, str) and name in self._people

    def _free(self, name) -> bool:
        """Could be a new person's name or a new project's id, as far as its shape goes."""
        return (
            isinstance(name, str) and len(name) <= MAX_NAME_CHARS
            and NAME.fullmatch(name) is not None and name not in self._reserved
        )

    def _manager(self, project) -> str | None:
        info = self._projects.get(project) if isinstance(project, str) else None
        return info.get('manager') if isinstance(info, dict) else None

    def _on(self, name: str, project: str) -> bool:
        info = self._projects[project]
        return name == info['manager'] or name in info['members']

    # ----------------------------------------------- codes: setup and invites

    def _spot(self, code) -> tuple[str | None, dict] | None:
        """(where a code is kept, what it is for), or None if it would not work now. The setup
        code is kept nowhere, so its place is None."""
        if not isinstance(code, str) or not 0 < len(code) <= MAX_SECRET_CHARS:
            return None
        if self.setup_code is not None and same_secret(code, self.setup_code):
            return None, {'kind': 'setup', 'project': None, 'by': None}
        key = find(self._invites, code)
        invite = self._invites.get(key)
        if invite is None or self._now() >= invite['expires']:
            return None
        # Whoever made it must still be the project's manager: a code is that person's say-so.
        if self._manager(invite['project']) != invite['by']:
            return None
        return key, {'kind': 'project', 'project': invite['project'], 'by': invite['by'], 'for': invite['for']}

    def has(self, name) -> bool:
        """True for an account. A demo member is on the hub but has no account."""
        return isinstance(name, str) and name in self._accounts

    @locked
    def look(self, code) -> dict | None:
        """What a code is for, without using it up. None for unknown, used and expired alike. `for`, on an
        invite, is the lead's own note of who it is meant for: not for the person holding the code."""
        spot = self._spot(code)
        return None if spot is None else spot[1]

    @locked
    def invite(self, by, project, whom='') -> dict | None:
        """A new code that lets one person join `project`. Only its manager can make one. `whom` is
        a note of who it is meant for, so the manager can tell their open invites apart: whoever
        holds the code can use it. The code is in what this returns and nowhere else."""
        if not isinstance(by, str) or self._manager(project) != by:
            return None
        now = self._now()
        # Tidy first: the ones past their time, and this project's from a manager before this one.
        self._invites = {
            key: kept for key, kept in self._invites.items()
            if now < kept['expires'] and not (kept['project'] == project and kept['by'] != by)
        }
        open_ones = [key for key, kept in self._invites.items() if kept['project'] == project]
        for key in open_ones[: max(0, len(open_ones) + 1 - MAX_INVITES_PER_PROJECT)]:
            del self._invites[key]  # kept oldest first, so the oldest go
        taken = {kept['id'] for kept in self._invites.values()}
        while (invite_id := secrets.token_hex(4)) in taken:
            pass
        code = INVITE_PREFIX + secrets.token_urlsafe(24)
        entry = {
            'id': invite_id, 'project': project, 'by': by, 'for': clean_label(whom),
            'made': now, 'expires': now + INVITE_TTL_S,
        }
        self._invites[digest(code)] = entry
        self._save('invites')
        return {'code': code, 'id': invite_id, 'for': entry['for'], 'expires': moment(entry['expires'])}

    def _open_invites(self, by, project) -> dict[str, dict] | None:
        """The project's invites that would work now, oldest first, or None unless `by` manages it."""
        if not isinstance(by, str) or self._manager(project) != by:
            return None
        now = self._now()
        return {
            key: kept for key, kept in self._invites.items()
            if kept['project'] == project and kept['by'] == by and now < kept['expires']
        }

    @locked
    def open_invites(self, by, project) -> list[dict] | None:
        """What a project's manager sees of its unused invites, newest first. Never a code or its hash."""
        mine = self._open_invites(by, project)
        if mine is None:
            return None
        return [
            {'id': kept['id'], 'for': kept['for'], 'made': moment(kept['made']), 'expires': moment(kept['expires'])}
            for kept in sorted(reversed(mine.values()), key=lambda kept: kept['made'], reverse=True)
        ]

    @locked
    def cancel_invite(self, by, project, invite_id) -> bool:
        """The manager takes back an unused invite: its code stops working. False for any id that is
        not one of this project's open invites."""
        if not isinstance(invite_id, str):
            return False
        gone = [key for key, kept in (self._open_invites(by, project) or {}).items() if kept['id'] == invite_id]
        for key in gone:
            del self._invites[key]
        if gone:
            self._save('invites')
        return bool(gone)

    @locked
    def join(self, code, name, password_hash) -> dict:
        """Make an account with a setup or project code. The code is used up only if it worked,
        so a taken name or a typo does not cost the newcomer their invitation."""
        spot = self._spot(code)
        if problem := self._newcomer_problem(spot, name):
            return no(problem)
        # Not one of the documented answers, and never seen through hub.py, which passes what
        # hash_password returned. It is here so that nothing unverifiable is ever written down.
        if unpack(password_hash) is None:
            return no('password')
        return self._let_in(spot, name, password_hash)

    @locked
    def arrive(self, code, name) -> dict:
        """Make an account with a project code and no password, for someone who joins by running a
        command: what they hold afterwards is their agent's key. No password opens such an account
        (see signin_begin). The setup code does not work here: it lets in the hub's first person,
        who needs a password to come back with."""
        spot = self._spot(code)
        if spot is not None and spot[0] is None:
            spot = None
        if problem := self._newcomer_problem(spot, name):
            return no(problem)
        return self._let_in(spot, name, '')

    def _newcomer_problem(self, spot, name) -> str | None:
        """Why this code (as _spot found it) and name do not make an account, or None if they do."""
        if spot is None:
            return 'code'
        if not self._free(name):
            return 'name'
        # Someone on the hub, or a name a project still lists: a newcomer who took a listed name
        # would step into that place on the project, the manager's included.
        if name in self._people or any(self._on(name, project) for project in self._projects):
            return 'taken'
        return None

    def _let_in(self, spot: tuple[str | None, dict], name: str, password_hash: str) -> dict:
        """The account itself, on the code's project, and the code used up."""
        key, what = spot
        # Nothing kept under this name can pass to a new person: if the name was on the hub
        # before and was taken off it, its old sessions and tokens may still be on file.
        self._forget(name)
        self._accounts[name] = {'password': password_hash, 'created': self._now()}
        self._people.add(name)
        self._save('accounts')
        project = what['project']
        if project is not None:
            if not self._on(name, project):
                self._projects[project]['members'].append(name)
                self._save('projects')
            del self._invites[key]
            self._save('invites')
        self.setup_code = None  # there is an account now, whichever kind of code made it
        return {'ok': True, 'name': name, 'project': project}

    @locked
    def by_login(self, login: str, shown: str) -> str:
        """The name on the hub of the person with this Tailscale login, made on their first visit from
        the first word of the name Tailscale has for them. The login is what an account hangs on: the
        shown name can be changed by its owner, so it is read once and never again."""
        login = login.lower()
        for name, account in self._accounts.items():
            if account.get('login') == login:
                return name
        words = [*shown.split()[:1], login.partition('@')[0]]
        plain = (re.sub(r'[^a-z0-9_.-]', '', unicodedata.normalize('NFKD', w).lower()).strip('_.-')[:24] for w in words)
        stem = next((w for w in plain if len(w) >= 2), 'member')
        name, n = stem, 1
        # Never a name someone has, nor one a project still lists: see join.
        while not self._free(name) or name in self._people or any(self._on(name, project) for project in self._projects):
            n += 1
            name = f'{stem}{n}'
        self._forget(name)
        self._accounts[name] = {'password': '', 'created': self._now(), 'login': login}
        self._people.add(name)
        self._save('accounts')
        self.setup_code = None
        return name

    @locked
    def accept(self, code, name) -> dict:
        """Someone already on the hub uses a project code to join one more project."""
        spot = self._spot(code)
        if spot is None or spot[0] is None or not self._known(name):
            return no('code')
        key, what = spot
        project = what['project']
        if not self._on(name, project):
            self._projects[project]['members'].append(name)
            self._save('projects')
        del self._invites[key]  # used up even if they were on it already: a code works once
        self._save('invites')
        return {'ok': True, 'name': name, 'project': project}

    # ------------------------------------------------------------- projects

    @locked
    def create_project(self, by, project) -> dict:
        """Anyone on the hub may start a project, and manages it."""
        if not self._known(by):
            return no('limit')  # nobody the hub knows: none of the three answers fits, and hub.py never asks this
        if not self._free(project):
            return no('name')
        if project in self._projects:
            return no('taken')
        if sum(info.get('manager') == by for info in self._projects.values()) >= MAX_PROJECTS_MANAGED:
            return no('limit')
        self._projects[project] = {'manager': by, 'members': []}
        self._save('projects')
        return {'ok': True, 'id': project}

    @locked
    def remove_member(self, by, project, name) -> bool:
        """The manager takes a member off a project, which also ends its open invites. A manager cannot remove themselves:
        the project would be left with nobody who can invite or remove."""
        if not isinstance(by, str) or not isinstance(name, str) or self._manager(project) != by or name == by:
            return False
        members = self._projects[project]['members']
        if name not in members:
            return False
        members[:] = [member for member in members if member != name]  # in place: the list is shared too
        self._save('projects')
        # Every open invite to this project ends too: one of them may have been sent to this person, who
        # could come back with it. Who an invite is for is only a note, so it cannot be told which.
        open_ones = [key for key, kept in self._invites.items() if kept['project'] == project]
        for key in open_ones:
            del self._invites[key]
        if open_ones:
            self._save('invites')
        return True

    # -------------------------------------------------------------- sign-in

    def _try_keys(self, name, address) -> tuple[tuple[str, str], str, str]:
        """What a try is counted under, one key for each of the three counts. Anything that
        could not be a name, or an address, shares the one key ''."""
        who = name if isinstance(name, str) and len(name) <= MAX_NAME_CHARS else ''
        where = address if isinstance(address, str) and len(address) <= MAX_ADDRESS_CHARS else ''
        return (who, where), who, where

    def signin_begin(self, name, address, trusted: bool = False) -> dict:
        """{'wait': seconds} if this try has to wait, else {'stored': the hash to check the
        password against, 'known': whether this address is one the person signed in from
        before}. For a name with no account 'stored' is a made-up hash, so the slow check runs
        all the same. The caller then runs verify_password and calls signin_end.

        From a known address (or with `trusted`, which hub.py passes when the caller already
        holds that person's session and is changing the password) only the count for this name
        from this address applies. The count for the name alone is there to stop guessing from
        many addresses; applied to the person's own address it would let a stranger who sends
        20 wrong tries an hour keep them out of their own account.

        Nothing is counted here: a try that began and was never ended (the hub was busy, or
        it was a password change that went through) is not a wrong try. The caller lets the
        tries at one name through one at a time, so each is counted before the next begins."""
        dummy = dummy_hash()  # before the lock: the first call takes as long as a password check
        with self._lock:
            has = self.has(name)
            known = has and (trusted is True or address in self._accounts[name].get('known', []))
            counted = list(zip(self._tries, self._try_keys(name, address)))
            wait = max(tries.wait(key) for tries, key in (counted[:1] if known else counted))
            if wait:
                return {'wait': max(1, math.ceil(wait))}
            # An account made through Tailscale has no password, so no password opens it.
            return {'stored': (self._accounts[name]['password'] if has else '') or dummy, 'known': known}

    @locked
    def remember_address(self, name, address) -> None:
        """Note an address this person has just proved themselves from (a right password, or
        the invite they joined with), newest first. See signin_begin for what it is for."""
        if not self.has(name) or not isinstance(address, str) or not 0 < len(address) <= MAX_ADDRESS_CHARS:
            return
        before = self._accounts[name].get('known', [])
        known = [address, *(a for a in before if a != address)][:KNOWN_ADDRESSES]
        if known != before:
            self._accounts[name]['known'] = known
            self._save('accounts')

    @locked
    def signin_end(self, name, address, ok: bool) -> str | None:
        """The end of a try: a new session value if the password was right and the name is an
        account. Anything else is one wrong try and gets None."""
        if ok is True and self.has(name):
            self.remember_address(name, address)
            return self.start_session(name)
        for tries, key in zip(self._tries, self._try_keys(name, address)):
            tries.add(key)
        return None

    # ------------------------------------------------------------- sessions

    def _session_lives(self, entry: dict, now: int) -> bool:
        return (
            entry['name'] in self._people
            and now < entry['started'] + SESSION_TTL_S and now < entry['used'] + SESSION_IDLE_S
        )

    def _forget(self, name: str) -> None:
        """Drop every session and token kept under a name."""
        for what, kept in (('sessions', self._sessions), ('tokens', self._tokens)):
            gone = [key for key, entry in kept.items() if entry['name'] == name]
            for key in gone:
                del kept[key]
            if gone:
                self._save(what)

    @locked
    def start_session(self, name) -> str | None:
        """A new session for anyone on the hub: an account after its password, or a demo member
        whom hub.py let in by its own means. None for anyone else."""
        if not self._known(name):
            return None
        now = self._now()
        self._sessions = {key: entry for key, entry in self._sessions.items() if self._session_lives(entry, now)}
        mine = [key for key, entry in self._sessions.items() if entry['name'] == name]
        for key in mine[: max(0, len(mine) + 1 - MAX_SESSIONS_PER_PERSON)]:
            del self._sessions[key]  # kept oldest first, so the oldest go
        value = secrets.token_urlsafe(32)
        self._sessions[digest(value)] = {'name': name, 'started': now, 'used': now}
        self._save('sessions')
        return value

    @locked
    def session(self, value) -> str | None:
        """Whose session this is, or None. One that has ended is removed here, on being found."""
        key = find(self._sessions, value)
        if key is None:
            return None
        entry, now = self._sessions[key], self._now()
        if not self._session_lives(entry, now):
            del self._sessions[key]
            self._save('sessions')
            return None
        entry['used'] = now
        if now - entry['noted'] >= NOTE_EVERY_S:
            self._save('sessions')
        return entry['name']

    @locked
    def end_session(self, value) -> None:
        key = find(self._sessions, value)
        if key is not None:
            del self._sessions[key]
            self._save('sessions')

    @locked
    def end_sessions(self, name, keep: str | None = None) -> None:
        """End all of a person's sessions, except the one whose value is `keep`: "sign out
        everywhere else" from the browser that asked."""
        if not isinstance(name, str):
            return
        kept = find(self._sessions, keep)
        gone = [key for key, entry in self._sessions.items() if entry['name'] == name and key != kept]
        for key in gone:
            del self._sessions[key]
        if gone:
            self._save('sessions')

    @locked
    def set_password(self, name, password_hash, keep: str | None = None) -> bool:
        """A new password for an account. Every other session of theirs ends: if the old
        password had leaked, whoever used it is signed out. Their tokens are left alone."""
        if not self.has(name) or unpack(password_hash) is None:
            return False
        self._accounts[name]['password'] = password_hash
        self._save('accounts')
        self.end_sessions(name, keep)
        return True

    # --------------------------------------------------------------- tokens

    def _live_tokens(self, now: int) -> dict[str, dict]:
        return {key: entry for key, entry in self._tokens.items() if now < entry['expires']}

    @locked
    def new_token(self, name, label, manage=False) -> dict | None:
        """A personal token for a tool. The token itself is in what this returns and nowhere
        else: only its hash is kept, so it cannot be shown a second time. With `manage` the tool
        may also start projects and invite people as this person; anything but True is no."""
        if not self._known(name):
            return None
        now = self._now()
        self._tokens = self._live_tokens(now)
        if sum(entry['name'] == name for entry in self._tokens.values()) >= MAX_TOKENS_PER_PERSON:
            return None
        taken = {entry['id'] for entry in self._tokens.values()}
        while (token_id := secrets.token_hex(4)) in taken:
            pass
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        entry = {
            'id': token_id, 'name': name, 'label': clean_label(label), 'manage': manage is True,
            'created': now, 'last_used': None, 'expires': now + TOKEN_TTL_S,
        }
        self._tokens[digest(token)] = entry
        self._save('tokens')
        return {
            'id': token_id, 'token': token, 'label': entry['label'], 'manage': entry['manage'],
            'created': moment(now), 'expires': moment(entry['expires']),
        }

    @locked
    def tokens(self, name) -> list[dict]:
        """A person's tokens that still work, newest first. Never a token or its hash."""
        if not isinstance(name, str):
            return []
        mine = [entry for entry in self._live_tokens(self._now()).values() if entry['name'] == name]
        return [
            {
                'id': entry['id'], 'label': entry['label'], 'manage': entry['manage'],
                'created': moment(entry['created']),
                'last_used': None if entry['last_used'] is None else moment(entry['last_used']),
                'expires': moment(entry['expires']),
            }
            for entry in sorted(reversed(mine), key=lambda entry: entry['created'], reverse=True)
        ]

    @locked
    def drop_token(self, name, token_id) -> bool:
        """Remove one of a person's own tokens, by its id. False for an id that is not theirs."""
        if not isinstance(name, str) or not isinstance(token_id, str):
            return False
        gone = [key for key, entry in self._tokens.items() if entry['name'] == name and entry['id'] == token_id]
        for key in gone:
            del self._tokens[key]
        if gone:
            self._save('tokens')
        return bool(gone)

    @locked
    def token_info(self, token) -> dict | None:
        """{'name': whose token this is, 'manage': whether it may manage}, or None. One past its
        time, or of someone no longer on the hub, is removed here, on being found."""
        key = find(self._tokens, token)
        if key is None:
            return None
        entry, now = self._tokens[key], self._now()
        if now >= entry['expires'] or entry['name'] not in self._people:
            del self._tokens[key]
            self._save('tokens')
            return None
        entry['last_used'] = now
        if now - entry['noted'] >= NOTE_EVERY_S:
            self._save('tokens')
        return {'name': entry['name'], 'manage': entry['manage']}

    def token_owner(self, token) -> str | None:
        """Whose token this is, or None. See token_info."""
        info = self.token_info(token)
        return None if info is None else info['name']
