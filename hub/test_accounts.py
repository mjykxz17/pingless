"""Checks of the accounts store (accounts.py).

    uv run hub/test_accounts.py

No hub is started, no port is opened and nothing is sent anywhere: accounts.py
is a store, and this calls it directly. Every store here keeps its state in a
temporary folder that is removed afterwards, so the real hub/hub_state is never
touched. Time is a clock the test moves by hand, so "30 days later" takes no time.

Passwords are hashed with a small scrypt `n` to keep the run short. One group of
checks uses the real one, and the first sign-in for an unknown name makes the
store's made-up hash at the real one too; together those take about half a second.

One line per check; exits non-zero if any check fails.
"""

import base64
import contextlib
import hashlib
import io
import json
import logging
import re
import stat
import sys
import tempfile
import threading
import time
import traceback
import unicodedata

from pathlib import Path

import accounts as accounts_module

from accounts import NAME, Accounts, hash_password, password_problem, verify_password


HERE = Path(__file__).parent
REAL_STATE = HERE / 'hub_state'
FILES = ('accounts', 'sessions', 'tokens', 'invites', 'projects')
ISO = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
ACME, BILLING = 'acme-pilot', 'billing'
SMALL_N = 2**10
MINUTE, HOUR, DAY = 60, 60 * 60, 24 * 60 * 60
PASSWORD = 'tall lamp over seven rivers'
OTHER_PASSWORD = 'nine quiet boats at low tide'
# What a caller might send in place of text. None of it may raise, anywhere.
ODD = [None, 0, 1.5, True, [], {}, ['a'], ('a',), b'x', '', 'no such thing', 'x' * 1_000_000, '\ud800', object()]

passed = failed = 0


def check(name: str, ok: bool, detail: object = '') -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f'ok    {name}')
    else:
        failed += 1
        print(f'FAIL  {name}' + (f'\n      {detail}' if detail != '' else ''))


def fingerprint(folder: Path) -> dict:
    if not folder.is_dir():
        return {}
    return {
        path.name: (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(folder.iterdir()) if path.is_file()
    }


REAL_BEFORE = fingerprint(REAL_STATE)


class Clock:
    """Wall-clock seconds that only move when a check moves them."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def forward(self, seconds: float) -> None:
        self.now += seconds


def roster() -> tuple[dict, set]:
    """The demo roster: alex manages acme-pilot (ben, chloe); chloe manages billing (alex)."""
    projects = {
        ACME: {'manager': 'alex', 'members': ['ben', 'chloe']},
        BILLING: {'manager': 'chloe', 'members': ['alex']},
    }
    return projects, {'alex', 'ben', 'chloe'}


def fresh(folder, clock: Clock | None = None) -> tuple[Accounts, dict, set, Clock]:
    """A store over a folder, with the demo roster. Also returns the shared projects and people it was given."""
    projects, people = roster()
    clock = clock or Clock()
    return Accounts(Path(folder), projects, people, reserved=('pm',), clock=clock), projects, people, clock


def with_account(folder, name: str = 'dana', clock: Clock | None = None) -> tuple[Accounts, dict, set, Clock]:
    """The same, with one account already made through the setup code."""
    store, projects, people, clock = fresh(folder, clock)
    assert store.join(store.setup_code, name, HASH)['ok']
    return store, projects, people, clock


def kept(folder, what: str):
    return json.loads((Path(folder) / f'{what}.json').read_text())


def code_for(store: Accounts, by: str, project: str) -> str | None:
    """Just the code of a new invite, for the checks that are about codes."""
    made = store.invite(by, project)
    return made and made['code']


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def raised(call) -> BaseException | None:
    try:
        call()
    except Exception as error:  # noqa: BLE001  the check is what, if anything, was raised
        return error
    return None


def wrong_try(store: Accounts, name, address) -> dict:
    """One whole wrong try, as hub.py would make it. Returns what signin_begin said."""
    begun = store.signin_begin(name, address)
    if 'stored' in begun:
        store.signin_end(name, address, False)
    return begun


def right_try(store: Accounts, name, address) -> str | None:
    begun = store.signin_begin(name, address)
    return store.signin_end(name, address, True) if 'stored' in begun else None


HASH = hash_password(PASSWORD, n=SMALL_N)
OTHER_HASH = hash_password(OTHER_PASSWORD, n=SMALL_N)


# ------------------------------------------------------- names and passwords


def names_and_passwords() -> None:
    good = ['ab', 'a1', 'alex', '9lives', 'a.b', 'a_b-c', 'a' * 32]
    bad = ['a', '', 'A', 'Alex', '.ab', '-ab', '_ab', 'a b', 'a/b', 'a' * 33, 'ab\n', 'é1', 'ab$']
    check('name: 2 to 32 of a-z 0-9 _ . - starting with a letter or digit',
          all(NAME.fullmatch(name) for name in good) and not any(NAME.fullmatch(name) for name in bad))

    check('password: a long plain one will do', password_problem(PASSWORD, 'dana') is None)
    not_text = [None, 5, 1.5, True, [], {}, b'long enough bytes']
    check('password: not text is refused, without raising',
          all(isinstance(password_problem(odd, 'dana'), str) for odd in not_text))
    check('password: 11 characters is too short, 12 will do',
          isinstance(password_problem('k9!zq2@wx4#', 'dana'), str) and password_problem('k9!zq2@wx4#v', 'dana') is None)
    long_one = 'abcdefghij' * 20
    check('password: 200 characters will do, 201 is too long',
          password_problem(long_one, 'dana') is None and isinstance(password_problem(long_one + 'k', 'dana'), str))
    check('password: may not contain the name, in any case',
          isinstance(password_problem('my-DaNa-is-a-fine-word', 'dana'), str)
          and isinstance(password_problem('my-dana-is-a-fine-word', 'DANA'), str)
          and password_problem('my-dana-is-a-fine-word', 'chloe') is None)
    check('password: needs 5 different characters',
          isinstance(password_problem('abababababab', 'dana'), str)
          and isinstance(password_problem('abcdabcdabcd', 'dana'), str)
          and password_problem('abcdeabcdeab', 'dana') is None)
    common = [
        'password1234', 'PASSWORD1234', 'qwertyuiop123', '1q2w3e4r5t6y', 'correcthorsebatterystaple', 'Administrator',
    ]
    check('password: the most common long ones are refused, in any case',
          all(isinstance(password_problem(word, 'dana'), str) for word in common))
    listed = accounts_module.COMMON_PASSWORDS
    check('password: every entry in the common list is one the other rules would let through',
          all(len(word) >= 12 and word == word.casefold() and len(set(word)) >= 5 for word in listed),
          [word for word in listed if len(word) < 12 or len(set(word)) < 5])
    poor = ['short', 'x' * 500, 'dana-dana-dana-dana', 'aaaaaaaaaaaaaa', 'password1234']
    problems = [password_problem(word, 'dana') for word in poor]
    check('password: each problem is one plain sentence, and five different ones',
          all(isinstance(p, str) and p.endswith('.') and '\n' not in p and p.count('.') == 1 for p in problems)
          and len(set(problems)) == 5, problems)
    secret = 'zebra-crossing-9-times'
    said = [
        password_problem(secret[:11], 'dana'), password_problem(secret * 20, 'dana'), password_problem(secret, 'zebra'),
    ]
    check('password: a problem never repeats the password',
          all(isinstance(s, str) and 'zebra' not in s for s in said), said)
    check('password: a name that is not text, or is empty, does not get in the way',
          all(password_problem(PASSWORD, odd) is None for odd in [None, 5, [], '', object()]))
    huge = 'x' * 5_000_000
    started = time.perf_counter()
    for _ in range(200):
        password_problem(huge, 'dana')
        password_problem(PASSWORD, 'dana')
    check('password: the check is fast, also for a huge one', time.perf_counter() - started < 0.5)


def hashing() -> None:
    parts = HASH.split('$')
    check('hash: one printable string that carries its own numbers',
          parts[:4] == ['scrypt', '1024', '8', '3'] and len(parts) == 6 and HASH.isascii() and HASH.isprintable(), HASH)
    check('hash: 16 bytes of salt and a 32-byte key',
          len(base64.b64decode(parts[4])) == 16 and len(base64.b64decode(parts[5])) == 32)
    check('hash: the password is not in it', PASSWORD not in HASH)
    check('hash: the right password verifies, a wrong one does not',
          verify_password(HASH, PASSWORD) is True and verify_password(HASH, PASSWORD + 'x') is False
          and verify_password(HASH, OTHER_PASSWORD) is False)
    again = hash_password(PASSWORD, n=SMALL_N)
    check('hash: the same password hashed twice gives two different strings, and both verify',
          again != HASH and verify_password(again, PASSWORD))

    started = time.perf_counter()
    real = hash_password(PASSWORD)
    took = time.perf_counter() - started
    check('hash: with the real numbers it is scrypt n=32768 r=8 p=3', real.startswith('scrypt$32768$8$3$'), real[:20])
    check('hash: with the real numbers it takes a noticeable time (over 20 ms)', took > 0.02, f'{took:.3f}s')
    started = time.perf_counter()
    right, wrong = verify_password(real, PASSWORD), verify_password(real, OTHER_PASSWORD)
    took = time.perf_counter() - started
    check('hash: with the real numbers it verifies, and checking is slow too',
          right is True and wrong is False and took > 0.04, f'{right} {wrong} {took:.3f}s')

    salt, key = parts[4], parts[5]

    def made(n='1024', r='8', p='3', a=salt, b=key, kind='scrypt') -> str:
        return '$'.join([kind, n, r, p, a, b])

    check('hash: the string put back together from its parts still verifies', verify_password(made(), PASSWORD))
    damaged = {
        'not text': None, 'a number': 5, 'a list': [HASH], 'bytes': HASH.encode(), 'empty': '',
        'only the word': 'scrypt$',
        'another scheme': made(kind='bcrypt'), 'a part missing': '$'.join(parts[:5]), 'a part too many': HASH + '$x',
        'n too small': made(n='512'), 'n too large': made(n=str(2**18)), 'n enormous': made(n=str(2**40)),
        'n not a power of two': made(n='1000'), 'n zero': made(n='0'), 'n negative': made(n='-1024'),
        'n not a number': made(n='lots'), 'n in other digits': made(n='١٠٢٤'), 'n with a space': made(n=' 1024'),
        'r not 8': made(r='16'), 'r huge': made(r='99999'), 'p zero': made(p='0'), 'p five': made(p='5'),
        'salt not base64': made(a='!!!!'), 'key not base64': made(b='not base64 at all'), 'salt empty': made(a=''),
        'key too short': made(b=base64.b64encode(b'k' * 16).decode()),
        'key too long': made(b=base64.b64encode(b'k' * 64).decode()),
        'very long': HASH + 'A' * 1_000_000, 'half a character': made(a='\ud800'),
    }
    started = time.perf_counter()
    answers = {why: raised(lambda bad=bad: verify_password(bad, PASSWORD)) or verify_password(bad, PASSWORD)
               for why, bad in damaged.items()}
    took = time.perf_counter() - started
    check('hash: a damaged or out-of-range string is False, never an exception',
          all(answer is False for answer in answers.values()), {why: a for why, a in answers.items() if a is not False})
    check('hash: ...and is refused at once, without doing the slow work', took < 0.2, f'{took:.3f}s')
    answers = [raised(lambda odd=odd: verify_password(HASH, odd)) or verify_password(HASH, odd) for odd in ODD]
    check('hash: a password that is not text, or far too long, is False, never an exception',
          all(answer is False for answer in answers), answers)
    answers = [raised(lambda a=a, b=b: verify_password(a, b)) or verify_password(a, b) for a in ODD for b in ODD]
    check('hash: something odd in both places is False as well', all(answer is False for answer in answers))

    check('made-up hash: it is not made until someone tries to sign in', accounts_module._dummy is None)
    started = time.perf_counter()
    dummy = accounts_module.dummy_hash()
    took = time.perf_counter() - started
    check('made-up hash: it is made with the real numbers, so checking against it takes as long as for an account',
          dummy.startswith('scrypt$32768$8$3$') and took > 0.02, (dummy[:20], f'{took:.3f}s'))
    started = time.perf_counter()
    check('made-up hash: it is made once',
          accounts_module.dummy_hash() == dummy and time.perf_counter() - started < 0.01)

    accented = 'café au lait every day'
    check('hash: one letter typed as one character or as two is the same password',
          verify_password(hash_password(accented, n=SMALL_N), unicodedata.normalize('NFD', accented))
          and unicodedata.normalize('NFD', accented) != accented)
    halves = 'half a pair \ud83d is fine'
    check('hash: half a character pair hashes and verifies instead of crashing',
          verify_password(hash_password(halves, n=SMALL_N), halves) and not verify_password(HASH, halves))

    errors = [raised(lambda: hash_password('s3cret-' * 40, n=SMALL_N)), raised(lambda: hash_password(12345678901234)),
              raised(lambda: hash_password(None)), raised(lambda: hash_password(PASSWORD, n=2**9)),
              raised(lambda: hash_password(PASSWORD, n=1000)), raised(lambda: hash_password(PASSWORD, n=2**18))]
    check('hash: what could never be verified is refused with a ValueError',
          all(type(e) is ValueError for e in errors), errors)
    check('hash: ...whose message does not hold the password',
          not any(word in str(e) for e in errors for word in ('s3cret', '12345678901234', PASSWORD)),
          [str(e) for e in errors])

    results: list[str] = []
    workers = [threading.Thread(target=lambda: results.append(hash_password(PASSWORD, n=SMALL_N))) for _ in range(8)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    check('hash: eight threads hashing at once each get their own good hash',
          len(set(results)) == 8 and all(verify_password(result, PASSWORD) for result in results))


# ---------------------------------------------------- the first account


def setup() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, _ = fresh(folder)
        code = store.setup_code
        check('setup: with no accounts there is a standing setup code', isinstance(code, str) and len(code) == 32, code)
        check('setup: it is kept in memory only: nothing is written yet', not any(Path(folder).iterdir()))
        other, *_ = fresh(folder)
        check('setup: every start makes a new one', other.setup_code != code and isinstance(other.setup_code, str))
        check('setup: demo members are on the hub but are not accounts',
              not store.has('alex') and not store.has('ben') and people == {'alex', 'ben', 'chloe'})
        check('setup: look says what the code is for',
              store.look(code) == {'kind': 'setup', 'project': None, 'by': None})
        check('setup: look at a code nobody made says nothing',
              store.look('nope') is None and store.look(code + 'x') is None and store.look(code[:-1]) is None)

        check('join: a wrong code comes first, before a bad name or a taken one',
              store.join('wrong', 'A', HASH) == {'ok': False, 'error': 'code'}
              and store.join('wrong', 'ben', HASH) == {'ok': False, 'error': 'code'}
              and store.join('wrong', 'dana', HASH) == {'ok': False, 'error': 'code'})
        bad_names = ['A', 'Dana', 'd', '', 'da na', '.dana', 'd' * 33, 'dana\n', 'dané']
        check('join: a name of the wrong shape is refused',
              all(store.join(code, name, HASH) == {'ok': False, 'error': 'name'} for name in bad_names))
        reserved = ['pm', 'accounts', 'sessions', 'tokens', 'invites', 'projects']
        check('join: a reserved name is refused, this module\'s own file names among them',
              all(store.join(code, name, HASH) == {'ok': False, 'error': 'name'} for name in reserved),
              [store.join(code, name, HASH) for name in reserved])
        check('join: a demo member\'s name is taken',
              all(store.join(code, name, HASH) == {'ok': False, 'error': 'taken'} for name in sorted(people)))
        check('join: something that is not a password hash is refused',
              all(store.join(code, 'dana', odd)['ok'] is False for odd in [*ODD, PASSWORD, 'scrypt$1$8$3$AAAA$AAAA']))
        check('join: none of those refusals used the code up, or made anything',
              store.setup_code == code and store.look(code) is not None and not store.has('dana')
              and people == {'alex', 'ben', 'chloe'} and not any(Path(folder).iterdir()))

        joined = store.join(code, 'dana', HASH)
        check('join: the setup code makes the first account, on no project',
              joined == {'ok': True, 'name': 'dana', 'project': None}, joined)
        check('join: the name is an account now and is on the hub', store.has('dana') and 'dana' in people)
        check('join: the projects were left as they were',
              projects == roster()[0] and not (Path(folder) / 'projects.json').exists())
        check('setup: the code is gone as soon as there is an account',
              store.setup_code is None and store.look(code) is None
              and store.join(code, 'erin', HASH) == {'ok': False, 'error': 'code'} and not store.has('erin'))
        on_file = kept(folder, 'accounts')
        check('join: accounts.json holds the name, the hash, when, and the addresses signed in from (none yet)',
              list(on_file) == ['dana'] and set(on_file['dana']) == {'password', 'created', 'known'} and on_file['dana']['known'] == []
              and on_file['dana']['password'] == HASH and ISO.fullmatch(on_file['dana']['created']), on_file)
        check('join: the new account can be signed in to', isinstance(right_try(store, 'dana', '10.0.0.1'), str))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, _ = fresh(folder)
        code = store.setup_code
        check('setup: the setup code does not join a project for someone already here',
              store.accept(code, 'ben') == {'ok': False, 'error': 'code'} and store.setup_code == code
              and store.look(code) is not None)
        invite = code_for(store, 'alex', ACME)
        joined = store.join(invite, 'erin', HASH)
        check('setup: an account made by a demo manager\'s invite ends the setup code too',
              joined == {'ok': True, 'name': 'erin', 'project': ACME} and store.setup_code is None
              and store.look(code) is None and store.join(code, 'dana', HASH) == {'ok': False, 'error': 'code'})


# --------------------------------------------------------------- invites


def invites() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        members = projects[ACME]['members']
        check('invite: only the project\'s manager can make one',
              code_for(store, 'ben', ACME) is None and code_for(store, 'chloe', ACME) is None
              and code_for(store, 'dana', ACME) is None and code_for(store, 'alex', BILLING) is None
              and code_for(store, 'alex', 'no-such-project') is None and code_for(store, 'nobody', ACME) is None
              and not (Path(folder) / 'invites.json').exists())
        code = code_for(store, 'alex', ACME)
        check('invite: the manager gets a code', re.fullmatch(r'join_[A-Za-z0-9_-]{32}', code) is not None, code)
        check('invite: look says which project and who invited',
              store.look(code) == {'kind': 'project', 'project': ACME, 'by': 'alex', 'for': ''}, store.look(code))
        check('invite: looking does not use it up', store.look(code) is not None and store.look(code) is not None)
        on_file = kept(folder, 'invites')
        check('invite: on file it is the SHA-256 of the code, with the project, who and when',
              list(on_file) == [sha(code)] and set(on_file[sha(code)]) == {'id', 'project', 'by', 'for', 'made', 'expires'}
              and on_file[sha(code)]['project'] == ACME and on_file[sha(code)]['by'] == 'alex'
              and all(ISO.fullmatch(on_file[sha(code)][when]) for when in ('made', 'expires')), on_file)

        check('join: with a project code the checks come in the same order',
              store.join(code + 'x', 'A', HASH) == {'ok': False, 'error': 'code'}
              and store.join(code, 'A', HASH) == {'ok': False, 'error': 'name'}
              and store.join(code, 'pm', HASH) == {'ok': False, 'error': 'name'}
              and store.join(code, 'ben', HASH) == {'ok': False, 'error': 'taken'}
              and store.join(code, 'dana', HASH) == {'ok': False, 'error': 'taken'})
        check('join: a failed join leaves the code usable, and the project as it was',
              store.look(code) is not None and projects[ACME]['members'] == ['ben', 'chloe'])
        joined = store.join(code, 'erin', HASH)
        check('join: a project code makes the account and puts it on the project',
              joined == {'ok': True, 'name': 'erin', 'project': ACME} and store.has('erin') and 'erin' in people
              and projects[ACME]['members'] == ['ben', 'chloe', 'erin'], (joined, projects[ACME]))
        check('join: the shared members list was changed in place', projects[ACME]['members'] is members)
        check('join: projects.json now holds the projects',
              kept(folder, 'projects') == projects, kept(folder, 'projects'))
        check('invite: a code works once',
              store.look(code) is None and store.join(code, 'finn', HASH) == {'ok': False, 'error': 'code'}
              and store.accept(code, 'dana') == {'ok': False, 'error': 'code'} and not store.has('finn')
              and kept(folder, 'invites') == {})

        code = code_for(store, 'alex', ACME)
        clock.forward(3 * DAY - 1)
        check('invite: one second short of 3 days it still works', store.look(code) is not None)
        clock.forward(1)
        check('invite: at 3 days it has ended, for looking, joining and accepting alike',
              store.look(code) is None and store.join(code, 'finn', HASH) == {'ok': False, 'error': 'code'}
              and store.accept(code, 'dana') == {'ok': False, 'error': 'code'} and not store.has('finn'))

        newer = code_for(store, 'alex', ACME)
        check('invite: making a new one tidies the ended ones out of the file',
              list(kept(folder, 'invites')) == [sha(newer)])
        codes = []
        for _ in range(21):
            codes.append(code_for(store, 'alex', ACME))
            clock.forward(1)
        other = code_for(store, 'chloe', BILLING)
        check('invite: a project has at most 20 open; the oldest are dropped',
              store.look(newer) is None and store.look(codes[0]) is None
              and all(store.look(c) is not None for c in codes[1:])
              and len(set(codes)) == 21)
        check('invite: another project\'s invites are not counted with them', store.look(other) is not None)
        check('invite: the file holds the 20 and the one, and none that ended',
              len(kept(folder, 'invites')) == 21, len(kept(folder, 'invites')))

        accepted = store.accept(codes[1], 'dana')
        check('accept: an account uses a project code to join one more project',
              accepted == {'ok': True, 'name': 'dana', 'project': ACME} and 'dana' in projects[ACME]['members']
              and projects[ACME]['members'] is members and kept(folder, 'projects') == projects, accepted)
        check('accept: the code is used up',
              store.look(codes[1]) is None and store.accept(codes[1], 'ben')['ok'] is False)
        accepted = store.accept(other, 'ben')
        check('accept: a demo member can accept too',
              accepted == {'ok': True, 'name': 'ben', 'project': BILLING}
              and projects[BILLING]['members'] == ['alex', 'ben'])
        before = list(members)
        accepted = store.accept(codes[2], 'ben')
        check('accept: already on the project is still a yes, changes nothing, and uses the code up',
              accepted == {'ok': True, 'name': 'ben', 'project': ACME} and members == before
              and store.look(codes[2]) is None)
        accepted = store.accept(codes[3], 'alex')
        check('accept: the manager accepting their own code is not added as a member',
              accepted['ok'] is True and members == before and store.look(codes[3]) is None)
        check('accept: someone who is not on the hub is refused, and the code stays',
              store.accept(codes[4], 'nobody') == {'ok': False, 'error': 'code'} and store.look(codes[4]) is not None
              and 'nobody' not in members and 'nobody' not in people)
        check('accept: an unknown code is refused', store.accept('wrong', 'dana') == {'ok': False, 'error': 'code'})

        # A name on a project's list that is not on the hub: the roster file was edited by hand.
        # A newcomer may not take it: they would step into that person's place on the project.
        members.append('zed')
        check('join: a name that a project still lists cannot be taken by a newcomer, and the code stays',
              store.join(codes[7], 'zed', HASH) == {'ok': False, 'error': 'taken'} and store.look(codes[7]) is not None
              and 'zed' not in people)
        members.remove('zed')
        joined = store.join(codes[7], 'zed', HASH)
        check('join: ...and once no project lists it, it is free',
              joined == {'ok': True, 'name': 'zed', 'project': ACME} and members.count('zed') == 1)

        # The manager changes hands (hub.py or a hand edit of the shared dict does this, not the store).
        projects[ACME]['manager'], projects[ACME]['members'][:] = 'chloe', ['ben', 'alex', 'dana', 'erin']
        check('invite: a code stops working once its maker is no longer the project\'s manager',
              all(store.look(c) is None for c in codes[4:]) and store.look(codes[8]) is None
              and store.join(codes[5], 'finn', HASH) == {'ok': False, 'error': 'code'}
              and store.accept(codes[6], 'dana') == {'ok': False, 'error': 'code'} and not store.has('finn'))
        check('invite: the manager before can no longer invite, the new one can',
              code_for(store, 'alex', ACME) is None and store.look(code_for(store, 'chloe', ACME)) is not None)


# -------------------------------------------------------------- projects


def open_invites() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        first = store.invite('alex', ACME, ' Finn\n\u202e Lee ' + 'x' * 100)
        check('open: an invite comes with its code, id, who it is for and when it ends, and nothing else',
              set(first) == {'code', 'id', 'for', 'expires'} and re.fullmatch(r'[0-9a-f]{8}', first['id']) is not None
              and accounts_module.seconds_of(first['expires']) == int(clock.now) + 3 * DAY, first)
        check('open: who it is for is one line of at most 60 visible characters',
              first['for'].startswith('Finn Lee xxx') and len(first['for']) == 60, first['for'])
        second = store.invite('alex', ACME)
        clock.forward(1)
        third = store.invite('alex', ACME, 'Gwen')
        elsewhere = store.invite('chloe', BILLING, 'Hana')
        listed = store.open_invites('alex', ACME)
        check('open: the manager sees the project\'s own, newest first, two of one second included',
              [i['id'] for i in listed] == [third['id'], second['id'], first['id']]
              and [i['for'] for i in listed] == ['Gwen', '', first['for']], listed)
        check('open: each says its id, who for and when, and never the code or its hash',
              all(set(i) == {'id', 'for', 'made', 'expires'} and ISO.fullmatch(i['made']) and ISO.fullmatch(i['expires'])
                  for i in listed)
              and not any(value in json.dumps(listed) for made in (first, second, third)
                          for value in (made['code'], sha(made['code']))), listed)
        check('open: nobody but the manager sees them, or learns whether the project is there',
              all(store.open_invites(who, ACME) is None for who in ('ben', 'chloe', 'dana', 'nobody'))
              and store.open_invites('alex', BILLING) is None and store.open_invites('alex', 'nowhere') is None)

        check('cancel: only the project\'s manager can, and only through that project',
              not any(store.cancel_invite(who, ACME, first['id']) for who in ('ben', 'chloe', 'dana', 'nobody'))
              and store.cancel_invite('alex', BILLING, first['id']) is False
              and store.cancel_invite('alex', ACME, elsewhere['id']) is False
              and store.cancel_invite('chloe', BILLING, first['id']) is False
              and store.cancel_invite('alex', 'nowhere', first['id']) is False
              and store.look(first['code']) is not None and store.look(elsewhere['code']) is not None)
        check('cancel: an id that is not there, the code or its hash is a no',
              not any(store.cancel_invite('alex', ACME, value)
                      for value in ('00000000', '', first['code'], sha(first['code']))))
        check('cancel: the manager can, and the code stops working for everyone',
              store.cancel_invite('alex', ACME, first['id']) is True and store.look(first['code']) is None
              and store.join(first['code'], 'finn', HASH) == {'ok': False, 'error': 'code'}
              and store.arrive(first['code'], 'finn') == {'ok': False, 'error': 'code'}
              and store.accept(first['code'], 'dana') == {'ok': False, 'error': 'code'})
        check('cancel: it is off the list and off the file, and the others stay',
              [i['id'] for i in store.open_invites('alex', ACME)] == [third['id'], second['id']]
              and sha(first['code']) not in kept(folder, 'invites') and len(kept(folder, 'invites')) == 3)
        check('cancel: a second time is a no', store.cancel_invite('alex', ACME, first['id']) is False)

        store.accept(third['code'], 'dana')
        check('open: a used one is gone from the list',
              [i['id'] for i in store.open_invites('alex', ACME)] == [second['id']])
        again = Accounts(Path(folder), *roster(), clock=clock)
        check('open: ids and who they are for survive a restart',
              again.open_invites('chloe', BILLING) == store.open_invites('chloe', BILLING)
              and again.open_invites('chloe', BILLING)[0]['for'] == 'Hana')
        clock.forward(3 * DAY)
        check('open: an ended one is not listed and cannot be cancelled',
              store.open_invites('alex', ACME) == [] and store.cancel_invite('alex', ACME, second['id']) is False)

        old = store.invite('alex', ACME)
        projects[ACME]['manager'], projects[ACME]['members'][:] = 'chloe', ['alex', 'ben']
        check('open: a new manager does not see the one before\'s, whose codes no longer work',
              store.open_invites('chloe', ACME) == [] and store.open_invites('alex', ACME) is None
              and store.cancel_invite('alex', ACME, old['id']) is False)

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, _, _, clock = with_account(folder)
        codes = [code_for(store, 'alex', ACME) for _ in range(2)]
        path = Path(folder) / 'invites.json'
        older = {key: {field: entry[field] for field in ('project', 'by', 'made', 'expires')}
                 for key, entry in kept(folder, 'invites').items()}
        path.write_text(json.dumps(older))
        first, again = (Accounts(Path(folder), *roster(), clock=clock) for _ in range(2))
        listed = first.open_invites('alex', ACME)
        check('older file: invites with no id and nobody named load, with an id each that a restart does not change',
              len({i['id'] for i in listed}) == 2 and all(i['id'] and i['for'] == '' for i in listed)
              and again.open_invites('alex', ACME) == listed, listed)
        check('older file: ...that is not a piece of the code\'s hash',
              not any(i['id'] in sha(code) for i in listed for code in codes))
        check('older file: ...and they still work and can be cancelled',
              first.cancel_invite('alex', ACME, listed[0]['id']) is True and first.look(codes[1]) is None
              and first.accept(codes[0], 'dana')['ok'] is True)
        for field in ('id', 'for'):
            path.write_text(json.dumps({key: {**entry, field: 5} for key, entry in older.items()}))
            check(f'damaged: an invite whose {field} is not text stops the start',
                  isinstance(raised(lambda: fresh(folder)), ValueError))


def arriving() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = fresh(folder)
        setup_code = store.setup_code
        check('arrive: the setup code is refused, whatever the name, and stays',
              store.arrive(setup_code, 'finn') == {'ok': False, 'error': 'code'}
              and store.arrive(setup_code, 'A') == {'ok': False, 'error': 'code'}
              and store.look(setup_code) is not None and not store.has('finn') and 'finn' not in people)
        code = code_for(store, 'alex', ACME)
        check('arrive: refusals come in the same order as join\'s',
              store.arrive(code + 'x', 'A') == {'ok': False, 'error': 'code'}
              and store.arrive(code, 'A') == {'ok': False, 'error': 'name'}
              and store.arrive(code, 'pm') == {'ok': False, 'error': 'name'}
              and store.arrive(code, 'ben') == {'ok': False, 'error': 'taken'})
        projects[BILLING]['members'].append('zed')
        check('arrive: a name a project still lists is taken',
              store.arrive(code, 'zed') == {'ok': False, 'error': 'taken'})
        projects[BILLING]['members'].remove('zed')
        check('arrive: none of that used up the code or changed anything',
              store.look(code) is not None and projects == roster()[0] and people == roster()[1])
        came = store.arrive(code, 'finn')
        check('arrive: a project code makes the account and puts it on the project',
              came == {'ok': True, 'name': 'finn', 'project': ACME} and store.has('finn') and 'finn' in people
              and projects[ACME]['members'] == ['ben', 'chloe', 'finn'] and kept(folder, 'projects') == projects, came)
        check('arrive: the code works once',
              store.look(code) is None and store.arrive(code, 'gwen') == {'ok': False, 'error': 'code'}
              and not store.has('gwen') and kept(folder, 'invites') == {})
        check('arrive: there is an account now, so the setup code has ended',
              store.setup_code is None and store.look(setup_code) is None)
        check('arrive: the account has no password on file', kept(folder, 'accounts')['finn']['password'] == '')
        stored = store.signin_begin('finn', '10.0.0.1')['stored']
        check('arrive: no password opens it: it is checked like a name that does not exist',
              stored == store.signin_begin('ghost', '10.0.0.1')['stored']
              and not any(verify_password(value, typed) for value in ('', stored) for typed in ('', PASSWORD, 'finn')))
        code = code_for(store, 'alex', ACME)
        check('arrive: someone who has an account cannot be arrived as, with or without a password',
              store.arrive(code, 'finn') == {'ok': False, 'error': 'taken'}
              and store.join(code, 'finn', HASH) == {'ok': False, 'error': 'taken'}
              and store.join(code, 'dana', HASH)['ok'] is True
              and store.arrive(code_for(store, 'alex', ACME), 'dana') == {'ok': False, 'error': 'taken'})
        code = code_for(store, 'alex', ACME)
        check('join: having no password is only for arrive',
              store.join(code, 'gwen', '') == {'ok': False, 'error': 'password'} and not store.has('gwen')
              and store.look(code) is not None)
        clock.forward(3 * DAY)
        check('arrive: an ended code is refused', store.arrive(code, 'gwen') == {'ok': False, 'error': 'code'})
        again = Accounts(Path(folder), *roster(), clock=clock)
        check('arrive: the account survives a restart, still with no password',
              again.has('finn') and again.signin_begin('finn', '10.0.0.1')['stored'] == stored)


def projects_and_members() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        made = store.create_project('dana', 'night-shift')
        check('project: anyone on the hub can start one and manages it, with no members yet',
              made == {'ok': True, 'id': 'night-shift'}
              and projects['night-shift'] == {'manager': 'dana', 'members': []}, made)
        check('project: a demo member can too', store.create_project('ben', 'bens') == {'ok': True, 'id': 'bens'})
        check('project: it is saved',
              kept(folder, 'projects') == projects and 'night-shift' in kept(folder, 'projects'))
        check('project: its manager can invite to it at once',
              store.look(code_for(store, 'dana', 'night-shift'))
              == {'kind': 'project', 'project': 'night-shift', 'by': 'dana', 'for': ''})
        bad = ['A', 'Night', 'x', '', 'two words', 'p' * 33, '-dash', 'pm', *FILES]
        answers = [store.create_project('dana', project) for project in bad]
        check('project: an id of the wrong shape, or a reserved one, is refused',
              all(answer == {'ok': False, 'error': 'name'} for answer in answers), answers)
        check('project: an id that exists is taken, whoever asks',
              store.create_project('dana', ACME) == {'ok': False, 'error': 'taken'}
              and store.create_project('alex', ACME) == {'ok': False, 'error': 'taken'}
              and store.create_project('dana', 'night-shift') == {'ok': False, 'error': 'taken'}
              and projects[ACME]['manager'] == 'alex')
        check('project: someone who is not on the hub cannot start one',
              store.create_project('nobody', 'theirs')['ok'] is False and 'theirs' not in projects)
        for number in range(19):
            store.create_project('dana', f'more-{number}')
        check('project: one person manages at most 20',
              sum(info['manager'] == 'dana' for info in projects.values()) == 20
              and store.create_project('dana', 'one-too-many') == {'ok': False, 'error': 'limit'}
              and 'one-too-many' not in projects)
        check('project: at the limit, a bad or taken id is still told as such',
              store.create_project('dana', 'Bad Id') == {'ok': False, 'error': 'name'}
              and store.create_project('dana', ACME) == {'ok': False, 'error': 'taken'})
        check('project: someone else is not held to that person\'s limit',
              store.create_project('chloe', 'one-too-many') == {'ok': True, 'id': 'one-too-many'})

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        members = projects[ACME]['members']
        check('remove: only the manager can remove',
              store.remove_member('ben', ACME, 'chloe') is False and store.remove_member('chloe', ACME, 'ben') is False
              and store.remove_member('dana', ACME, 'ben') is False and members == ['ben', 'chloe'])
        check('remove: the manager cannot remove themselves', store.remove_member('alex', ACME, 'alex') is False
              and projects[ACME]['manager'] == 'alex')
        check('remove: someone who is not a member, or a project that is not there, is a no',
              store.remove_member('alex', ACME, 'dana') is False
              and store.remove_member('alex', 'nowhere', 'ben') is False
              and not (Path(folder) / 'projects.json').exists())
        mine = code_for(store, 'alex', ACME)
        check('remove: the manager removes a member',
              store.remove_member('alex', ACME, 'ben') is True and members == ['chloe'])
        check('remove: the shared list was changed in place, and saved',
              projects[ACME]['members'] is members and kept(folder, 'projects')[ACME]['members'] == ['chloe'])
        check('remove: the project\'s open invites end: the removed person may hold one', store.look(mine) is None and kept(folder, 'invites') == {})
        mine = code_for(store, 'alex', ACME)
        check('remove: removing again is a no', store.remove_member('alex', ACME, 'ben') is False)
        check('remove: the removed person is still on the hub, and on their other projects',
              'ben' in people and store.start_session('ben') is not None)

        # An invite from whoever managed the project before must not outlive a removal.
        projects[ACME]['manager'], members[:] = 'chloe', ['alex', 'ben']
        check('remove: (an invite by the manager before is on file, though it no longer works)',
              sha(mine) in kept(folder, 'invites') and store.look(mine) is None)
        check('remove: removing a member also drops the project\'s invites that are not the manager\'s',
              store.remove_member('chloe', ACME, 'ben') is True and kept(folder, 'invites') == {})
        elsewhere = code_for(store, 'chloe', BILLING)
        hers = code_for(store, 'chloe', ACME)
        members.append('ben')
        check('remove: ...and leaves those to other projects',
              store.remove_member('chloe', ACME, 'ben') is True
              and store.look(hers) is None and store.look(elsewhere) is not None)


# ---------------------------------------------------------------- sign-in


def signing_in() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        begun = store.signin_begin('dana', '10.0.0.1')
        check('sign-in: for an account, begin hands back its own hash (from an address not seen before)',
              begun == {'stored': HASH, 'known': False}, begun)
        value = store.signin_end('dana', '10.0.0.1', verify_password(begun['stored'], PASSWORD))
        check('sign-in: the right password gets a session value', isinstance(value, str) and len(value) == 43, value)
        check('sign-in: ...that belongs to the account', store.session(value) == 'dana')
        begun = store.signin_begin('dana', '10.0.0.1')
        check('sign-in: a wrong password gets nothing',
              store.signin_end('dana', '10.0.0.1', verify_password(begun['stored'], 'not the password')) is None)

        ghost = store.signin_begin('ghost', '10.0.0.1')
        check('sign-in: an unknown name gets a made-up hash to check against',
              set(ghost) == {'stored', 'known'} and ghost['known'] is False and ghost['stored'] != HASH and ghost['stored'].startswith('scrypt$32768$8$3$'),
              ghost)
        check('sign-in: ...the one made-up hash of the whole process, which verify_password will work through',
              accounts_module.unpack(ghost['stored']) is not None and ghost['stored'] == accounts_module.dummy_hash())
        check('sign-in: no password verifies against it',
              not verify_password(ghost['stored'], PASSWORD) and not verify_password(ghost['stored'], ''))
        store.signin_end('ghost', '10.0.0.1', False)
        nobodies = ['ghost', 'ghoul', 'Dana', 'ben']
        dummies = {store.signin_begin(name, f'10.0.3.{n}')['stored'] for n, name in enumerate(nobodies)}
        check('sign-in: it is the same one every time, for every name without an account (a demo member too)',
              dummies == {ghost['stored']}, dummies)
        check('sign-in: an unknown name never gets a session, even if the caller says the password was right',
              store.signin_end('ghost', '10.0.3.0', True) is None
              and store.signin_end('ghoul', '10.0.3.1', True) is None
              and store.signin_end('nobody', '10.0.3.9', True) is None and 'ghost' not in people)
        check('sign-in: a demo member has no password here, so never signs in with one',
              store.signin_end('ben', '10.0.3.3', True) is None and not store.has('ben'))
        check('sign-in: only True is a yes',
              all(store.signin_end('dana', '10.0.4.1', yes) is None for yes in (1, 'yes', [True], None)))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        first = [wrong_try(store, 'dana', '10.0.0.1') for _ in range(5)]
        check('limit: 5 wrong tries for one name from one address are let through',
              all('stored' in b for b in first), first)
        sixth = store.signin_begin('dana', '10.0.0.1')
        check('limit: the 6th is told to wait, in whole seconds, and is handed no hash',
              sixth == {'wait': 15 * MINUTE}, sixth)
        check('limit: the right password has to wait as well', right_try(store, 'dana', '10.0.0.1') is None)
        clock.forward(5 * MINUTE)
        check('limit: the wait counts down', store.signin_begin('dana', '10.0.0.1') == {'wait': 10 * MINUTE})
        check('limit: the same name from another address is not held up',
              isinstance(right_try(store, 'dana', '10.0.0.2'), str))
        check('limit: another name from the same address is not held up',
              'stored' in wrong_try(store, 'ghost', '10.0.0.1'))
        clock.forward(10 * MINUTE - 1)
        check('limit: one second before the 15 minutes are up, still waiting',
              store.signin_begin('dana', '10.0.0.1') == {'wait': 1})
        clock.forward(1)
        check('limit: after 15 minutes the tries are let through again',
              isinstance(right_try(store, 'dana', '10.0.0.1'), str))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        for _ in range(5):
            wrong_try(store, 'dana', '10.0.0.1')
        waits = [store.signin_begin('dana', '10.0.0.1') for _ in range(40)]
        check('limit: (40 more from there are all told to wait)', all(set(w) == {'wait'} for w in waits))
        spread = [wrong_try(store, 'dana', f'10.0.1.{n}') for n in range(15)]
        check('limit: a try that was told to wait was not counted: the name still has 15 of its 20 left',
              all('stored' in b for b in spread), spread)
        check('limit: 20 wrong tries in an hour for one name, from anywhere, and the next is told to wait',
              store.signin_begin('dana', '10.0.2.1') == {'wait': HOUR})
        check('limit: another name is not held up by that', 'stored' in wrong_try(store, 'ghost', '10.0.2.1'))
        clock.forward(15 * MINUTE)
        check('limit: the name\'s count lasts the hour, not 15 minutes',
              store.signin_begin('dana', '10.0.2.1') == {'wait': 45 * MINUTE})
        clock.forward(45 * MINUTE)
        check('limit: after the hour the name can be tried again',
              isinstance(right_try(store, 'dana', '10.0.2.1'), str))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        for _ in range(5):
            wrong_try(store, 'dana', '10.0.0.1')
            clock.forward(MINUTE)
        check('limit: the wait runs from the oldest of the 5 wrong tries, a minute apart, not from the newest',
              store.signin_begin('dana', '10.0.0.1') == {'wait': 10 * MINUTE})
        clock.forward(0.25)
        waiting = store.signin_begin('dana', '10.0.0.1')
        check('limit: part of a second is rounded up to a whole one',
              waiting == {'wait': 10 * MINUTE} and type(waiting['wait']) is int, waiting)
        clock.forward(10 * MINUTE - 0.25)
        check('limit: when the oldest has aged out, one more try fits',
              'stored' in wrong_try(store, 'dana', '10.0.0.1'))
        check('limit: ...and after that one, the wait is until the next oldest ages out',
              store.signin_begin('dana', '10.0.0.1') == {'wait': MINUTE})

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        many = [wrong_try(store, f'user{n}', '10.9.9.9') for n in range(30)]
        check('limit: 30 wrong tries from one address are let through, whatever the names',
              all('stored' in b for b in many))
        check('limit: the 31st from that address is told to wait, even for a real account with the right password',
              store.signin_begin('dana', '10.9.9.9') == {'wait': 15 * MINUTE}
              and right_try(store, 'dana', '10.9.9.9') is None)
        check('limit: another address is not held up by that', isinstance(right_try(store, 'dana', '10.9.9.8'), str))
        clock.forward(15 * MINUTE)
        check('limit: after 15 minutes the address is let through again',
              isinstance(right_try(store, 'dana', '10.9.9.9'), str))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        values = [right_try(store, 'dana', '10.0.0.1') for _ in range(40)]
        check('limit: right tries are not counted: 40 in a row from one address all get a session',
              all(isinstance(value, str) for value in values) and len(set(values)) == 40)
        check('limit: ...and leave room for the 5 wrong ones after them',
              all('stored' in wrong_try(store, 'dana', '10.0.0.1') for _ in range(5))
              and 'wait' in store.signin_begin('dana', '10.0.0.1'))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        check('known: an address is known once the person has signed in from it',
              isinstance(right_try(store, 'dana', '10.0.0.1'), str)
              and store.signin_begin('dana', '10.0.0.1') == {'stored': HASH, 'known': True}
              and store.signin_begin('dana', '10.0.0.2') == {'stored': HASH, 'known': False}
              and kept(folder, 'accounts')['dana']['known'] == ['10.0.0.1'])
        for address in ('10.9.0.1', '10.9.0.2', '10.9.0.3', '10.9.0.4'):
            for _ in range(5):
                wrong_try(store, 'dana', address)
        check('known: 20 wrong tries at a name from four addresses lock the name for an address not seen before',
              'wait' in store.signin_begin('dana', '10.0.0.2') and 'wait' in store.signin_begin('dana', '10.9.0.5'))
        check('known: ...but not for the address the person signs in from: a stranger cannot keep them out',
              store.signin_begin('dana', '10.0.0.1') == {'stored': HASH, 'known': True}
              and isinstance(right_try(store, 'dana', '10.0.0.1'), str))
        check('known: ...and not for a caller who already holds the person\'s session (a password change)',
              store.signin_begin('dana', '10.0.0.2', trusted=True) == {'stored': HASH, 'known': True})
        check('known: being trusted makes no account of a name that has none',
              store.signin_begin('ghost', '10.0.0.2', trusted=True)['known'] is False)
        for _ in range(5):
            wrong_try(store, 'dana', '10.0.0.1')
        check('known: the known address still gets only 5 wrong tries of its own',
              'wait' in store.signin_begin('dana', '10.0.0.1') and 'wait' in store.signin_begin('dana', '10.0.0.1', trusted=True))
        clock.forward(2 * 3600)
        for n in range(7):
            right_try(store, 'dana', f'10.1.0.{n}')
        check('known: the last 5 addresses are remembered, newest first',
              kept(folder, 'accounts')['dana']['known'] == [f'10.1.0.{n}' for n in (6, 5, 4, 3, 2)])
        again = Accounts(Path(folder), dict(projects), set(), reserved=('pm',))
        check('known: they are still known after a restart',
              again.signin_begin('dana', '10.1.0.6')['known'] is True and again.signin_begin('dana', '10.0.0.1')['known'] is False)

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        begun = [store.signin_begin('dana', '10.0.0.1') for _ in range(40)]
        check('limit: beginning a try counts nothing: one that is never ended (the hub was busy) is not a wrong try',
              all(b == {'stored': HASH, 'known': False} for b in begun) and isinstance(right_try(store, 'dana', '10.0.0.1'), str))
        for _ in range(4):
            store.signin_end('dana', '10.0.0.1', False)
        check('limit: it is the ending that counts: 4 wrong so far, and a try is still let through',
              'stored' in store.signin_begin('dana', '10.0.0.1'))
        store.signin_end('dana', '10.0.0.1', False)
        check('limit: ...and the 5th wrong ending uses the limit up', 'wait' in store.signin_begin('dana', '10.0.0.1'))
        for _ in range(5):
            store.signin_end('dana', '10.0.0.7', False)
        check('limit: a wrong try that was ended without being begun is counted all the same',
              'wait' in store.signin_begin('dana', '10.0.0.7'))
        for _ in range(5):
            store.signin_end('ghost', '10.0.0.8', True)
        check('limit: a "right" try at a name with no account is a wrong try',
              'wait' in store.signin_begin('ghost', '10.0.0.8'))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        for n in range(4000):
            wrong_try(store, f'n{n}', f'a{n}')
            clock.forward(0.01)
        sizes = [len(tries._when) for tries in store._tries]
        check('limit: what is remembered about tries stays under about 10,000 keys, however many names and addresses',
              all(3000 <= size <= 3333 for size in sizes) and sum(sizes) <= 10_000, sizes)
        for n in range(4000):
            store.signin_begin(f'm{n}', f'b{n}')  # begun, never ended
        check('limit: a try that only began is not remembered at all',
              [len(tries._when) for tries in store._tries] == sizes)
        for _ in range(4):
            wrong_try(store, 'n3999', 'a3999')
        check('limit: it is the oldest counts that were let go: the newest name and address are still being counted',
              'wait' in store.signin_begin('n3999', 'a3999')
              and 'n0' not in store._tries[1]._when and 'n3999' in store._tries[1]._when)
        check('limit: ...and the store still answers', 'stored' in store.signin_begin('dana', '10.0.0.1')
              and isinstance(store.signin_end('dana', '10.0.0.1', True), str))


# --------------------------------------------------------------- sessions


def sessions() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        value, bens = store.start_session('dana'), store.start_session('ben')
        check('session: an account and a demo member can each be given one',
              isinstance(value, str) and len(value) == 43 and isinstance(bens, str) and value != bens)
        check('session: nobody else can', store.start_session('nobody') is None and store.start_session('') is None)
        check('session: the value says whose it is', store.session(value) == 'dana' and store.session(bens) == 'ben')
        check('session: a value nobody was given says nothing',
              store.session('wrong') is None and store.session(value + 'x') is None
              and store.session(value[:-1]) is None
              and store.session(sha(value)) is None)
        on_file = kept(folder, 'sessions')
        check('session: on file it is the SHA-256 of the value, with whose and when',
              set(on_file) == {sha(value), sha(bens)} and set(on_file[sha(value)]) == {'name', 'started', 'used'}
              and on_file[sha(value)]['name'] == 'dana'
              and all(ISO.fullmatch(on_file[sha(value)][when]) for when in ('started', 'used')), on_file)

        started = on_file[sha(value)]['used']
        clock.forward(5 * MINUTE)
        store.session(value)
        check('session: used again 5 minutes later, the file is not rewritten',
              kept(folder, 'sessions')[sha(value)]['used'] == started)
        clock.forward(5 * MINUTE)
        store.session(value)
        noted = kept(folder, 'sessions')[sha(value)]['used']
        check('session: used 10 minutes after the last write, the file gets the new time',
              noted > started, (started, noted))
        clock.forward(9 * MINUTE)
        store.session(value)
        check('session: ...and not again for the next 10 minutes',
              kept(folder, 'sessions')[sha(value)]['used'] == noted)
        clock.forward(7 * DAY - 1)
        check('session: what is remembered is the last use itself, not only what the file says',
              store.session(value) == 'dana')

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        value, idle = store.start_session('dana'), store.start_session('dana')
        clock.forward(7 * DAY - 1)
        check('session: one second short of 7 days unused it still works', store.session(value) == 'dana')
        clock.forward(1)
        check('session: at 7 days unused it has ended', store.session(idle) is None)
        check('session: ...and is gone from the file, while the one in use stays',
              set(kept(folder, 'sessions')) == {sha(value)})
        clock.forward(-1)
        check('session: an ended session does not come back', store.session(idle) is None)
        clock.forward(1)
        for _ in range(3):
            clock.forward(6 * DAY)
            store.session(value)
        clock.forward(5 * DAY - 1)
        check('session: used every few days, it works to one second short of 30 days', store.session(value) == 'dana')
        clock.forward(1)
        check('session: at 30 days from its start it has ended, however much it was used',
              store.session(value) is None and kept(folder, 'sessions') == {})

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        bens, chloes, danas = store.start_session('ben'), store.start_session('chloe'), store.start_session('dana')
        people.discard('ben')
        check('session: it ends when its name is no longer on the hub', store.session(bens) is None)
        check('session: ...and the others carry on',
              store.session(chloes) == 'chloe' and store.session(danas) == 'dana')
        people.add('ben')
        check('session: the name coming back does not bring the session back', store.session(bens) is None)
        people.discard('chloe')
        check('session: someone no longer on the hub cannot be given one', store.start_session('chloe') is None)
        tidied = store.start_session('dana') is not None and sha(chloes) not in kept(folder, 'sessions')
        people.add('chloe')
        check('session: starting any session tidies away the ones that have ended',
              tidied and store.session(chloes) is None)

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        old_session, old_token = store.start_session('chloe'), store.new_token('chloe', 'hers')['token']
        people.discard('chloe')  # she leaves the hub, and nobody presents her session or token meanwhile
        projects[ACME]['members'].remove('chloe')  # ...and is taken off the projects' lists
        projects[BILLING]['manager'] = 'alex'
        code = code_for(store, 'alex', ACME)
        joined = store.join(code, 'chloe', OTHER_HASH)
        check('session: a newcomer who takes a name that left the hub does not get what was kept under it',
              joined == {'ok': True, 'name': 'chloe', 'project': ACME} and store.has('chloe')
              and store.session(old_session) is None and store.token_owner(old_token) is None
              and store.tokens('chloe') == [] and kept(folder, 'sessions') == {} and kept(folder, 'tokens') == {})

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        bens = store.start_session('ben')
        values = []
        for _ in range(11):
            values.append(store.start_session('dana'))
            clock.forward(1)
        check('session: a person has at most 10; the oldest goes',
              store.session(values[0]) is None and all(store.session(v) == 'dana' for v in values[1:])
              and len(set(values)) == 11)
        check('session: someone else\'s is not pushed out by that', store.session(bens) == 'ben')
        check('session: the file holds the 10 and the one', len(kept(folder, 'sessions')) == 11)

        store.end_session(values[1])
        check('session: ending one ends that one only',
              store.session(values[1]) is None and store.session(values[2]) == 'dana'
              and sha(values[1]) not in kept(folder, 'sessions'))
        check('session: ending one that is not there is not an error',
              raised(lambda: store.end_session('wrong')) is None
              and raised(lambda: store.end_session(values[1])) is None)
        store.end_sessions('dana', keep=values[5])
        check('session: ending all but one keeps that one',
              store.session(values[5]) == 'dana' and all(store.session(v) is None for v in values if v != values[5]))
        check('session: ...and nobody else\'s is touched', store.session(bens) == 'ben')
        store.end_sessions('dana', keep=bens)
        check('session: someone else\'s session cannot be the one kept',
              store.session(values[5]) is None and store.session(bens) == 'ben')
        again = [store.start_session('dana') for _ in range(3)]
        store.end_sessions('dana')
        check('session: ending all of them ends all of them',
              all(store.session(v) is None for v in again) and set(kept(folder, 'sessions')) == {sha(bens)})

        here, there = store.start_session('dana'), store.start_session('dana')
        check('password: only an account can be given a new one, and only a real hash',
              store.set_password('ben', OTHER_HASH) is False and store.set_password('nobody', OTHER_HASH) is False
              and store.set_password('dana', OTHER_PASSWORD) is False and store.set_password('dana', None) is False
              and store.signin_begin('dana', '10.0.0.1')['stored'] == HASH and 'ben' not in kept(folder, 'accounts'))
        store.signin_end('dana', '10.0.0.1', True)
        check('password: a refused change ends no sessions',
              store.session(here) == 'dana' and store.session(there) == 'dana')
        check('password: an account gets its new password', store.set_password('dana', OTHER_HASH, keep=here) is True)
        begun = store.signin_begin('dana', '10.0.0.1')
        check('password: the new one signs in and the old one does not',
              verify_password(begun['stored'], OTHER_PASSWORD) and not verify_password(begun['stored'], PASSWORD)
              and kept(folder, 'accounts')['dana']['password'] == OTHER_HASH)
        store.signin_end('dana', '10.0.0.1', True)
        check('password: the session that made the change stays, every other one of theirs ends',
              store.session(here) == 'dana' and store.session(there) is None)
        check('password: nobody else\'s session ends', store.session(bens) == 'ben')
        more = store.start_session('dana')
        check('password: with nothing to keep, every session of theirs ends',
              store.set_password('dana', HASH) is True and store.session(here) is None and store.session(more) is None)

        results: list[object] = []

        def busy() -> None:
            try:
                for _ in range(15):
                    results.append(store.session(store.start_session('dana')))
            except Exception as error:  # noqa: BLE001  shown by the check below
                results.append(error)

        workers = [threading.Thread(target=busy) for _ in range(4)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        mine = [entry for entry in kept(folder, 'sessions').values() if entry['name'] == 'dana']
        check('session: four threads at once leave the store whole',
              results.count('dana') >= 30 and all(r in ('dana', None) for r in results) and len(results) == 60
              and len(mine) == 10,
              (len(mine), [r for r in results if r != 'dana']))


# ----------------------------------------------------------------- tokens


def tokens() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        made = store.new_token('dana', 'laptop')
        check('token: a new one comes with its id, the token, label and times, and nothing else',
              isinstance(made, dict) and set(made) == {'id', 'token', 'label', 'manage', 'created', 'expires'}, made)
        token = made['token']
        check('token: it is hub_ and 32 random bytes', token.startswith('hub_') and len(token) == 4 + 43
              and re.fullmatch(r'hub_[A-Za-z0-9_-]{43}', token) is not None, token)
        check('token: its times are UTC text, 90 days apart',
              ISO.fullmatch(made['created']) and ISO.fullmatch(made['expires'])
              and accounts_module.seconds_of(made['expires']) - accounts_module.seconds_of(made['created']) == 90 * DAY
              and accounts_module.seconds_of(made['created']) == int(clock.now), made)
        check('token: it says whose it is', store.token_owner(token) == 'dana')
        check('token: one nobody was given says nothing',
              store.token_owner('hub_wrong') is None and store.token_owner(token + 'x') is None
              and store.token_owner(token[4:]) is None and store.token_owner(sha(token)) is None
              and store.token_owner(made['id']) is None)
        on_file = kept(folder, 'tokens')
        check('token: on file it is the SHA-256 of the token, with whose, the label and when',
              list(on_file) == [sha(token)]
              and set(on_file[sha(token)]) == {'id', 'name', 'label', 'manage', 'created', 'last_used', 'expires'}
              and on_file[sha(token)]['name'] == 'dana' and on_file[sha(token)]['label'] == 'laptop', on_file)
        check('token: a session value is not a token and a token is not a session',
              store.session(token) is None and store.token_owner(store.start_session('dana')) is None)

        listed = store.tokens('dana')
        check('token: the list shows id, label and times, and never the token or its hash',
              len(listed) == 1 and set(listed[0]) == {'id', 'label', 'manage', 'created', 'last_used', 'expires'}
              and listed[0]['id'] == made['id'] and listed[0]['label'] == 'laptop'
              and listed[0]['created'] == made['created']
              and listed[0]['expires'] == made['expires'] and token not in json.dumps(listed)
              and sha(token) not in json.dumps(listed)
              and token[4:] not in json.dumps(listed), listed)
        fresh_store, *_ = with_account(tempfile.mkdtemp(prefix='hub-accounts-', dir=folder))
        unused = fresh_store.new_token('dana', 'unused')
        check('token: one that was never used says so',
              fresh_store.tokens('dana')[0]['last_used'] is None and unused is not None)
        clock.forward(HOUR)
        store.token_owner(token)
        used = store.tokens('dana')[0]['last_used']
        check('token: using it notes when',
              ISO.fullmatch(used or '') and accounts_module.seconds_of(used) == int(clock.now), used)
        check('token: ...in the file too, when the last write was over 10 minutes ago',
              kept(folder, 'tokens')[sha(token)]['last_used'] == used)
        clock.forward(9 * MINUTE)
        store.token_owner(token)
        check('token: used again inside 10 minutes, the list is up to date and the file is not rewritten',
              store.tokens('dana')[0]['last_used'] > used and kept(folder, 'tokens')[sha(token)]['last_used'] == used)
        clock.forward(MINUTE)
        store.token_owner(token)
        check('token: ...and at 10 minutes it is', kept(folder, 'tokens')[sha(token)]['last_used'] > used)

        labels = {
            'x' * 100: 'x' * 60,
            'my\nlaptop\t(old)\x00\x1b[31m': 'my laptop (old)[31m',
            '  spaced   out  ': 'spaced out',
            'zero​width‮': 'zerowidth',
            'café 日本': 'café 日本',
        }
        cleaned = {raw: store.new_token('ben', raw)['label'] for raw in labels}
        check('token: a label is cut to 60 characters of plain visible text', cleaned == labels, cleaned)
        check('token: a label that is not text becomes an empty one',
              all(store.new_token('chloe', odd)['label'] == '' for odd in [None, 5, ['x'], {}]))
        check('token: a demo member can hold tokens',
              len(store.tokens('ben')) == 5 and store.token_owner(store.new_token('ben', '')['token']) == 'ben')
        check('token: someone not on the hub cannot',
              store.new_token('nobody', 'x') is None and store.tokens('nobody') == [])

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        bens = store.new_token('ben', 'ben\'s')
        made = []
        for number in range(10):
            made.append(store.new_token('dana', f'tool {number}'))
            clock.forward(DAY)
        check('token: a person can hold 10',
              all(isinstance(m, dict) for m in made) and len({m['token'] for m in made}) == 10
              and len({m['id'] for m in made}) == 10)
        check('token: an 11th is refused, and nothing is pushed out to make room',
              store.new_token('dana', 'one more') is None
              and all(store.token_owner(m['token']) == 'dana' for m in made))
        check('token: someone else is not held to that', store.new_token('chloe', 'hers') is not None)
        check('token: the list is newest first',
              [t['label'] for t in store.tokens('dana')] == [f'tool {number}' for number in reversed(range(10))])
        check('token: only its owner can drop one',
              store.drop_token('ben', made[0]['id']) is False and store.drop_token('nobody', made[0]['id']) is False
              and store.drop_token('dana', bens['id']) is False and store.token_owner(made[0]['token']) == 'dana'
              and store.token_owner(bens['token']) == 'ben')
        check('token: the owner drops it, and it stops working',
              store.drop_token('dana', made[0]['id']) is True and store.token_owner(made[0]['token']) is None
              and sha(made[0]['token']) not in kept(folder, 'tokens') and len(store.tokens('dana')) == 9)
        check('token: dropping it again, or one that never was, is a no',
              store.drop_token('dana', made[0]['id']) is False and store.drop_token('dana', 'nope') is False
              and store.drop_token('dana', made[1]['token']) is False)
        check('token: dropping one makes room for a new one', store.new_token('dana', 'replacement') is not None
              and store.new_token('dana', 'one more') is None)

        # made[1] was made one day in; 9 more days have passed, plus none since. It ends 90 days after it was made.
        clock.forward(90 * DAY - 9 * DAY - 1)
        check('token: one second short of 90 days it still works', store.token_owner(made[1]['token']) == 'dana')
        clock.forward(1)
        check('token: at 90 days it is off the list, before anyone presents it',
              made[1]['id'] not in [t['id'] for t in store.tokens('dana')] and len(store.tokens('dana')) == 9)
        check('token: one that has ended makes room for a new one, and is tidied out of the file',
              store.new_token('dana', 'after') is not None and sha(made[1]['token']) not in kept(folder, 'tokens'))
        check('token: ...and it no longer works', store.token_owner(made[1]['token']) is None)
        check('token: the ones made later still work', store.token_owner(made[2]['token']) == 'dana'
              and store.token_owner(made[9]['token']) == 'dana')
        clock.forward(DAY)
        check('token: one that has ended is removed from the file when it is presented, too',
              sha(made[2]['token']) in kept(folder, 'tokens') and store.token_owner(made[2]['token']) is None
              and sha(made[2]['token']) not in kept(folder, 'tokens'))

        hers = store.new_token('chloe', 'second')
        people.discard('chloe')
        check('token: it stops working when its owner is no longer on the hub',
              store.token_owner(hers['token']) is None)
        people.add('chloe')
        check('token: ...and does not come back with the name', store.token_owner(hers['token']) is None)


# ------------------------------------------------- the files, and a restart


def managing_tokens() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, _, people, clock = with_account(folder)
        plain, manages = store.new_token('dana', 'asks'), store.new_token('dana', 'leads', manage=True)
        check('manage: a token may manage only if it was made for that',
              plain['manage'] is False and manages['manage'] is True
              and store.token_info(plain['token']) == {'name': 'dana', 'manage': False}
              and store.token_info(manages['token']) == {'name': 'dana', 'manage': True})
        check('manage: anything but True is no',
              not any(store.new_token('ben', '', odd)['manage'] for odd in (None, 0, 1, 'true', 'no', [True])))
        check('manage: the list says which may',
              [(t['label'], t['manage']) for t in store.tokens('dana')] == [('leads', True), ('asks', False)])
        check('manage: a token nobody was given says nothing',
              store.token_info(manages['token'] + 'x') is None and store.token_info(manages['id']) is None
              and store.token_info(sha(manages['token'])) is None)
        check('manage: the owner is told as before', store.token_owner(manages['token']) == 'dana')
        again = Accounts(Path(folder), *roster(), clock=clock)
        check('manage: it survives a restart',
              again.token_info(manages['token']) == {'name': 'dana', 'manage': True}
              and again.token_info(plain['token']) == {'name': 'dana', 'manage': False})

        path = Path(folder) / 'tokens.json'
        older = {key: {k: v for k, v in entry.items() if k != 'manage'} for key, entry in kept(folder, 'tokens').items()}
        path.write_text(json.dumps(older))
        again = Accounts(Path(folder), *roster(), clock=clock)
        check('older file: tokens that do not say may not manage, and still work',
              again.token_info(manages['token']) == {'name': 'dana', 'manage': False}
              and not any(t['manage'] for t in again.tokens('dana')))
        path.write_text(json.dumps({key: {**entry, 'manage': 'yes'} for key, entry in older.items()}))
        check('damaged: a token whose manage is not true or false stops the start',
              isinstance(raised(lambda: fresh(folder)), ValueError))

        store.drop_token('dana', manages['id'])
        check('manage: a dropped token says nothing', store.token_info(manages['token']) is None)
        clock.forward(90 * DAY)
        check('manage: one past its time says nothing', store.token_info(plain['token']) is None)
        hers = store.new_token('chloe', 'hers', manage=True)
        people.discard('chloe')
        check('manage: one of someone no longer on the hub says nothing', store.token_info(hers['token']) is None)


def files_and_restart() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        said, logged = io.StringIO(), io.StringIO()
        handler = logging.StreamHandler(logged)
        logging.getLogger().addHandler(handler)
        try:
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                store, projects, people, clock = fresh(folder)
                secrets_seen = [PASSWORD, OTHER_PASSWORD, store.setup_code]
                store.join(store.setup_code, 'dana', HASH)
                used_invite, open_invite, dead_invite = (code_for(store, 'alex', ACME) for _ in range(3))
                store.join(used_invite, 'erin', OTHER_HASH)
                store.create_project('erin', 'night-shift')
                erins_invite = code_for(store, 'erin', 'night-shift')
                store.accept(code_for(store, 'erin', 'night-shift'), 'dana')
                danas, erins, bens = (store.start_session(name) for name in ('dana', 'erin', 'ben'))
                ended = store.start_session('dana')
                store.end_session(ended)
                signed_in = right_try(store, 'erin', '10.0.0.1')
                token, bens_token = store.new_token('dana', 'laptop'), store.new_token('ben', 'ci')
                dropped = store.new_token('dana', 'dropped')
                store.drop_token('dana', dropped['id'])
                clock.forward(HOUR)
                store.session(danas)
                store.token_owner(token['token'])
                for call in (
                    lambda: wrong_try(store, 'dana', '10.0.0.1'), lambda: wrong_try(store, 'ghost', '10.0.0.1'),
                    lambda: store.join('wrong', 'A', 5), lambda: store.session('wrong'),
                    lambda: store.token_owner('wrong'), lambda: store.look('wrong'),
                ):
                    call()
                secrets_seen += [
                    used_invite, open_invite, dead_invite, erins_invite, danas, erins, bens, ended, signed_in,
                    token['token'], bens_token['token'], dropped['token'], token['token'][4:],
                ]
        finally:
            logging.getLogger().removeHandler(handler)
        check('quiet: the store prints nothing and logs nothing', said.getvalue() == '' and logged.getvalue() == '',
              (said.getvalue(), logged.getvalue()))
        source = (HERE / 'accounts.py').read_text()
        check('quiet: accounts.py has no print, no logging, and none of the web or async parts',
              not re.search(r'\bprint\(|\bsys\.std|\b(logging|warnings|starlette|asyncio|httpx|uvicorn)\b', source))

        paths = sorted(Path(folder).iterdir())
        check('files: the five state files and nothing else, no temporary file left behind',
              [path.name for path in paths] == sorted(f'{stem}.json' for stem in FILES), [path.name for path in paths])
        modes = {path.name: oct(stat.S_IMODE(path.stat().st_mode)) for path in paths}
        check('files: each is readable and writable by its owner only', set(modes.values()) == {'0o600'}, modes)
        texts = {path.name: path.read_text() for path in paths}
        check('files: each is plain JSON, laid out to be read',
              all(isinstance(json.loads(text), dict) and text.count('\n') > 2 and text.endswith('\n')
                  for text in texts.values()))
        found = [(name, secret[:6]) for name, text in texts.items() for secret in secrets_seen if secret in text]
        check('files: no password, code, session value or token is in any of them',
              found == [] and len(secrets_seen) == 16, found)
        check('files: what is there instead is the SHA-256 of each one still in use',
              all(sha(value) in texts['sessions.json'] for value in (danas, erins, bens, signed_in))
              and all(sha(value) in texts['tokens.json'] for value in (token['token'], bens_token['token']))
              and all(sha(value) in texts['invites.json'] for value in (open_invite, dead_invite, erins_invite))
              and sha(used_invite) not in texts['invites.json'] and sha(ended) not in texts['sessions.json']
              and sha(dropped['token']) not in texts['tokens.json'])
        on_file = json.loads(texts['accounts.json'])
        check('files: accounts.json is name -> password hash, when it was made, and the addresses signed in from',
              {name: {k: v for k, v in entry.items() if k != 'known'} for name, entry in on_file.items()} == {
                  'dana': {'password': HASH, 'created': on_file['dana']['created']},
                  'erin': {'password': OTHER_HASH, 'created': on_file['erin']['created']},
              } and all(isinstance(entry['known'], list) and len(entry['known']) <= 5 for entry in on_file.values()) and all(ISO.fullmatch(entry['created']) for entry in json.loads(texts['accounts.json']).values()))
        check('files: every time in them is UTC text',
              all(ISO.fullmatch(value) for name in ('sessions', 'tokens', 'invites')
                  for entry in kept(folder, name).values() for field, value in entry.items()
                  if field in ('started', 'used', 'created', 'expires', 'made', 'last_used') and value is not None))
        check('files: projects.json is the shared projects', kept(folder, 'projects') == projects)

        stale = Path(folder) / 'sessions.json.tmp'
        stale.write_text('left by a crash')
        stale.chmod(0o644)
        store.start_session('ben')
        check('files: a temporary file left by a crash is written over, and the result is still the owner\'s alone',
              not stale.exists() and oct(stat.S_IMODE((Path(folder) / 'sessions.json').stat().st_mode)) == '0o600'
              and isinstance(kept(folder, 'sessions'), dict))

        # ---- a second store on the same folder: what a restart of the hub sees
        clock.forward(DAY)
        late_invite = code_for(store, 'alex', ACME)
        before = {path.name: path.read_bytes() for path in sorted(Path(folder).iterdir())}
        new_projects, new_people = {}, set()
        again = Accounts(Path(folder), new_projects, new_people, reserved=('pm',), clock=clock)
        check('restart: loading writes nothing',
              before == {path.name: path.read_bytes() for path in sorted(Path(folder).iterdir())})
        check('restart: there is no setup code once there is an account',
              again.setup_code is None and again.look(secrets_seen[2]) is None
              and again.join(secrets_seen[2], 'finn', HASH) == {'ok': False, 'error': 'code'})
        check('restart: the accounts are back', again.has('dana') and again.has('erin') and not again.has('ben'))
        check('restart: every account is put into the shared people', new_people == {'dana', 'erin'})
        check('restart: the projects are back, put into the shared dict',
              new_projects == projects and new_projects is not projects
              and new_projects['night-shift'] == {'manager': 'erin', 'members': ['dana']}
              and new_projects[ACME]['members'] == ['ben', 'chloe', 'erin'])
        check('restart: passwords still sign in',
              again.signin_begin('dana', '10.0.0.1')['stored'] == HASH
              and isinstance(again.signin_end('dana', '10.0.0.1', True), str)
              and again.signin_begin('erin', '10.0.0.1')['stored'] == OTHER_HASH
              and isinstance(again.signin_end('erin', '10.0.0.1', True), str))
        check('restart: sessions of accounts survive, and one that was ended stays ended',
              again.session(danas) == 'dana' and again.session(ended) is None)
        check('restart: tokens survive, with when they were last used',
              again.token_owner(token['token']) == 'dana' and again.token_owner(dropped['token']) is None
              and [t['label'] for t in again.tokens('dana')] == ['laptop']
              and again.tokens('dana')[0]['id'] == token['id']
              and again.tokens('dana')[0]['created'] == token['created']
              and again.tokens('dana')[0]['expires'] == token['expires'])
        check('restart: a demo member the hub no longer lists has no session or token',
              again.session(bens) is None and again.token_owner(bens_token['token']) is None)
        check('restart: invites survive',
              again.look(erins_invite) == {'kind': 'project', 'project': 'night-shift', 'by': 'erin', 'for': ''}
              and again.look(open_invite) == {'kind': 'project', 'project': ACME, 'by': 'alex', 'for': ''}
              and again.look(used_invite) is None)
        joined = again.join(open_invite, 'finn', HASH)
        check('restart: ...and still work, once',
              joined == {'ok': True, 'name': 'finn', 'project': ACME} and 'finn' in new_people
              and new_projects[ACME]['members'] == ['ben', 'chloe', 'erin', 'finn']
              and again.join(open_invite, 'gwen', HASH) == {'ok': False, 'error': 'code'})
        clock.forward(2 * DAY)
        check('restart: times survive: an invite made 3 days ago has ended, one made 2 days ago has not',
              again.look(dead_invite) is None and again.look(erins_invite) is None
              and again.look(late_invite) is not None)
        clock.forward(4 * DAY - HOUR - 1)
        check('restart: a session not used since before the restart still works a second short of 7 days',
              again.session(erins) == 'erin')
        clock.forward(1)
        check('restart: ...and another like it has ended at 7 days, while one used since carries on',
              again.session(signed_in) is None and again.session(danas) == 'dana')

        # ---- a third, given the demo roster as hub.py would: the file is the truth about projects in it
        demo_projects, demo_people = roster()
        demo_projects['brand-new'] = {'manager': 'ben', 'members': []}
        third = Accounts(Path(folder), demo_projects, demo_people, reserved=('pm',), clock=clock)
        check('restart: given the demo roster, the saved projects win and a project only the roster has stays',
              demo_projects[ACME]['members'] == ['ben', 'chloe', 'erin', 'finn'] and 'night-shift' in demo_projects
              and demo_projects['brand-new'] == {'manager': 'ben', 'members': []}
              and demo_people == {'alex', 'ben', 'chloe', 'dana', 'erin', 'finn'} and third.has('finn')
              and not third.has('ben'))
        check('restart: wrong tries are not kept across a restart',
              all('stored' in wrong_try(third, 'dana', '10.5.5.5') for _ in range(5))
              and 'wait' in third.signin_begin('dana', '10.5.5.5')
              and 'stored' in Accounts(Path(folder), *roster(), clock=clock).signin_begin('dana', '10.5.5.5'))

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, _ = fresh(folder)
        same_projects, same_people, members = projects, people, projects[ACME]['members']
        store.join(store.setup_code, 'dana', HASH)
        store.join(code_for(store, 'alex', ACME), 'erin', HASH)
        store.accept(code_for(store, 'chloe', BILLING), 'dana')
        store.create_project('dana', 'night-shift')
        store.remove_member('alex', ACME, 'ben')
        check('shared: projects and people are the very objects the store was given, changed in place',
              projects is same_projects and people is same_people and store._projects is same_projects
              and store._people is same_people and projects[ACME]['members'] is members
              and people == {'alex', 'ben', 'chloe', 'dana', 'erin'} and members == ['chloe', 'erin']
              and projects[BILLING]['members'] == ['alex', 'dana'] and 'night-shift' in projects)

    for stem in FILES:
        for why, text in (('is not JSON', '{"dana": '), ('is empty', ''), ('is not what the hub writes', '[1, 2]'),
                          ('has an entry of the wrong shape',
                           '{"dana": {"password": 5, "name": 5, "project": [], "manager": 5}}'),
                          ('is not text', b'\xff\xfe\x00')):
            with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
                path = Path(folder) / f'{stem}.json'
                path.write_bytes(text if isinstance(text, bytes) else text.encode())
                error = raised(lambda: fresh(folder))
                check(f'damaged: {stem}.json that {why} stops the start, and is left as it was',
                      isinstance(error, ValueError) and f'{stem}.json' in str(error)
                      and path.read_bytes() == (text if isinstance(text, bytes) else text.encode())
                      and [p.name for p in Path(folder).iterdir()] == [f'{stem}.json'], repr(error))
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, *_ = with_account(folder)
        value = store.start_session('dana')
        path = Path(folder) / 'sessions.json'
        path.write_text(path.read_text()[:-20])
        error = raised(lambda: fresh(folder))
        check('damaged: the error says which file and nothing of what is in it',
              isinstance(error, ValueError) and 'sessions.json' in str(error) and sha(value)[:12] not in str(error)
              and error.__context__ is None and error.__cause__ is None and not hasattr(error, 'doc'), repr(error))
        path.write_text('{"%s": {"name": "dana", "started": "yesterday", "used": "2026-12-01T00:00:00Z"}}' % sha(value))
        check('damaged: a time that cannot be read stops the start too',
              isinstance(raised(lambda: fresh(folder)), ValueError))
        path.unlink()
        absurd = {'dana': {'password': 'scrypt$9999999$8$3$AAAA$AAAA', 'created': '2026-12-01T00:00:00Z'}}
        (Path(folder) / 'accounts.json').write_text(json.dumps(absurd))
        store, *_ = fresh(folder)
        begun = store.signin_begin('dana', '10.0.0.1')
        started = time.perf_counter()
        check('damaged: a password hash with absurd numbers loads, and is simply never right',
              store.has('dana') and verify_password(begun['stored'], PASSWORD) is False
              and time.perf_counter() - started < 0.1)
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        missing = Path(folder) / 'not' / 'made' / 'yet'
        store, *_ = fresh(missing)
        check('files: a state folder that is not there yet is made, and starts empty',
              missing.is_dir() and store.setup_code is not None and store.join(store.setup_code, 'dana', HASH)['ok'])


# -------------------------------------------------------- whatever is sent


def wrong_types() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        store, projects, people, clock = with_account(folder)
        code = code_for(store, 'alex', ACME)
        session, token = store.start_session('dana'), store.new_token('dana', 'laptop')
        before = (json.dumps(projects, sort_keys=True), set(people))

        def quiet(name: str, calls, fine) -> None:
            """Every call returns, and what it returns is the "no" for that method."""
            errors, off = [], []
            for call in calls:
                try:
                    answer = call()
                except Exception as error:  # noqa: BLE001  the check is that there is none
                    errors.append(repr(error)[:120])
                    continue
                if not fine(answer):
                    off.append(repr(answer)[:120])
            check(name, not errors and not off, (errors[:3], off[:3]))

        def refused(answer) -> bool:
            return isinstance(answer, dict) and answer.get('ok') is False and isinstance(answer.get('error'), str)

        one = [(a,) for a in ODD]
        two = [(a, b) for a in ODD for b in ODD]
        three = [(a, b, c) for a in ODD for b in ODD for c in ODD]
        quiet('odd: has', [lambda a=a: store.has(*a) for a in one], lambda r: r is False)
        quiet('odd: look', [lambda a=a: store.look(*a) for a in one], lambda r: r is None)
        quiet('odd: invite', [lambda a=a: store.invite(*a) for a in two]
              + [lambda a=a: store.invite('alex', a) for a in ODD] + [lambda a=a: store.invite(a, ACME) for a in ODD],
              lambda r: r is None)
        quiet('odd: join', [lambda a=a: store.join(*a) for a in three]
              + [lambda a=a: store.join(code, a, HASH) for a in ODD]
              + [lambda a=a: store.join(code, 'finn', a) for a in ODD]
              + [lambda a=a: store.join(a, 'finn', HASH) for a in ODD], refused)
        quiet('odd: open_invites', [lambda a=a: store.open_invites(*a) for a in two]
              + [lambda a=a: store.open_invites('alex', a) for a in ODD], lambda r: r is None)
        quiet('odd: cancel_invite', [lambda a=a: store.cancel_invite(*a) for a in three]
              + [lambda a=a: store.cancel_invite('alex', ACME, a) for a in ODD], lambda r: r is False)
        quiet('odd: arrive', [lambda a=a: store.arrive(*a) for a in two]
              + [lambda a=a: store.arrive(code, a) for a in ODD] + [lambda a=a: store.arrive(a, 'finn') for a in ODD],
              refused)
        quiet('odd: accept', [lambda a=a: store.accept(*a) for a in two]
              + [lambda a=a: store.accept(code, a) for a in ODD] + [lambda a=a: store.accept(a, 'dana') for a in ODD],
              refused)
        quiet('odd: create_project', [lambda a=a: store.create_project(*a) for a in two]
              + [lambda a=a: store.create_project('dana', a) for a in ODD]
              + [lambda a=a: store.create_project(a, 'fine-id') for a in ODD], refused)
        quiet('odd: remove_member', [lambda a=a: store.remove_member(*a) for a in three]
              + [lambda a=a: store.remove_member('alex', ACME, a) for a in ODD]
              + [lambda a=a: store.remove_member('alex', a, 'ben') for a in ODD]
              + [lambda a=a: store.remove_member(a, ACME, 'ben') for a in ODD], lambda r: r is False)
        check('odd: none of that used the code, or changed a project or who is on the hub',
              store.look(code) is not None and (json.dumps(projects, sort_keys=True), set(people)) == before
              and not store.has('finn'))

        quiet('odd: signin_begin', [lambda a=a: store.signin_begin(*a) for a in two]
              + [lambda a=a: store.signin_begin('dana', a) for a in ODD],
              lambda r: isinstance(r, dict) and (set(r) == {'wait'} and type(r['wait']) is int and r['wait'] >= 1
                                                 or set(r) == {'stored', 'known'} and isinstance(r['stored'], str) and type(r['known']) is bool))
        quiet('odd: signin_end', [lambda a=a: store.signin_end(*a) for a in three]
              + [lambda a=a: store.signin_end(a, '10.0.0.1', True) for a in ODD]
              + [lambda a=a: store.signin_end('dana', '10.7.7.7', a) for a in ODD if a is not True],
              lambda r: r is None)
        quiet('odd: start_session', [lambda a=a: store.start_session(*a) for a in one], lambda r: r is None)
        quiet('odd: session', [lambda a=a: store.session(*a) for a in one], lambda r: r is None)
        quiet('odd: end_session', [lambda a=a: store.end_session(*a) for a in one], lambda r: r is None)
        quiet('odd: end_sessions', [lambda a=a: store.end_sessions(*a) for a in two]
              + [lambda a=a: store.end_sessions(a) for a in ODD], lambda r: r is None)
        quiet('odd: set_password', [lambda a=a: store.set_password(*a) for a in three]
              + [lambda a=a: store.set_password('dana', a) for a in ODD]
              + [lambda a=a: store.set_password(a, HASH) for a in ODD], lambda r: r is False)
        check('odd: none of that ended a real session or changed a password',
              store.session(session) == 'dana' and kept(folder, 'accounts')['dana']['password'] == HASH)
        quiet('odd: end_sessions with an odd thing to keep ends them all, without an error',
              [lambda a=a: store.end_sessions('ben', a) for a in ODD], lambda r: r is None)
        quiet('odd: set_password with an odd thing to keep still changes the password',
              [lambda a=a: store.set_password('dana', HASH, a) for a in ODD], lambda r: r is True)

        quiet('odd: new_token for an odd name', [lambda a=a: store.new_token(*a) for a in two], lambda r: r is None)
        quiet('odd: new_token with an odd label', [lambda a=a: store.new_token('ben', a) for a in ODD[:9]],
              lambda r: isinstance(r, dict) and isinstance(r['label'], str) and len(r['label']) <= 60)
        quiet('odd: tokens', [lambda a=a: store.tokens(*a) for a in one], lambda r: r == [])
        quiet('odd: invite for an odd someone', [lambda a=a: store.invite('chloe', BILLING, a) for a in ODD],
              lambda r: isinstance(r, dict) and isinstance(r['for'], str) and len(r['for']) <= 60)
        quiet('odd: drop_token', [lambda a=a: store.drop_token(*a) for a in two]
              + [lambda a=a: store.drop_token('dana', a) for a in ODD], lambda r: r is False)
        quiet('odd: token_info', [lambda a=a: store.token_info(*a) for a in one], lambda r: r is None)
        quiet('odd: token_owner', [lambda a=a: store.token_owner(*a) for a in one], lambda r: r is None)
        check('odd: none of that dropped a real token', store.token_owner(token['token']) == 'dana')
        quiet('odd: password_problem', [lambda a=a: password_problem(*a) for a in two],
              lambda r: r is None or isinstance(r, str))
        quiet('odd: verify_password', [lambda a=a: verify_password(*a) for a in two], lambda r: r is False)

        long_time = time.perf_counter()
        huge = 'x' * 20_000_000
        for call in (lambda: store.session(huge), lambda: store.token_owner(huge), lambda: store.look(huge),
                     lambda: store.join(huge, huge, huge), lambda: store.arrive(huge, huge),
                     lambda: store.invite('alex', ACME, huge), lambda: store.cancel_invite('alex', ACME, huge),
                     lambda: store.accept(huge, huge), lambda: store.has(huge),
                     lambda: store.signin_begin(huge, huge), lambda: store.signin_end(huge, huge, False),
                     lambda: store.new_token('dana', huge), lambda: store.create_project('dana', huge),
                     lambda: store.invite('alex', huge), lambda: store.remove_member('alex', huge, huge),
                     lambda: store.drop_token('dana', huge), lambda: store.end_session(huge),
                     lambda: store.set_password('dana', huge, huge), lambda: verify_password(huge, huge),
                     lambda: password_problem(huge, huge)):
            call()
        check('odd: 20 MB of text where a name, code or token goes is turned away at once',
              time.perf_counter() - long_time < 0.5,
              f'{time.perf_counter() - long_time:.3f}s')

    with tempfile.TemporaryDirectory(prefix='hub-accounts-') as folder:
        projects, people = roster()
        one_word = Accounts(Path(folder), projects, people, reserved='pm')
        check('odd: reserved given as one word, not a list, reserves that word',
              one_word.create_project('ben', 'pm') == {'ok': False, 'error': 'name'}
              and one_word.create_project('ben', 'pp') == {'ok': True, 'id': 'pp'})


GROUPS = [names_and_passwords, hashing, setup, invites, open_invites, arriving, projects_and_members, signing_in,
          sessions, tokens, managing_tokens, files_and_restart, wrong_types]


if __name__ == '__main__':
    for group in GROUPS:
        try:
            group()
        except Exception:  # noqa: BLE001  a crash is a failed run, and should say where
            traceback.print_exc()
            failed += 1
            print(f'FAIL  {group.__name__} stopped early (see the error above)')
    check('state: the real hub/hub_state was not touched', fingerprint(REAL_STATE) == REAL_BEFORE)
    print(f'\n{passed} passed, {failed} failed')
    sys.exit(1 if failed else 0)
