"""Live questions to people's information agents.

Each person runs an information agent on their own machine (agent/). It reads
one project folder and answers a question with "findings": quoted lines and
commit subjects, each with where it came from. The agent dials out to the hub
and stays connected; the hub passes questions down that line. Nothing ever
connects in to anyone's machine.

    hub -> agent   {"type":"ask","id":"…","from":"ben","mode":"ask"|"check","question":"…"}
    agent -> hub   {"type":"hello","agent":"…","folder":"…","files":212,"never_read":3,
                    "shares":"all"|"some"|"nothing","shares_id":"…"}      (sent again when it changes)
    agent -> hub   {"type":"answer","id":"…","status":"found"|"nothing"|"private","findings":[…],"left_out":0,
                    "written":{"text":"…","cites":[1,3],"model":"…"}}      (written is optional)

Before either rule below comes how often: an asker has a budget of questions a
minute and an hour, and a smaller one for each person asked. It is counted
before anything about the project is looked at, so "slow down" says nothing
about which people or projects exist, and a question that goes on to be
refused has used the budget too.

What the hub enforces, in this order:

    1. Who may ask. Asker and target must both be on the project. This is
       decided before anything is sent to an agent, and every "no" is the same
       reply, so it says nothing about which people or projects exist.
    2. What comes back. An agent's reply is never passed on as it arrived. Each
       finding is rebuilt from a short list of known fields, each checked for
       type and size, and any finding that looks like it holds a secret is
       dropped. The agent runs the same secret check before sending
       (agent/src/filter.rs); this is the second look. How many were dropped is
       never told to the asker: that number changes with the question, so it
       could be used to guess at a secret a piece at a time. `left_out` in a
       reply is always 0, and the hub's own count goes only into the history
       shown to the owner of the agent that was asked.
       `written` is prose from a model on the owner's machine, the least
       trustworthy thing the hub receives: one wrong field, a secret, or a
       citation of a finding the hub dropped, and it goes while the findings stay.
    3. What an agent may send at all. Every frame must be a JSON object of a
       known type, a hello must have the right fields, and there is a ceiling
       on frames a minute for each agent key. Anything else closes the line.
       A text field over 2,000 characters is dropped before it is read.

An agent that is offline (or silent for 20 seconds) is answered for from the
last saved answer to the same question, if it is under 7 days old; if there is
none, the question is held and delivered when the agent comes back.

An agent whose owner shares nothing answers "private". That is not "nothing
found", and is never shown as it. What an owner shares is decided and kept to
on their own machine (agent/src/share.rs). When it changes, saved answers from
before are dropped, so nothing that is no longer shared is given out again.

Kept in the state folder as plain JSON, so anyone can open it and see:
    agents.json        agent keys, as SHA-256 only: the hub cannot give a key back
    live_saved.json    the last answer to each question, per agent and project
    live_held.json     questions waiting for an agent, and their answers once in
    live_history.json  who asked whose agent what, newest last, at most 200 per asker and agent

Every ceiling on what is kept is counted for one asker, so what a member asks
can only ever push out that same member's own older records.

The budgets are in memory only. A restart forgets them, which errs towards
letting people work.
"""

import asyncio
import hashlib
import json
import math
import os
import re
import secrets
import time

from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from starlette.websockets import WebSocketDisconnect

from rules import find_secret, plain, same_secret


MAX_QUESTION_CHARS = 500  # the agent cuts at the same length (agent/src/link.rs)
ASK_TIMEOUT_S = 20
CODE_TTL_S = 15 * 60
CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'  # no 0/O or 1/l/I: codes get typed

MAX_FINDINGS = 8
MAX_PATH_CHARS = 200
MAX_EXCERPT_CHARS = 400
MAX_PLACE_CHARS = 80
MAX_SUBJECT_CHARS = 200
MAX_LINE = 10_000_000
# A text field longer than this, as it arrived, is dropped without being read. Cleaning and
# the secret check both take time for every character, on the hub's one event loop; the
# longest honest field is an excerpt of a few lines.
MAX_RAW_CHARS = 2000
MAX_NAME_CHARS = 64  # names echoed back in a refusal, and kept in history
MAX_HELLO_CHARS = 255  # a folder's name can be as long as a file name; what is shown is cut to 64
MAX_WRITTEN_CHARS = 600

# What is kept, each counted for one asker: a member who asks a great deal pushes out
# their own oldest records and nobody else's.
MAX_HISTORY_PER_PAIR = 200  # history entries for one asker's questions to one person's agent
MAX_SAVED_PER_ASKER = 200  # saved answers to questions one asker was the first to ask
SAVED_TTL_S = 7 * 24 * 60 * 60
MAX_WAITING_PER_ASKER = 10  # held questions of one asker that have no answer yet, across every agent
MAX_ANSWERED_PER_ASKER = 20  # ...and those that have one, kept for the asker to collect
# The same two for what the main agent asked on someone's behalf. One question to it is several here,
# so they are counted apart: it must not push out what its asker asked by hand.
MAX_WAITING_VIA_MAIN = MAX_ANSWERED_VIA_MAIN = 30
MAX_CODES_PER_MEMBER = 5  # unused connect codes one person can hold at a time
REPLACED = 4000  # close code for a line that a newer one took over
BROKE_THE_RULES = 1008  # close code for a line that sent what an agent never sends

# The budgets. Each Live reads them when it is made, and keeps them as Budget
# objects whose `limit` and `window_s` a test can shorten.
MINUTE_S, HOUR_S = 60, 60 * 60
ASKS_PER_MINUTE = 30  # per asker, across ask and check; a check counts once per teammate asked
ASKS_PER_HOUR = 300
ASKS_PER_TARGET_PER_MINUTE = 10  # per asker, to one person's agent
CLAIM_WINDOW_S = 10 * 60
CLAIMS_PER_ADDRESS = 10  # wrong connect codes from one client address before it is told to wait
CLAIMS_OVERALL = 100  # ...and from everywhere together
# An honest agent sends one hello, then one answer per question. 120 a minute is
# more than a dozen people asking it as fast as their own budgets allow. Counted for
# the agent's key, not for the connection: dialling again does not start the count over.
AGENT_MESSAGES_PER_MINUTE = 120

PRIVATE = 'private'  # what an agent answers when its owner shares nothing
SHARES = ('all', 'some', 'nothing')
SHARES_ID = re.compile(r'[0-9A-Za-z]{0,64}')

DAY = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
SHA = re.compile(r'[0-9a-fA-F]{7,40}')
DRIVE = re.compile(r'[A-Za-z]:')
MODEL = re.compile(r'[A-Za-z0-9._:-]{1,64}')
CODE = re.compile(f'[{CODE_ALPHABET}]{{4}}-[{CODE_ALPHABET}]{{4}}')
MOMENT = '%Y-%m-%dT%H:%M:%SZ'


def now() -> str:
    return datetime.now(UTC).strftime(MOMENT)


def age_s(moment) -> float:
    """Seconds since a time written by now(). One that cannot be read counts as
    infinitely old, so a damaged entry is treated as expired, not as fresh."""
    try:
        then = datetime.strptime(moment, MOMENT).replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return math.inf
    return (datetime.now(UTC) - then).total_seconds()


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def normal(question: str) -> str:
    """Two questions are "the same" if they differ only in case and spacing."""
    return ' '.join(question.casefold().split())


SIMILAR = 0.6  # how much of the longer question two questions must share to count as similar
FILLER = frozenset(
    'the and for are was were has have had did does with this that from what when where which who why how '
    'any anyone anything about into our your you his her their there been being some tried'.split()
)


def telling_words(question: str) -> frozenset[str]:
    """The words of a question that say what it is about, for finding a similar one."""
    return frozenset(w for w in re.findall(r'\w{3,}', question.casefold()) if w not in FILLER)


def load(path: Path, default):
    return json.loads(path.read_text()) if path.exists() else default


def load_or_set_aside(path: Path, default):
    """The same, for a file the hub can run without: one that is not JSON (an empty one, after a full
    disk) is renamed and reported, and does not stop the hub for everybody."""
    try:
        return load(path, default)
    except ValueError:
        path.replace(path.with_name(path.name + '.damaged'))
        print(f'{path} could not be read. It is now {path.name}.damaged, and the hub goes on without it.', flush=True)
        return default


def store(path: Path, data) -> None:
    """Write the whole file beside the old one, then swap, so a crash never leaves half a file."""
    fresh = path.with_name(path.name + '.tmp')
    fresh.write_text(json.dumps(data, indent=2) + '\n')
    os.replace(fresh, path)


# ----------------------------------------------------------------- how often


MAX_BUDGET_KEYS = 20_000  # the most keys one Budget holds


class Budget:
    """At most `limit` events in any `window_s` seconds, for each key. In memory."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit, self.window_s = limit, window_s
        self._spent: dict[object, deque[float]] = {}  # key -> when, oldest first
        self._swept = time.monotonic()

    def wait(self, key, cost: int = 1) -> float:
        """Seconds until `cost` more would fit for this key; 0 if they fit now. Counts nothing."""
        recent = self._recent(key)
        over = len(recent) + self._capped(cost) - self.limit
        if over <= 0:
            return 0.0
        if over > len(recent):
            return float(self.window_s)  # a budget of nothing: waiting will not make it fit
        return max(recent[over - 1] + self.window_s - time.monotonic(), 0.001)

    def spend(self, key, cost: int = 1) -> None:
        self._sweep()
        if len(self._spent) >= MAX_BUDGET_KEYS and key not in self._spent:
            # Keys are partly what strangers send (an address, a name). Past the ceiling the
            # stale ones go at once and, if that is not enough, the oldest half: that forgets
            # some counts early rather than letting the table grow without end.
            self._sweep(now=True)
            if len(self._spent) >= MAX_BUDGET_KEYS:
                for stale in list(self._spent)[: MAX_BUDGET_KEYS // 2]:
                    del self._spent[stale]
        self._spent[key] = self._recent(key)
        self._spent[key].extend([time.monotonic()] * self._capped(cost))

    def _capped(self, cost: int) -> int:
        """One request never costs more than the whole budget. A check on a project of 40 people
        would otherwise cost more than a minute allows and could never run; this way it takes
        the whole minute's budget, once that is free. (A limit of 0 still lets nothing through.)"""
        return min(cost, max(self.limit, 1))

    def _recent(self, key) -> deque[float]:
        """This key's events still inside the window, oldest first. Looking does not make a key."""
        times = self._spent.get(key)
        if times is None:
            return deque()
        while times and times[0] <= time.monotonic() - self.window_s:
            times.popleft()
        return times

    def _sweep(self, now: bool = False) -> None:
        """Once a window (or `now`), drop the keys with nothing recent. Keys are partly what callers
        typed (a name to ask, a client address), so without this they would pile up for ever."""
        if not now and time.monotonic() - self._swept < self.window_s:
            return
        self._swept = time.monotonic()
        self._spent = {
            key: times for key, times in self._spent.items() if times and times[-1] > self._swept - self.window_s
        }


def seconds(wait: float) -> int:
    """A wait as whole seconds, never 0: what goes into `retry_after`."""
    return max(1, math.ceil(wait))


# ------------------------------------- what an agent sends is never trusted


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + '…'


def safe_text(value, limit: int, one_line: bool) -> str | None:
    """A quoted text field made fit to pass on, or None if it must not be."""
    # Length first, before anything reads the text (see MAX_RAW_CHARS).
    if not isinstance(value, str) or len(value) > MAX_RAW_CHARS:
        return None
    text = plain(value, one_line)
    # Look at the whole text, before clipping: a cut-off secret is still most of a secret.
    # And look both as it arrived and as it will be shown: invisible characters can split one.
    if find_secret(value) or (text != value and find_secret(text)):
        return None
    return clip(text, limit)


def safe_path(value) -> str | None:
    """A path inside the project folder, or None. A path is never trimmed to fit: a shortened path names a different file."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_PATH_CHARS:
        return None
    # Cleaning would change it: it holds a control or invisible character. Dropped, for the same reason.
    if plain(value, one_line=True) != value:
        return None
    if value[0] in '/\\' or DRIVE.match(value) or '..' in re.split(r'[/\\]', value):
        return None
    return None if find_secret(value) else value


def is_day(value) -> bool:
    return isinstance(value, str) and DAY.fullmatch(value) is not None


def clean_file(raw: dict) -> dict | None:
    path, line = safe_path(raw.get('path')), raw.get('line')
    excerpt = safe_text(raw.get('excerpt'), MAX_EXCERPT_CHARS, one_line=False)
    # `type(...) is int` because True is an int to isinstance.
    if path is None or excerpt is None or type(line) is not int or not 0 <= line <= MAX_LINE:
        return None
    if not is_day(raw.get('modified')):
        return None
    finding = {'kind': 'file', 'path': path, 'line': line, 'modified': raw['modified'], 'excerpt': excerpt}
    # In a Word, Excel, PowerPoint or PDF file: page 4, slide 2, sheet "Costs", row 12.
    if raw.get('place') is not None:
        place = safe_text(raw['place'], MAX_PLACE_CHARS, one_line=True)
        if place is None:
            return None
        if place.strip():
            finding['place'] = place.strip()
    return finding


def clean_commit(raw: dict) -> dict | None:
    sha, dead_end = raw.get('sha'), raw.get('dead_end')
    subject = safe_text(raw.get('subject'), MAX_SUBJECT_CHARS, one_line=True)
    if not isinstance(sha, str) or not SHA.fullmatch(sha) or subject is None or type(dead_end) is not bool:
        return None
    if not is_day(raw.get('date')):
        return None
    return {'kind': 'commit', 'sha': sha.lower(), 'date': raw['date'], 'subject': subject, 'dead_end': dead_end}


CLEANERS = {'file': clean_file, 'commit': clean_commit}


def clean_finding(raw) -> dict | None:
    """One finding rebuilt from the fields we know; None if any of them is off.
    Building a new dict, rather than deleting bad keys, is what drops unknown fields."""
    if not isinstance(raw, dict) or not isinstance(raw.get('kind'), str):
        return None
    cleaner = CLEANERS.get(raw['kind'])
    return cleaner(raw) if cleaner else None


def clean_findings(raw) -> tuple[list[dict], int, list[int | None]]:
    """(findings fit to pass on, how many were dropped, where each one that arrived went).
    The first 8 good ones are kept. The third value has one entry per finding as sent:
    its number among the kept ones, counting from 1, or None if it was dropped. That
    is what a written answer's citations are checked and renumbered by."""
    kept, dropped, places = [], 0, []
    for item in raw if isinstance(raw, list) else []:
        finding = clean_finding(item) if len(kept) < MAX_FINDINGS else None
        if finding is None:
            dropped += 1
        else:
            kept.append(finding)
        places.append(None if finding is None else len(kept))
    return kept, dropped, places


def clean_written(raw, places: list[int | None]) -> tuple[dict | None, int]:
    """(the written answer fit to pass on, or None; 1 if it was dropped for holding a secret).

    All or nothing, unlike findings: half a summary, or one citing something the
    reader cannot see, is worse than none. `places` is from clean_findings."""
    # Length before anything reads the text, as for every other text field (see MAX_RAW_CHARS).
    if not isinstance(raw, dict) or not isinstance(raw.get('text'), str) or len(raw['text']) > MAX_RAW_CHARS:
        return None, 0
    # One line: a short summary needs no layout, and no later reader has to wonder what a line break means.
    text = ' '.join(plain(raw['text'], one_line=True).split())
    if find_secret(raw['text']) or (text != raw['text'] and find_secret(text)):
        return None, 1
    model, cites = raw.get('model'), raw.get('cites')
    if not text or not isinstance(model, str) or not MODEL.fullmatch(model) or find_secret(model):
        return None, 0
    if not isinstance(cites, list) or not 0 < len(cites) <= len(places):
        return None, 0
    # `type(...) is int` because True is an int to isinstance.
    if not all(type(n) is int and 1 <= n <= len(places) for n in cites):
        return None, 0
    moved = [places[n - 1] for n in cites]
    if None in moved:  # it leans on a finding the hub would not pass on
        return None, 0
    return {'text': clip(text, MAX_WRITTEN_CHARS), 'cites': sorted(set(moved)), 'model': model}, 0


def clean_answer(message: dict) -> tuple[list[dict], int, dict | None]:
    """(findings, how many things the hub held back, written or None) from an agent's answer.
    Its own "status" is ignored, but for "private" (see _heard): whether it found anything is decided by what survives the
    cleaning. So is its own `left_out`: the agent now always sends 0, and a number from a
    program the hub does not trust has no place in what the hub says. The count returned
    is for the agent's owner only (see _record and history_for)."""
    findings, dropped, places = clean_findings(message.get('findings'))
    written, hidden = clean_written(message.get('written'), places)
    return findings, dropped + hidden, written


def clean_hello(message: dict) -> dict | None:
    """What an agent says about itself, shown to its project. None if a field is missing,
    of the wrong type or far too long; text that passes gets the same distrust as findings."""
    words = [message.get('agent'), message.get('folder')]
    numbers = [message.get('files'), message.get('never_read')]
    if not all(isinstance(word, str) and len(word) <= MAX_HELLO_CHARS for word in words):
        return None
    if not all(type(number) is int and 0 <= number <= MAX_LINE for number in numbers):
        return None
    # An agent from before there was a choice says neither: its owner connected the whole folder.
    shares, shares_id = message.get('shares', 'all'), message.get('shares_id', '')
    if shares not in SHARES or not isinstance(shares_id, str) or not SHARES_ID.fullmatch(shares_id):
        return None
    agent, folder = (safe_text(word, MAX_NAME_CHARS, one_line=True) or '' for word in words)
    return {'agent': agent, 'folder': folder, 'files': numbers[0], 'never_read': numbers[1], 'shares': shares, 'shares_id': shares_id}


def clean_question(question) -> str | None:
    """One line of plain text, cut at 500. It is stored, shown, and sent down to an agent
    whose owner may be watching it scroll past in a terminal."""
    if not isinstance(question, str):
        return None
    return plain(question, one_line=True).strip()[:MAX_QUESTION_CHARS].strip() or None


def short_name(value) -> str:
    """Something the asker typed where a name goes, fit to echo back and to keep."""
    return plain(str(value), one_line=True).strip()[:MAX_NAME_CHARS]


def refused(to, project) -> dict:
    """The one reply to every question that may not be asked. It echoes only what the asker typed."""
    return {'status': 'refused', 'to': short_name(to), 'project': short_name(project), 'findings': [], 'left_out': 0}


def slow_down(to, project, wait: float) -> dict:
    """The one reply to a question over the asker's budget. Like a refusal, it echoes only what the asker typed."""
    return {
        'status': 'slow_down', 'to': short_name(to), 'project': short_name(project),
        'findings': [], 'left_out': 0, 'retry_after': seconds(wait),
    }


def shelf_of(entry: dict) -> tuple:
    """Which 200 a history entry counts towards: this asker's questions to this owner's agent.
    Counted for the pair, so a member who asks a great deal pushes out only their own entries,
    and has to put 200 newer questions in front of the owner to push one out of the owner's
    sight. A refused question never had an owner, only a name the asker typed, so it counts
    towards the asker's own refusals; otherwise typing new names would make new shelves without end."""
    return ('refused', entry['asker']) if entry['status'] == 'refused' else ('asked', entry['asker'], entry['owner'])


def code_shaped(code) -> str | None:
    """What was sent as a connect code, if it could be one (7Qd2-mX9v); None for anything else."""
    given = code.strip() if isinstance(code, str) and len(code) <= MAX_NAME_CHARS else ''
    return given if CODE.fullmatch(given) else None


# -------------------------------------------------------- one agent's line


@dataclass(eq=False)
class Line:
    """One agent's open connection to the hub."""

    socket: object  # a Starlette WebSocket, already accepted
    since: str
    hello: dict = field(default_factory=dict)
    waiting: dict[str, asyncio.Future] = field(default_factory=dict)  # question id -> where its answer goes
    sent: set[str] = field(default_factory=set)  # every id sent down this line; nothing else may be answered on it
    catch_up: asyncio.Task | None = None  # delivering held questions


async def hang_up(line: Line, why: str, code: int = REPLACED) -> None:
    try:
        await line.socket.close(code=code, reason=why)
    except Exception:  # noqa: BLE001  already gone is fine; the reader loop tidies up either way
        pass


# ---------------------------------------------------------------- the hub side


class Live:
    """Passes questions to people's information agents and answers for them when they are away.

    `ask` and `check` are what the rest of the hub calls. Everything else here is
    the plumbing behind them: connect codes, agent keys, open lines, the stores.
    """

    def __init__(
        self, manager, members, state_dir: Path,
        timeout_s: float = ASK_TIMEOUT_S, code_ttl_s: float = CODE_TTL_S,
    ) -> None:
        self.manager = manager  # projects.Projects: who is on which project
        # A set is kept as it is given, not copied: the hub adds a name to it when someone joins
        # (accounts.py), and that person must be known here from that moment.
        self.members = members if isinstance(members, set) else set(members)
        self.timeout_s = timeout_s
        self.code_ttl_s = code_ttl_s
        self.saved_ttl_s: float = SAVED_TTL_S
        # How often (see the constants). By asker; by (asker, the name they typed); by client
        # address and overall; by agent key.
        self.asker_budgets = [Budget(ASKS_PER_MINUTE, MINUTE_S), Budget(ASKS_PER_HOUR, HOUR_S)]
        self.target_budget = Budget(ASKS_PER_TARGET_PER_MINUTE, MINUTE_S)
        self.claim_budgets = [Budget(CLAIMS_PER_ADDRESS, CLAIM_WINDOW_S), Budget(CLAIMS_OVERALL, CLAIM_WINDOW_S)]
        self.agent_messages = Budget(AGENT_MESSAGES_PER_MINUTE, MINUTE_S)

        state_dir = Path(state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        self._agents_file = state_dir / 'agents.json'
        self._saved_file = state_dir / 'live_saved.json'
        self._held_file = state_dir / 'live_held.json'
        self._history_file = state_dir / 'live_history.json'
        taken = {path.stem for path in (self._agents_file, self._saved_file, self._held_file, self._history_file)}
        assert not taken & self.members, f'member names clash with hub state files: {taken & self.members}'

        self._agents: dict[str, dict] = load(self._agents_file, {})  # sha256(key) -> {member, project, claimed}
        self._saved: dict[tuple, dict] = {
            (s['to'], s['project'], s['question']): s for s in load(self._saved_file, [])
        }
        self._held: dict[str, dict] = {h['id']: h for h in load(self._held_file, [])}
        self._history: list[dict] = load(self._history_file, [])
        self._codes: dict[str, dict] = {}  # in memory: a restart just means asking for a new code
        self._lines: dict[tuple[str, str], Line] = {}  # (member, project) -> the one open line
        self._closing: set[asyncio.Task] = set()  # lines being hung up in the background

    # ------------------------------------------------------------ who may

    def on_project(self, who, project) -> bool:
        """True only for a known member on an existing project they belong to."""
        return (
            isinstance(who, str) and isinstance(project, str)
            and who in self.members and project in self.manager.projects_of(who)
        )

    def online(self, person: str, project: str) -> bool:
        return (person, project) in self._lines

    def shares_nothing(self, person: str, project: str) -> bool:
        """Known only while their agent is online. False when it is not: then it has to be asked."""
        line = self._lines.get((person, project))
        return line is not None and line.hello.get('shares') == 'nothing'

    def people(self, project: str) -> list[str]:
        info = self.manager.projects[project]
        return [p for p in dict.fromkeys([info['manager'], *info['members']]) if p in self.members]

    # ------------------------------------------------- joining: code -> key

    def new_code(self, member: str, project) -> str | None:
        """A one-time code that lets one agent join as (member, project). None if they are not on it."""
        if not self.on_project(member, project):
            return None
        # A person's newer code for a project replaces their older one, so unused codes cannot pile up.
        self._codes = {
            code: c for code, c in self._codes.items()
            if c['expires'] > time.monotonic() and (c['member'], c['project']) != (member, project)
        }
        # ...and across their projects they hold at most 5: every unused code is one more
        # right answer for someone guessing. Their oldest go first.
        mine = [code for code, c in self._codes.items() if c['member'] == member]
        for code in mine[: max(0, len(mine) + 1 - MAX_CODES_PER_MEMBER)]:
            del self._codes[code]
        code = '-'.join(''.join(secrets.choice(CODE_ALPHABET) for _ in range(4)) for _ in range(2))
        self._codes[code] = {'member': member, 'project': project, 'expires': time.monotonic() + self.code_ttl_s}
        return code

    def wrong_claim(self, address: str) -> int:
        """Count one wrong code, of the right shape, from this client address. 0 while that is within
        the limits, otherwise how many seconds the caller is told to wait; a try that is told to
        wait is not counted.

        Only wrong codes are counted, and only after the code was looked at, so the limits never
        turn away a right code. They used to: ten wrong tries from an address locked every agent
        behind that address out for ten minutes, and on this machine every caller has the one
        address. What that gives up is the brake on guessing; what a guesser is left facing is
        the code itself: 57^8 of them, each good for 15 minutes and for one use."""
        by_address, overall = self.claim_budgets
        wait = by_address.wait(address) or overall.wait('everyone')  # the address first: one cannot use up everyone's
        if wait:
            return seconds(wait)
        by_address.spend(address)
        overall.spend('everyone')
        return 0

    def claim(self, code) -> dict | None:
        """Trade a code for the agent's own key. None for an unknown, used or expired code alike."""
        given = code.strip() if isinstance(code, str) else ''
        # Compared with every code, not looked up, so the time taken says nothing about a near miss.
        match = [kept for kept in self._codes if same_secret(given, kept)]
        entry = self._codes.pop(match[0]) if match else None  # pop: a code works once
        if entry is None or entry['expires'] <= time.monotonic():
            return None
        return self.new_key(entry['member'], entry['project'])

    def new_key(self, member: str, project) -> dict | None:
        """The key one agent holds as (member, project). None if they are not on it. The caller has
        settled who they are: by a connect code (claim), or by the invite they just joined with."""
        if not self.on_project(member, project):
            return None
        token = secrets.token_urlsafe(32)
        # One key per person and project. A new one retires the old key and its
        # line, which is how a lost or replaced machine is cut off.
        self._agents = {
            d: a for d, a in self._agents.items() if (a['member'], a['project']) != (member, project)
        }
        self._agents[digest(token)] = {'member': member, 'project': project, 'claimed': now()}
        store(self._agents_file, self._agents)
        if old := self._lines.pop((member, project), None):
            self._retire((member, project), old, 'this key was replaced')
        return {'token': token, 'member': member, 'project': project}

    def forget_agent(self, member: str, project: str) -> None:
        """Drop one person's agent key for one project and hang up its line: they were taken off it."""
        kept = {d: a for d, a in self._agents.items() if (a['member'], a['project']) != (member, project)}
        if len(kept) != len(self._agents):
            self._agents = kept
            store(self._agents_file, self._agents)
        self._codes = {c: e for c, e in self._codes.items() if (e['member'], e['project']) != (member, project)}
        if old := self._lines.pop((member, project), None):
            self._retire((member, project), old, 'no longer on this project')

    def agent_of(self, token: str) -> tuple[str, str] | None:
        """(member, project) for an agent key, if the key is known and they are still on the project."""
        given = digest(token) if token else ''
        # Compared with every key's hash, not looked up (see claim).
        match = [agent for kept, agent in self._agents.items() if same_secret(given, kept)]
        if match and self.on_project(match[0]['member'], match[0]['project']):
            return match[0]['member'], match[0]['project']
        return None

    # ------------------------------------------------------ the open lines

    async def serve(self, socket, member: str, project: str) -> None:
        """Hold one agent's line until it drops. The caller has checked the key and accepted the socket."""
        key = (member, project)
        line = Line(socket, since=now())
        old, self._lines[key] = self._lines.get(key), line
        if old:
            # One line per (member, project): the newer one wins, because the usual cause is
            # the same agent dialling again after a drop the hub has not noticed yet.
            self._retire(key, old, 'replaced by a newer connection')
        self._catch_up(key)
        try:
            while (message := await socket.receive())['type'] != 'websocket.disconnect':
                if why := self._heard(key, line, message.get('text')):
                    await hang_up(line, why, BROKE_THE_RULES)
                    break
        finally:
            self._gone(key, line)

    def _retire(self, key: tuple[str, str], line: Line, why: str) -> None:
        """Close a line the hub no longer wants, without waiting for it: a dead connection
        can take seconds to give up, and neither its askers nor its replacement should wait."""
        self._gone(key, line)
        closing = asyncio.create_task(hang_up(line, why))
        self._closing.add(closing)  # the loop keeps only weak references to tasks
        closing.add_done_callback(self._closing.discard)

    def _gone(self, key: tuple[str, str], line: Line) -> None:
        if self._lines.get(key) is line:
            del self._lines[key]
        if line.catch_up:
            line.catch_up.cancel()
        for future in line.waiting.values():
            if not future.done():
                future.set_result(None)  # whoever is waiting falls back to "offline" at once

    def _heard(self, key: tuple[str, str], line: Line, text) -> str | None:
        """Take one frame from an agent. Returns why the line must be closed, or None if it may stay.
        The agent is a program with a three-message vocabulary, so anything outside it is not a
        slip to be patient with: it is something else holding the agent's key."""
        if self.agent_messages.wait(key):  # by key: a new connection inherits the count
            return 'too many messages'
        self.agent_messages.spend(key)
        try:
            message = json.loads(text) if isinstance(text, str) else None  # a binary frame has no text
        except (ValueError, RecursionError):
            message = None
        if not isinstance(message, dict):
            return 'not a JSON object'
        if message.get('type') == 'hello':
            hello = clean_hello(message)
            if hello is None:
                return 'a hello with a missing or wrong field'
            line.hello = hello
            self._forget_saved(key, hello['shares_id'])
        elif message.get('type') == 'answer':
            # An answer to a question that was never sent is still ignored, not punished:
            # a late answer can cross a question being dropped.
            self._answer_arrived(key, line, message)
        else:
            return 'a message of an unknown type'
        return None

    def _answer_arrived(self, key: tuple[str, str], line: Line, message: dict) -> None:
        ask_id = message.get('id')
        # An agent can answer only a question that was sent down this very line.
        if not isinstance(ask_id, str) or ask_id not in line.sent:
            return
        reply = PRIVATE if message.get('status') == PRIVATE else clean_answer(message)
        future = line.waiting.get(ask_id)
        if future and not future.done():
            future.set_result(reply)
            return
        # Nobody is waiting any more: it took longer than the timeout, and the question
        # was held under the same id. The late answer still reaches the asker that way.
        held = self._held.get(ask_id)
        if held and held['result'] is None and (held['to'], held['project']) == key:
            self._settle(held, reply)

    def _forget_saved(self, key: tuple[str, str], shares_id: str) -> None:
        """Drop what this agent said while its owner shared something else."""
        old = [k for k, s in self._saved.items() if k[:2] == key and s.get('shares_id', '') != shares_id]
        for k in old:
            del self._saved[k]
        if old:
            store(self._saved_file, list(self._saved.values()))

    async def _exchange(self, line: Line, ask_id: str, asker: str, mode: str, question: str):
        """Send one question down a line and wait. Returns (findings, held back, written), PRIVATE, or
        None if the line dropped or the agent stayed silent past the timeout."""
        future = asyncio.get_running_loop().create_future()
        line.waiting[ask_id] = future
        line.sent.add(ask_id)
        ask = {'type': 'ask', 'id': ask_id, 'from': asker, 'mode': mode, 'question': question}
        try:
            await line.socket.send_text(json.dumps(ask))
            return await asyncio.wait_for(future, self.timeout_s)
        except (TimeoutError, RuntimeError, OSError, WebSocketDisconnect):  # silent, or the socket closed under us
            return None
        finally:
            line.waiting.pop(ask_id, None)

    # -------------------------------------------------------------- asking

    def _admit(self, asker: str, targets: list[str]) -> float:
        """Count one question per target against the asker, or count nothing and return how
        many seconds to wait. It looks only at who asks and the names they typed, never at
        whether those exist, so its answer cannot tell an unknown project from someone else's.
        A request with no target (a check that will be refused) still costs one."""
        cost = max(1, len(targets))
        waits = [budget.wait(asker, cost) for budget in self.asker_budgets]
        waits += [self.target_budget.wait((asker, target)) for target in targets]
        if any(waits):
            return max(waits)
        for budget in self.asker_budgets:
            budget.spend(asker, cost)
        for target in targets:
            self.target_budget.spend((asker, target))
        return 0.0

    def room(self, asker: str, people: list[str], most: int) -> int:
        """0 if the asker may put a question to `most` of these people now, otherwise the seconds to
        wait. Nothing is counted: it lets the main agent find out before it pays for a model call."""
        waits = [budget.wait(asker, max(1, min(most, len(people)))) for budget in self.asker_budgets]
        waits += [self.target_budget.wait((asker, person)) for person in people]
        return seconds(max(waits)) if any(waits) else 0

    async def ask(self, asker: str, project: str, to: str, question: str, mode: str = 'ask') -> dict:
        """Ask one person's agent. See the module docstring for the order of checks.

        Returns {'status': 'answered'|'nothing'|'private'|'saved'|'held'|'refused'|'slow_down', 'to', 'project',
        'as_of' (answered/nothing/saved), 'findings', 'left_out' (always 0), 'id' (only when held),
        'retry_after' (seconds, only for slow_down), 'written': {'text', 'cites', 'model'} (optional:
        a summary by a model on the owner's machine; cites are 1-based positions in 'findings')}.
        A question that is empty or not text is refused too: there is nothing to send.
        """
        if wait := self._admit(asker, [short_name(to)]):
            return slow_down(to, project, wait)  # not sent, not kept, not in history: a flood must cost nothing
        return await self._ask(asker, project, to, question, mode)

    async def _ask(
        self, asker: str, project: str, to: str, question: str, mode: str, via: str = '', hold: bool = True,
    ) -> dict:
        """One question that has already been counted against the asker's budget."""
        mode = 'check' if mode == 'check' else 'ask'
        question = clean_question(question)
        # Rule 1: permission first. Nothing below this line runs for a question that may not be asked.
        if question is None or not (self.on_project(asker, project) and self.on_project(to, project)):
            result = refused(to, project)
            self._record(asker, result, mode, question or '', via=via)
            return result

        loose = bool(via) or not hold  # may be answered for by what the agent said to a similar question
        key, ask_id = (to, project), secrets.token_urlsafe(9)
        line = self._lines.get(key)
        reply = await self._exchange(line, ask_id, asker, mode, question) if line else None
        held_back = 0  # what the hub dropped from the answer: for the owner's history, never for the asker
        if reply is not None:
            result, held_back = self._fresh(asker, key, question, reply)
        elif (saved := self._saved_answer(to, project, question)) is not None and not (loose and not saved['findings']):
            # For the main agent and the automatic check an old "nothing" is no answer: it would read
            # as "they looked, and nobody is doing this", of a folder that has moved on.
            result, held_back = self._from_saved(saved)
        elif loose and (saved := self._similar_answer(to, project, question)) is not None:
            # They word a question anew each time, so the same words rarely come twice.
            result, held_back = self._from_saved(saved)
            result['similar'] = True
        elif not hold:
            # Nobody will come back for the answer, so nothing is kept waiting for the agent.
            result = {'status': 'away', 'to': to, 'project': project, 'findings': [], 'left_out': 0}
        else:
            result = self._hold(ask_id, asker, key, mode, question, via)
            if self._lines.get(key) is not line:
                self._catch_up(key)  # the agent dialled back in while we were waiting on its old line
        self._record(asker, result, mode, question, held_back, via)
        return result

    async def gather(self, asker: str, project: str, asks: list[tuple[str, str]], via: str) -> list[dict] | int:
        """Several people's agents at once, each with its own question, on the asker's behalf: how the
        main agent asks (main_agent.py). The same rules as `ask`, the same budget and the same history,
        where `via` tells an agent's owner that the words are not the asker's own.

        Returns one answer per ask, in order, or how many seconds to wait if the asker's budget does
        not cover them all: everyone is asked or nobody is. One that fails is None; it never takes
        the others down with it. An agent that is away may be answered for by what it said to a
        similar question; that one has 'similar': True."""
        if wait := self._admit(asker, [person for person, _ in asks]):
            return seconds(wait)
        results = await asyncio.gather(
            *(self._ask(asker, project, person, question, 'check', via) for person, question in asks),
            return_exceptions=True,
        )
        return [None if isinstance(result, BaseException) else result for result in results]

    async def check(self, asker: str, project: str, question: str, hold: bool = True) -> dict:
        """Ask everyone else on the project at once: "is anyone already doing this?"

        Returns {'project', 'question', 'results': [<ask dict>, ...]}; if the asker is
        not on the project, the same with 'status': 'refused' and no results. Over the
        asker's budget (one question per teammate, and each teammate's own), the same with
        'status': 'slow_down' and 'retry_after': everyone is asked or nobody is.

        Without `hold` (the automatic check) an agent that is away gives 'status': 'away', and
        the question is not held for it.
        """
        asked = clean_question(question)
        allowed = asked is not None and self.on_project(asker, project)
        others = [person for person in self.people(project) if person != asker] if allowed else []
        echo = {'project': short_name(project), 'question': asked or short_name(question), 'results': []}
        if wait := self._admit(asker, others):
            return {'status': 'slow_down', **echo, 'retry_after': seconds(wait)}
        if not allowed:
            return {'status': 'refused', **echo}
        results = await asyncio.gather(*(self._ask(asker, project, person, asked, 'check', hold=hold) for person in others))
        return {'project': project, 'question': asked, 'results': list(results)}

    def fetch(self, asker: str, ask_id: str) -> dict | None:
        """A held question's answer, or its 'held' reply while it waits. Only for whoever asked it;
        None covers both "no such id" and "not yours"."""
        held = self._held.get(ask_id)
        if held is None or held['asker'] != asker:
            return None
        if held['result'] is None:
            return self._held_reply(held)
        # An answer kept by an older hub may have a count of what was held back in it. Not passed on.
        return {**held['result'], 'left_out': 0}

    # ------------------------------------------------- answers: fresh, saved

    def _fresh(
        self, asker: str, key: tuple[str, str], question: str, reply: tuple[list[dict], int, dict | None] | str,
    ) -> tuple[dict, int]:
        """(the reply for an answer that just arrived, how many things the hub held back from it).
        The reply also becomes the saved answer to that question. The count is kept apart from
        the reply because the reply is the asker's, and the count is not for them."""
        to, project = key
        if reply == PRIVATE:
            return {'status': PRIVATE, 'to': to, 'project': project, 'findings': [], 'left_out': 0}, 0
        findings, held_back, written = reply
        result = {
            'status': 'answered' if findings else 'nothing', 'to': to, 'project': project,
            'as_of': now(), 'findings': findings, 'left_out': 0,
        }
        if written:
            result['written'] = written
        self._save(asker, question, result)
        return result, held_back

    def _save(self, asker: str, question: str, result: dict) -> None:
        """Keep an answer as the saved answer to its question. An asker has room for 200, and a new
        one pushes out that same asker's oldest: nobody's questions can empty the shelf for others."""
        key = (result['to'], result['project'], normal(question))
        # Whoever asked first keeps the place. Asking a teammate's question again gives it a newer
        # answer, but does not move it to the newcomer's 200, where they could then push it out.
        first = self._saved.pop(key, {}).get('asker', asker)  # pop and re-insert, so the dict stays oldest first
        self._saved[key] = {
            'to': key[0], 'project': key[1], 'question': key[2], 'asker': first,
            **{k: v for k, v in result.items() if k in ('as_of', 'findings', 'written')},
        }
        line = self._lines.get(key[:2])
        if line and (shares_id := line.hello.get('shares_id')):
            self._saved[key]['shares_id'] = shares_id
        self._saved = {k: s for k, s in self._saved.items() if age_s(s['as_of']) < self.saved_ttl_s}
        theirs = [k for k, s in self._saved.items() if s.get('asker') == first]
        for stale in theirs[: max(0, len(theirs) - MAX_SAVED_PER_ASKER)]:
            del self._saved[stale]
        store(self._saved_file, list(self._saved.values()))

    def _saved_answer(self, to: str, project: str, question: str) -> dict | None:
        """The saved answer to this question, unless it is past 7 days: then it is removed, here, on being found.
        An old answer describes a folder that has moved on, and an answer nobody refreshes should not live for ever."""
        key = (to, project, normal(question))
        saved = self._saved.get(key)
        if saved is not None and not age_s(saved.get('as_of')) < self.saved_ttl_s:
            del self._saved[key]
            store(self._saved_file, list(self._saved.values()))
            return None
        return saved

    def _similar_answer(self, to: str, project: str, question: str) -> dict | None:
        """The newest saved answer, with something in it, to a question that shares most of its telling
        words with this one. Whose question it was, and its words, are not passed on."""
        words = telling_words(question)
        if len(words) < 2:
            return None  # one word in common is not the same question
        for (person, on, asked), saved in reversed(self._saved.items()):  # kept oldest first
            if (person, on) != (to, project) or not saved['findings'] or not age_s(saved.get('as_of')) < self.saved_ttl_s:
                continue
            theirs = telling_words(asked)
            shared = len(words & theirs)
            if shared >= 2 and shared >= SIMILAR * max(len(words), len(theirs)):
                return saved
        return None

    def _from_saved(self, saved: dict) -> tuple[dict, int]:
        """(the reply made from a saved answer, how many things the hub held back from it this time)."""
        # Cleaned again on the way out: the file may be older than today's rules.
        findings, dropped, places = clean_findings(saved['findings'])
        written, hidden = clean_written(saved.get('written'), places)
        result = {
            'status': 'saved', 'to': saved['to'], 'project': saved['project'], 'as_of': saved['as_of'],
            'findings': findings, 'left_out': 0,
        }
        return (result | {'written': written} if written else result), dropped + hidden

    # ------------------------------------------ questions that have to wait

    def _held_reply(self, held: dict) -> dict:
        return {
            'status': 'held', 'to': held['to'], 'project': held['project'],
            'findings': [], 'left_out': 0, 'id': held['id'],
        }

    def _waiting(self, key: tuple[str, str]) -> list[dict]:
        return [h for h in self._held.values() if h['result'] is None and (h['to'], h['project']) == key]

    def _hold(self, ask_id: str, asker: str, key: tuple[str, str], mode: str, question: str, via: str = '') -> dict:
        """Keep a question for an agent that is away."""
        waiting = self._waiting(key)
        for held in waiting:
            # Asking the same thing again while it waits gives the same ticket, not a second one.
            if held['asker'] == asker and normal(held['question']) == normal(question):
                return self._held_reply(held)
        self._held[ask_id] = {
            'id': ask_id, 'asker': asker, 'to': key[0], 'project': key[1],
            'mode': mode, 'question': question, 'asked': now(), 'result': None, **({'via': via} if via else {}),
        }
        # One asker has at most 10 waiting, across every agent, and 30 more that the main agent asked
        # for them; their oldest go first. Those are the only ceilings here, and they are the asker's
        # own: nobody's questions push out another's.
        mine = [h for h in self._held.values() if h['result'] is None and h['asker'] == asker and h.get('via', '') == via]
        for held in mine[: max(0, len(mine) - (MAX_WAITING_VIA_MAIN if via else MAX_WAITING_PER_ASKER))]:
            del self._held[held['id']]
        store(self._held_file, list(self._held.values()))
        return self._held_reply(self._held[ask_id])

    def _settle(self, held: dict, reply: tuple[list[dict], int, dict | None] | str) -> None:
        """A held question got its answer: keep it for the asker to fetch, and log it for the owner."""
        result, held_back = self._fresh(held['asker'], (held['to'], held['project']), held['question'], reply)
        held['result'] = {**result, 'id': held['id']}
        # Answers nobody collected do not grow the file for ever: an asker keeps their 20 newest,
        # and it is their own oldest that go, never an answer waiting for someone else.
        via = held.get('via', '')
        theirs = [h for h in self._held.values() if h['result'] is not None and h['asker'] == held['asker'] and h.get('via', '') == via]
        for stale in theirs[: max(0, len(theirs) - (MAX_ANSWERED_VIA_MAIN if via else MAX_ANSWERED_PER_ASKER))]:
            del self._held[stale['id']]
        store(self._held_file, list(self._held.values()))
        self._record(held['asker'], result, held['mode'], held['question'], held_back, held.get('via', ''))

    def _catch_up(self, key: tuple[str, str]) -> None:
        """Start delivering held questions down the current line, unless that is already happening."""
        line = self._lines.get(key)
        if line and (line.catch_up is None or line.catch_up.done()):
            line.catch_up = asyncio.create_task(self._deliver(key, line))

    async def _deliver(self, key: tuple[str, str], line: Line) -> None:
        """One at a time, oldest first: the agent answers one question at a time, so
        sending them all at once would only run the later ones into the timeout."""
        while self._lines.get(key) is line:
            held = next((h for h in self._waiting(key) if h['id'] not in line.sent), None)
            if held is None:
                return
            if not self.on_project(held['asker'], key[1]):  # rule 1 again: the roster may have changed
                del self._held[held['id']]
                store(self._held_file, list(self._held.values()))
                continue
            reply = await self._exchange(line, held['id'], held['asker'], held['mode'], held['question'])
            # No reply: it stays held. A late answer on this line is still taken (_answer_arrived).
            if reply is not None and held['result'] is None:
                self._settle(held, reply)

    # --------------------------------------------------------- looking back

    def _record(self, asker: str, result: dict, mode: str, question: str, held_back: int = 0, via: str = '') -> None:
        """Add one line to the history. `held_back` is how many things the hub dropped from the
        answer; it is written here and nowhere else (see history_for for who may read it)."""
        entry = {
            'time': now(), 'project': result['project'], 'owner': result['to'], 'asker': asker,
            'mode': mode, 'question': question, 'status': result['status'],
            'findings': len(result['findings']), 'left_out': held_back, **({'via': via} if via else {}),
        }
        self._history.append(entry)
        # 200 for each asker and agent owner, not one cap for all or for an owner: what one
        # member asks pushes out only that member's own oldest entries (see shelf_of).
        shelf = [e for e in self._history if shelf_of(e) == shelf_of(entry)]
        if len(shelf) > MAX_HISTORY_PER_PAIR:
            stale = {id(e) for e in shelf[: len(shelf) - MAX_HISTORY_PER_PAIR]}
            self._history = [e for e in self._history if id(e) not in stale]
        store(self._history_file, self._history)

    def history_for(self, me: str) -> list[dict]:
        """Newest first: what was asked of my agent, and what I asked. A refused
        question never reached an agent, and its "owner" is only what the asker typed,
        so it is shown to the asker alone.

        `left_out`, the hub's count of what it held back, is shown only on what was asked of
        my own agent: it is about my folder. On a question I asked someone else it is 0."""
        return [
            entry if entry['owner'] == me else {**entry, 'left_out': 0}
            for entry in reversed(self._history)
            if entry['asker'] == me or (entry['owner'] == me and entry['status'] != 'refused')
        ]

    def agents(self, me: str, project) -> list[dict] | None:
        """Everyone on a project and whether their agent is online. None unless I am on it."""
        if not self.on_project(me, project):
            return None
        listing = []
        for person in self.people(project):
            line = self._lines.get((person, project))
            entry = {'member': person, 'role': 'manager' if self.manager.is_manager(person, project) else 'member'}
            entry |= {'online': True, 'since': line.since, **{k: v for k, v in line.hello.items() if k != 'shares_id'}} if line else {'online': False}
            listing.append(entry)
        return listing
