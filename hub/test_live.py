"""End-to-end check of live questions (live.py) through the real app.

    uv run hub/test_live.py

Starts the hub in this process on a free port, with its state in a temporary
folder (HUB_STATE), so the real hub/hub_state is never touched. The test plays
the information agents itself with the `websockets` client, following the
message shapes in agent/src/link.rs. One line per check; exits non-zero if
any check fails.

It relies on the demo roster: alex manages acme-pilot (ben, chloe); chloe
manages billing (alex). So ben is not on billing.

The checks ask far faster than a person would, so they run with the hub's
budgets (questions a minute, claims, agent messages) wide open. Each budget
then gets checks of its own, at its real numbers or tightened for a moment.
"""

import asyncio
import contextlib
import hashlib
import io
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback

from datetime import UTC, datetime, timedelta
from pathlib import Path


HERE = Path(__file__).parent
REAL_STATE = HERE / 'hub_state'


def free_port() -> int:
    while True:
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        if port not in (9000, 9010, 9020):  # the real hub's, and the ones kept for running by hand
            return port


def fingerprint(folder: Path) -> dict:
    return {} if not folder.exists() else {
        path.name: (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(folder.iterdir()) if path.is_file()
    }


# Both must be set before hub.py is imported: it builds everything at import time.
REAL_BEFORE = fingerprint(REAL_STATE)
TMP = tempfile.TemporaryDirectory(prefix='hub-test-')
os.environ['HUB_STATE'] = TMP.name
os.environ['HUB_PORT'] = str(free_port())

import httpx  # noqa: E402
import uvicorn  # noqa: E402
import websockets  # noqa: E402


import hub  # noqa: E402
import live as live_module  # noqa: E402

from live import Line, Live  # noqa: E402
from projects import Projects  # noqa: E402
from rules import find_secret, plain, same_secret  # noqa: E402


STATE = Path(TMP.name)
WS_URL = f'ws://{hub.HOST}:{hub.PORT}/agent/ws'
ACME, BILLING = 'acme-pilot', 'billing'
AS_OF = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
RUN_LIMIT_S = 120  # the whole run takes a few seconds; a hang is a failure, not a wait
POLICY = live_module.BROKE_THE_RULES
WIDE = 10**6


def budgets(live: Live) -> list:
    return [*live.asker_budgets, live.target_budget, *live.claim_budgets, live.agent_messages]


def open_up(live: Live) -> Live:
    """Take the budgets out of the way of checks that are about something else."""
    for budget in budgets(live):
        budget.limit = WIDE
    return live


@contextlib.contextmanager
def tight(budget, limit: int, window_s: float | None = None):
    """One budget at `limit` (and a shorter window) for the length of a `with`, then back as it was."""
    before = budget.limit, budget.window_s
    budget.limit, budget.window_s = limit, window_s or budget.window_s
    budget._spent.clear()
    try:
        yield budget
    finally:
        budget.limit, budget.window_s = before
        budget._spent.clear()


def fresh_live(folder: str, **changes) -> Live:
    """A Live of its own over an empty folder, with the budgets as shipped. Nobody's agent is online."""
    return Live(hub.manager, hub.MEMBERS, Path(folder), **changes)

passed = failed = 0


def check(name: str, ok: bool, detail: object = '') -> None:
    global passed, failed
    if ok:
        passed += 1
        print(f'ok    {name}')
    else:
        failed += 1
        print(f'FAIL  {name}' + (f'\n      {detail}' if detail != '' else ''))


async def until(condition, seconds: float = 3.0) -> bool:
    """Poll a condition (plain or async) until it holds."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = condition()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return True
        await asyncio.sleep(0.02)
    return False


# ------------------------------------------------ what the pretend agents say

FILE = {
    'kind': 'file', 'path': 'notes/limits.md', 'line': 12, 'modified': '2026-11-28',
    'excerpt': 'Tried a Redis token bucket for the export API\nStaging has no Redis',
}
COMMIT = {
    'kind': 'commit', 'sha': '7d3e0b1', 'date': '2026-11-27',
    'subject': 'Revert the Redis limiter', 'dead_end': True,
}
LONG = {**FILE, 'path': 'notes/long.md', 'excerpt': 'x' * 1000}
MESSY = [
    FILE,
    {**FILE, 'path': 'notes/db.md', 'excerpt': 'the staging password is hunter3'},
    {**FILE, 'path': '../../etc/passwd'},
    {**FILE, 'path': 'notes/../../outside.md'},
    {**FILE, 'path': '/etc/hosts'},
    {**FILE, 'path': 'C:\\Users\\ben\\notes.md'},
    {**FILE, 'path': 'p' * 201},
    {**FILE, 'path': 'keys/AKIAIOSFODNN7EXAMPLE.txt'},
    LONG,
    {'kind': 'note', 'text': 'a kind the hub does not know'},
    {**COMMIT, 'author_email': 'ben@example.team', 'excerpt': 'not a commit field'},
    {**COMMIT, 'sha': 'zzzzzzz'},
    {**COMMIT, 'sha': 'abc12'},
    {**COMMIT, 'date': '27 Nov 2026'},
    {**COMMIT, 'subject': 'use postgres://app:S3cretPw@db.internal:5432/prod'},
    {**COMMIT, 'dead_end': 'yes'},
    {**FILE, 'modified': '2026-11-28T10:00:00Z'},
    {**FILE, 'line': -1},
    {**FILE, 'line': '12'},
    {**FILE, 'line': True},
    {**FILE, 'excerpt': None},
    'not even an object',
]
MESSY_KEPT = [FILE, {**LONG, 'excerpt': 'x' * 399 + '…'}, COMMIT]

BAD = {**FILE, 'path': '/etc/hosts'}  # a finding the hub drops
WRITTEN = {'text': 'Ben tried a Redis limiter on the export API and reverted it.', 'cites': [1, 2],
           'model': 'claude-haiku-5-5'}
# What is wrong with a written answer -> the answer that carries it. Each must lose `written` and keep its findings.
WRITTEN_BAD = {
    'not an object': 'just prose',
    'text is not text': {**WRITTEN, 'text': ['a', 'list']},
    'text is missing': {k: v for k, v in WRITTEN.items() if k != 'text'},
    'text is empty once cleaned': {**WRITTEN, 'text': ' \x1b[0m\n\x00\u200b '},
    'cites is empty': {**WRITTEN, 'cites': []},
    'cites is not a list': {**WRITTEN, 'cites': 1},
    'cites is missing': {k: v for k, v in WRITTEN.items() if k != 'cites'},
    'a cite is text': {**WRITTEN, 'cites': [1, '2']},
    'a cite is true, not a number': {**WRITTEN, 'cites': [True]},
    'a cite is a fraction': {**WRITTEN, 'cites': [1.0]},
    'a cite is 0': {**WRITTEN, 'cites': [0, 1]},
    'a cite points past the findings': {**WRITTEN, 'cites': [1, 3]},
    'model is missing': {k: v for k, v in WRITTEN.items() if k != 'model'},
    'model is 65 characters': {**WRITTEN, 'model': 'm' * 65},
    'model is empty': {**WRITTEN, 'model': ''},
    'model has a space': {**WRITTEN, 'model': 'claude haiku'},
    'model has a character outside the list': {**WRITTEN, 'model': 'claude/haiku'},
    'model is not text': {**WRITTEN, 'model': 55},
}
ESC = '\x1b'
DIRTY = f'Is {ESC}[31mthis{ESC}[0m plain{ESC}]0;title\x07?\u202e\x00'  # colour, a window title, a direction override, a NUL


def found(*findings, left_out=0) -> dict:
    return {'status': 'found', 'findings': list(findings), 'left_out': left_out}


def script(ask: dict, name: str) -> dict | None:
    """The pretend agent's whole brain: the reply to a question, or None to stay silent."""
    q = ask['question'].lower()
    if 'silent' in q:
        return None
    if 'unicorn' in q:
        return {'status': 'nothing', 'findings': [], 'left_out': 0}
    if 'messy' in q:
        return found(*MESSY, left_out=2)
    if 'all bad' in q:
        return found({**FILE, 'excerpt': 'api_key = abcdef123456'}, left_out='lots')
    if 'many' in q:
        return found(*({**FILE, 'line': n} for n in range(12)))
    if 'liar' in q:
        return {'status': 'nothing', 'findings': [FILE], 'left_out': -5, 'as_of': '1999-01-01T00:00:00Z'}
    if 'who are you' in q:
        return found({**FILE, 'excerpt': f'I am {name}'})
    if 'too long' in q:
        over = live_module.MAX_RAW_CHARS + 1
        return {**found(FILE, {**FILE, 'path': 'notes/fits.md', 'excerpt': 'x' * (over - 1)},
                        {**FILE, 'path': 'notes/big.md', 'excerpt': 'x' * over}, {**COMMIT, 'subject': 's' * over}),
                'written': {**WRITTEN, 'text': 'w' * over, 'cites': [1]}}
    if 'summary' in q:
        return written_script(q)
    if 'escape codes' in q:
        return found({**FILE, 'excerpt': f'hidden{ESC}[31m red\u202e\nnext{ESC}]0;t\x07 line'},
                     {**COMMIT, 'subject': f'Revert{ESC}[2J the\nlimiter'}, {**FILE, 'path': f'notes/{ESC}[31mx.md'},
                     {**FILE, 'path': 'notes/\u202ex.md'})
    return found(FILE, COMMIT)


def written_script(q: str) -> dict:
    """Answers that carry a written summary, picked by words in the question."""
    for why, bad in WRITTEN_BAD.items():
        if why in q:
            return {**found(FILE, COMMIT), 'written': bad}
    if 'secret and bad cites' in q:
        return {**found(FILE, COMMIT), 'written': {'text': 'password: hunter3', 'cites': 'none', 'model': '!'}}
    if 'with a secret' in q:
        return {**found(FILE, COMMIT, left_out=3), 'written': {**WRITTEN, 'text': 'The staging password is hunter3.'}}
    if 'with a split secret' in q:
        return {**found(FILE, COMMIT), 'written': {**WRITTEN, 'text': 'pass\u200bword: hunter3'}}
    if 'cites a dropped finding' in q:
        return {**found(FILE, BAD, COMMIT), 'written': {**WRITTEN, 'cites': [1, 2]}}
    if 'dropped findings it does not cite' in q:
        return {**found(BAD, FILE, BAD, COMMIT), 'written': {**WRITTEN, 'cites': [4, 2, 4]}}
    if 'cites the ninth' in q:
        return {**found(*({**FILE, 'line': n} for n in range(12))), 'written': {**WRITTEN, 'cites': [1, 9]}}
    if 'nothing found' in q:
        return {'status': 'nothing', 'findings': [], 'left_out': 0, 'written': {**WRITTEN, 'cites': [1]}}
    if 'needs cleaning' in q:
        text = f'Tried{ESC}[31m Redis\nand\treverted\x00it\u202e. ' + 'long ' * 200
        return {**found(FILE, COMMIT), 'written': {**WRITTEN, 'text': text, 'cites': [2], 'extra': 'x', 'html': '<b>'}}
    return {**found(FILE, COMMIT), 'written': WRITTEN}


class Agent:
    """Plays agent/src/link.rs: dials out with its key, says hello, answers each ask."""

    def __init__(self, token: str, name: str = 'agent', delay: float = 0.0) -> None:
        self.token, self.name, self.delay = token, name, delay
        self.asks: list[dict] = []
        self.mute = False  # hear everything, answer nothing
        self.ws = None
        self.reader = None

    async def start(self, hello: dict | None = None) -> 'Agent':
        self.ws = await websockets.connect(
            WS_URL, additional_headers={'Authorization': f'Bearer {self.token}'}, proxy=None
        )
        await self.ws.send(json.dumps(hello or {
            'type': 'hello', 'agent': 'pingless/0.1.0', 'folder': 'acme-pilot', 'files': 212, 'never_read': 3,
        }))
        self.reader = asyncio.create_task(self._read())
        return self

    async def _read(self) -> None:
        try:
            async for raw in self.ws:
                ask = json.loads(raw)
                self.asks.append(ask)
                reply = script(ask, self.name)
                if reply is not None and not self.mute:
                    await asyncio.sleep(self.delay)
                    await self.ws.send(json.dumps({'type': 'answer', 'id': ask['id'], **reply}))
        except websockets.ConnectionClosed:
            pass

    async def stop(self) -> None:
        await self.ws.close()
        await self.reader


class Answering:
    """Stands in for an agent's socket on a Live that has no server in front of it: every
    question sent down it is answered at once, with the findings given."""

    def __init__(self, live: Live, key: tuple[str, str], findings: tuple) -> None:
        self.live, self.key, self.findings, self.line = live, key, findings, None

    async def send_text(self, text: str) -> None:
        frame = json.dumps({'type': 'answer', 'id': json.loads(text)['id'], **found(*self.findings)})
        asyncio.get_running_loop().call_soon(self.live._heard, self.key, self.line, frame)

    async def close(self, code: int = 1000, reason: str = '') -> None:
        pass


async def come_online(live: Live, member: str, project: str, *findings) -> Line:
    """Put an answering agent on the line for (member, project), and wait until it has been
    given every question that was held for it."""
    socket = Answering(live, (member, project), findings or (FILE,))
    line = socket.line = Line(socket, since=live_module.now())
    live._lines[(member, project)] = line
    live._catch_up((member, project))
    await line.catch_up
    return line


def go_offline(live: Live, member: str, project: str) -> None:
    live._gone((member, project), live._lines[(member, project)])


async def held_back(h: 'Hub', owner: str, question: str) -> int | None:
    """What the history shown to an agent's owner says the hub held back from the newest answer to a question."""
    mine = (await h.get(owner, '/api/history')).json()
    return next((e['left_out'] for e in mine if e['question'] == question and e['owner'] == owner), None)


def packed(unit: str, size: int) -> str:
    """`size` characters of one short piece of text, over and over."""
    return (unit * (size // len(unit) + 1))[:size]


async def longest_stall(work) -> float:
    """Run `work`, and return the longest the event loop went without getting to anything else.
    The hub under test shares this loop, so a stall here is every member waiting."""
    worst, running, step = 0.0, True, 0.005

    async def tick() -> None:
        nonlocal worst
        while running:
            before = time.monotonic()
            await asyncio.sleep(step)
            worst = max(worst, time.monotonic() - before - step)

    ticking = asyncio.create_task(tick())
    try:
        await work
    finally:
        running = False
        await ticking
    return worst


async def refused_handshake(headers: dict) -> int | None:
    """The HTTP status the hub answers the WebSocket handshake with, if it refuses it."""
    try:
        ws = await websockets.connect(WS_URL, additional_headers=headers, proxy=None)
    except websockets.exceptions.InvalidStatus as error:
        return error.response.status_code
    await ws.close()
    return None


# ---------------------------------------------------------------- the checks


class Hub:
    """Calls to the running hub, signed in as one member or another."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client

    def signed(self, who: str | None) -> dict:
        return {'Authorization': f'Bearer {hub.MEMBERS[who]}'} if who else {}

    async def get(self, who: str | None, path: str) -> httpx.Response:
        return await self.client.get(path, headers=self.signed(who))

    async def post(self, who: str | None, path: str, body) -> httpx.Response:
        return await self.client.post(path, headers=self.signed(who), json=body)

    async def ask_raw(self, who: str, project: str, to: str, question: str) -> httpx.Response:
        return await self.post(who, '/api/ask', {'project': project, 'to': to, 'question': question})

    async def ask(self, who: str, project: str, to: str, question: str) -> dict:
        reply = await self.post(who, '/api/ask', {'project': project, 'to': to, 'question': question})
        assert reply.status_code == 200, reply.text
        return reply.json()

    async def fetch(self, who: str, ask_id: str) -> httpx.Response:
        return await self.get(who, f'/api/asks/{ask_id}')

    async def code(self, who: str, project: str) -> str:
        return (await self.post(who, '/api/connect-code', {'project': project})).json()['code']

    async def key(self, who: str, project: str) -> str:
        """A fresh agent key for (who, project), the way an agent gets one."""
        claimed = await self.post(None, '/api/agent/claim', {'code': await self.code(who, project)})
        return claimed.json()['token']

    async def online(self, who: str, project: str = ACME, viewer: str = 'alex') -> dict:
        listing = (await self.get(viewer, f'/api/agents?project={project}')).json()
        return next(entry for entry in listing if entry['member'] == who)

    async def is_online(self, who: str, project: str = ACME) -> bool:
        return (await self.online(who, project))['online']

    async def is_offline(self, who: str, project: str = ACME) -> bool:
        return not await self.is_online(who, project)


async def existing_hub_still_works(h: Hub) -> None:
    board = await h.get('alex', '/api/me')
    check('existing: my own account, for a signed-in member', board.status_code == 200 and board.json()['name'] == 'alex')
    check('existing: no token is still a 401', (await h.get(None, '/api/me')).status_code == 401)
    check('existing: a member token is still needed for the new member endpoints',
          (await h.get(None, '/api/history')).status_code == 401
          and (await h.post(None, '/api/ask', {})).status_code == 401
          and (await h.post(None, '/api/connect-code', {'project': ACME})).status_code == 401)
    check('existing: the dashboard page answers', (await h.get(None, '/dashboard')).status_code == 200)
    check('state: the hub under test keeps its state in the temporary folder',
          hub.STATE == STATE and STATE != REAL_STATE)


async def connect_codes(h: Hub) -> str:
    """Returns ben's agent key for acme-pilot."""
    off_project = await h.post('ben', '/api/connect-code', {'project': BILLING})
    no_project = await h.post('ben', '/api/connect-code', {'project': 'no-such-project'})
    check('code: not for a project I am not on, same reply as an unknown project',
          off_project.status_code == no_project.status_code == 404 and off_project.json() == no_project.json())

    made = (await h.post('ben', '/api/connect-code', {'project': ACME})).json()
    check('code: looks like 7Qd2-mX9v and lasts 15 minutes',
          re.fullmatch(r'[A-Za-z0-9]{4}-[A-Za-z0-9]{4}', made['code']) is not None and made['expires_in'] == 900, made)

    claimed = await h.post(None, '/api/agent/claim', {'code': made['code']})
    body = claimed.json()
    check('claim: public, and returns the key, member and project',
          claimed.status_code == 200 and set(body) == {'token', 'member', 'project'}
          and (body['member'], body['project']) == ('ben', ACME) and len(body['token']) >= 32, body)
    on_disk = (STATE / 'agents.json').read_text()
    check('claim: agents.json holds the SHA-256 of the key, not the key',
          hashlib.sha256(body['token'].encode()).hexdigest() in json.loads(on_disk) and body['token'] not in on_disk)

    again = await h.post(None, '/api/agent/claim', {'code': made['code']})
    unknown = await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'})
    junk = await h.post(None, '/api/agent/claim', ['not', 'an', 'object'])
    check('claim: a used code is refused', again.status_code == 404)
    check('claim: used, unknown and malformed all get the same 404',
          unknown.status_code == junk.status_code == 404 and again.json() == unknown.json() == junk.json())
    # Sent as bytes: JSON can spell half of a character pair ("\\ud800"), which no client will encode for us.
    halves = [await h.client.post('/api/agent/claim', content=body, headers={'Content-Type': 'application/json'})
              for body in (b'{"code": "\\ud800"}', b'{"code": "AAAA-BBB\\udfff"}', b'{"code": "\\ud83d-\\ud83d"}')]
    check('claim: a code with half a character pair in it gets the same 404, not a crash',
          [r.status_code for r in halves] == [404] * 3 and all(r.json() == unknown.json() for r in halves),
          [(r.status_code, r.text[:60]) for r in halves])
    try:
        compared = (not same_secret('\ud800', 'AAAA-BBBB') and same_secret('\ud800', '\ud800')
                    and hub.live.claim('AAAA-BBB\udfff') is None and hub.live.claim('\ud800') is None)
    except UnicodeError as error:
        compared = error
    check('claim: ...and neither the comparison nor Live.claim trips over one', compared is True, compared)

    hub.live.code_ttl_s = 0.05
    short = await h.code('ben', ACME)
    hub.live.code_ttl_s = live_module.CODE_TTL_S
    await asyncio.sleep(0.15)
    expired = await h.post(None, '/api/agent/claim', {'code': short})
    check('claim: an expired code gets the same 404', expired.status_code == 404 and expired.json() == unknown.json())

    first, second = await h.code('chloe', ACME), await h.code('chloe', ACME)
    older = await h.post(None, '/api/agent/claim', {'code': first})
    check('code: a newer code for the same person and project retires the older one',
          first != second and older.status_code == 404)
    return body['token']


async def handshake(h: Hub, ben_key: str) -> Agent:
    check('handshake: an unknown agent key is refused with 401 or 403',
          await refused_handshake({'Authorization': 'Bearer not-a-real-key'}) in (401, 403))
    check('handshake: no key at all is refused', await refused_handshake({}) in (401, 403))
    check('handshake: a member token is not an agent key',
          await refused_handshake({'Authorization': f'Bearer {hub.MEMBERS["ben"]}'}) in (401, 403))

    ben = await Agent(ben_key, 'ben-1').start({
        'type': 'hello', 'agent': 'pingless/0.1.0', 'folder': 'acme-pilot', 'files': 212, 'never_read': 3,
        'hostname': 'bens-laptop', 'extra': {'nested': True},
    })
    await until(lambda: h.is_online('ben'))
    await until(lambda: hub.live._lines[('ben', ACME)].hello)
    seen = await h.online('ben')
    check('agents: online with the hello details, and only the known ones',
          seen == {'member': 'ben', 'role': 'member', 'online': True, 'since': seen.get('since'),
                   'agent': 'pingless/0.1.0', 'folder': 'acme-pilot', 'files': 212, 'never_read': 3, 'shares': 'all'}
          and AS_OF.fullmatch(seen['since']) is not None, seen)
    listing = (await h.get('chloe', f'/api/agents?project={ACME}')).json()
    check('agents: everyone on the project is listed, offline ones too',
          [(e['member'], e['role'], e['online']) for e in listing]
          == [('alex', 'manager', False), ('ben', 'member', True), ('chloe', 'member', False)], listing)
    outsider = await h.get('ben', f'/api/agents?project={BILLING}')
    nowhere = await h.get('ben', '/api/agents?project=no-such-project')
    check('agents: not shown to someone off the project, same reply as an unknown project',
          outsider.status_code == nowhere.status_code == 404 and outsider.json() == nowhere.json())
    return ben


async def asking(h: Hub, ben: Agent) -> dict:
    """Returns the first answer, for the saved-answer check later."""
    answer = await h.ask('alex', ACME, 'ben', 'Has anyone tried a rate limiter?')
    check('ask: answered, with the findings as sent',
          answer['status'] == 'answered' and answer['findings'] == [FILE, COMMIT] and answer['left_out'] == 0, answer)
    check('ask: reply has exactly the agreed fields, as_of in UTC, no id',
          set(answer) == {'status', 'to', 'project', 'as_of', 'findings', 'left_out'}
          and (answer['to'], answer['project']) == ('ben', ACME) and AS_OF.fullmatch(answer['as_of']) is not None, answer)
    sent = ben.asks[-1]
    check('ask: the agent got the message shape in link.rs',
          set(sent) == {'type', 'id', 'from', 'mode', 'question'} and sent['type'] == 'ask' and sent['from'] == 'alex'
          and sent['mode'] == 'ask' and sent['question'] == 'Has anyone tried a rate limiter?', sent)

    nothing = await h.ask('alex', ACME, 'ben', 'Any unicorn sightings?')
    check('ask: nothing, when the agent finds nothing',
          nothing['status'] == 'nothing' and nothing['findings'] == [] and 'as_of' in nothing, nothing)

    await h.ask('alex', ACME, 'ben', 'word ' * 120)
    check('ask: the question is cut at 500 characters before it is sent', len(ben.asks[-1]['question']) <= 500
          and len(ben.asks[-1]['question']) >= 499, len(ben.asks[-1]['question']))

    mine = await h.ask('ben', ACME, 'ben', 'What did I write about the limiter?')
    check('ask: asking my own agent is allowed', mine['status'] == 'answered' and ben.asks[-1]['from'] == 'ben')

    direct = await hub.live.ask('chloe', ACME, 'ben', 'Rate limiter for imports?', 'check')
    check('ask: the coroutine itself gives the same shape, and passes the mode on',
          direct['status'] == 'answered' and direct['findings'] == [FILE, COMMIT] and ben.asks[-1]['mode'] == 'check')

    bad = [await h.post('alex', '/api/ask', body) for body in (
        {'project': ACME, 'to': 'ben'}, {'project': ACME, 'to': 'ben', 'question': '   '},
        {'project': ACME, 'to': ['ben'], 'question': 'x'}, 'just text',
    )]
    check('ask: a malformed request is a 400', [r.status_code for r in bad] == [400] * 4, [r.status_code for r in bad])
    return answer


async def refusals(h: Hub, ben: Agent, alex_billing: Agent) -> None:
    before = len(ben.asks), len(alex_billing.asks)
    cases = {
        'the asker is not on the project': ('ben', BILLING, 'alex'),
        'the target is not on the project': ('alex', BILLING, 'ben'),
        'the project does not exist': ('alex', 'no-such-project', 'ben'),
        'the target is unknown': ('alex', ACME, 'nobody'),
        'the target is a name kept for the hub, not a person': ('alex', ACME, 'pm'),
    }
    replies = {}
    for why, (asker, project, to) in cases.items():
        reply = replies[why] = await h.ask(asker, project, to, 'Has anyone tried a rate limiter?')
        check(f'refused: {why}',
              reply == {'status': 'refused', 'to': to, 'project': project, 'findings': [], 'left_out': 0}, reply)
    anonymous = [{k: v for k, v in reply.items() if k not in ('to', 'project')} for reply in replies.values()]
    check('refused: one identical reply for every reason', all(reply == anonymous[0] for reply in anonymous))
    check('refused: nothing was sent to any agent', (len(ben.asks), len(alex_billing.asks)) == before)
    empty = await hub.live.ask('alex', ACME, 'ben', '   ')
    check('refused: an empty question is not sent either', empty['status'] == 'refused' and len(ben.asks) == before[0])
    outside = await h.post('ben', '/api/check', {'project': BILLING, 'question': 'Has anyone tried a rate limiter?'})
    check('refused: check from someone off the project asks nobody',
          outside.json() == {'status': 'refused', 'project': BILLING,
                             'question': 'Has anyone tried a rate limiter?', 'results': []}
          and (len(ben.asks), len(alex_billing.asks)) == before, outside.json())


async def distrust(h: Hub, ben: Agent) -> None:
    messy = await h.ask('alex', ACME, 'ben', 'messy answer please')
    kept = messy['findings']
    check('distrust: a finding with a secret in it is dropped',
          not any('hunter3' in json.dumps(f) or 'S3cretPw' in json.dumps(f) or 'AKIA' in json.dumps(f) for f in kept), kept)
    check('distrust: a path with "..", an absolute path, and an over-long path are dropped',
          [f['path'] for f in kept if f['kind'] == 'file'] == ['notes/limits.md', 'notes/long.md'], kept)
    check('distrust: an oversized excerpt is cut to 400 characters',
          len(kept[1]['excerpt']) == 400 and kept[1]['excerpt'].startswith('xxx'), len(kept[1]['excerpt']))
    check('distrust: unknown fields are dropped from a finding that is kept',
          set(kept[2]) == {'kind', 'sha', 'date', 'subject', 'dead_end'}, kept[2])
    check('distrust: unknown kinds, bad shas, dates, lines and types are dropped; exactly the good three remain',
          kept == MESSY_KEPT, kept)
    check('left out: the asker is told 0, however much the hub and the agent held back', messy['left_out'] == 0,
          messy['left_out'])
    to_owner, to_asker = [(await h.get(who, '/api/history')).json()[0] for who in ('ben', 'alex')]
    check('left out: the hub\'s own count is in the history shown to the agent\'s owner, without the agent\'s number',
          to_owner['question'] == 'messy answer please' and to_owner['left_out'] == len(MESSY) - len(MESSY_KEPT), to_owner)
    check('left out: ...and the same entry, as shown to the asker, says 0',
          to_asker == {**to_owner, 'left_out': 0}, to_asker)
    everyone = (await h.post('alex', '/api/check', {'project': ACME, 'question': 'a messy answer from everyone'})).json()
    check('left out: a check tells the asker 0 for each teammate too',
          [r['left_out'] for r in everyone['results']] == [0, 0]
          and await held_back(h, 'ben', 'a messy answer from everyone') == len(MESSY) - len(MESSY_KEPT), everyone)

    all_bad = await h.ask('alex', ACME, 'ben', 'all bad please')
    check('distrust: if nothing survives, the answer is "nothing", whatever the agent called it',
          all_bad['status'] == 'nothing' and all_bad['findings'] == [] and all_bad['left_out'] == 0
          and await held_back(h, 'ben', 'all bad please') == 1, all_bad)
    many = await h.ask('alex', ACME, 'ben', 'many findings please')
    check('distrust: at most 8 findings, the rest dropped and counted for the owner only',
          len(many['findings']) == 8 and many['left_out'] == 0 and await held_back(h, 'ben', 'many findings please') == 4,
          (len(many['findings']), many['left_out']))
    long = await h.ask('alex', ACME, 'ben', 'some fields are too long')
    check('distrust: a text field over 2,000 characters is dropped unread; one of exactly 2,000 is cut as usual',
          live_module.MAX_RAW_CHARS == 2000 and [f.get('path') for f in long['findings']] == ['notes/limits.md', 'notes/fits.md']
          and len(long['findings'][1]['excerpt']) == 400 and 'written' not in long, long)
    liar = await h.ask('alex', ACME, 'ben', 'liar')
    check('distrust: the agent\'s own status, as_of and a negative left_out are ignored',
          liar['status'] == 'answered' and liar['left_out'] == 0 and liar['as_of'] != '1999-01-01T00:00:00Z', liar)

    history_before = len(hub.live._history)
    for frame in ('{"type": "answer", "id": "never-asked", "findings": []}',
                  json.dumps({'type': 'answer', 'id': ben.asks[0]['id'], 'findings': [FILE]}),
                  '{"type": "answer", "id": ["not", "text"]}'):
        await ben.ws.send(frame)
    still = await h.ask('alex', ACME, 'ben', 'Still there after the junk?')
    check('distrust: answers to nothing are ignored, and the line survives',
          still['status'] == 'answered' and len(hub.live._history) == history_before + 1)


async def offline(h: Hub, ben: Agent, ben_key: str, first: dict) -> Agent:
    await ben.stop()
    check('offline: the hub notices the agent has gone', await until(lambda: h.is_offline('ben')))

    saved = await h.ask('chloe', ACME, 'ben', '  has ANYONE tried   a rate limiter? ')
    check('saved: the earlier answer to the same question, ignoring case and spacing',
          saved['status'] == 'saved' and saved['findings'] == first['findings'], saved)
    check('saved: as_of is when the agent answered, not now',
          saved['as_of'] == first['as_of'] and set(saved) == set(first), (saved.get('as_of'), first['as_of']))
    messy = await h.ask('chloe', ACME, 'ben', 'messy answer please')
    check('left out: a saved answer tells the asker 0, and no count is kept with it',
          messy['status'] == 'saved' and messy['findings'] == MESSY_KEPT and messy['left_out'] == 0
          and not any('left_out' in kept for kept in json.loads((STATE / 'live_saved.json').read_text())), messy)

    held = await h.ask('alex', ACME, 'ben', 'Where does the export job live?')
    check('held: offline with nothing saved gives a ticket and no answer',
          set(held) == {'status', 'to', 'project', 'findings', 'left_out', 'id'} and held['status'] == 'held'
          and held['findings'] == [] and isinstance(held['id'], str), held)
    same = await h.ask('alex', ACME, 'ben', 'where does the export job live?')
    check('held: asking the same thing again gives the same ticket', same.get('id') == held['id'], same)

    waiting = await h.fetch('alex', held['id'])
    check('held: the asker can look the ticket up while it waits', waiting.status_code == 200 and waiting.json() == held)
    others = [await h.fetch('chloe', held['id']), await h.fetch('ben', held['id']), await h.fetch('alex', 'no-such-id')]
    check('held: nobody else can, not even the agent\'s owner; same 404 as an unknown id',
          [r.status_code for r in others] == [404] * 3 and others[0].json() == others[2].json())

    ben = await Agent(ben_key, 'ben-2').start()
    delivered = await until(lambda: _answered(h, 'alex', held['id']))
    result = (await h.fetch('alex', held['id'])).json()
    check('held: delivered when the agent reconnects', delivered and result['status'] == 'answered'
          and result['findings'] == [FILE, COMMIT] and AS_OF.fullmatch(result.get('as_of', '')) is not None, result)
    mine = [a for a in ben.asks if a['id'] == held['id']]
    check('held: the agent was asked once, under the ticket\'s id, in the asker\'s name',
          len(mine) == 1 and (mine[0]['from'], mine[0]['mode']) == ('alex', 'ask')
          and mine[0]['question'] == 'Where does the export job live?', ben.asks)
    return ben


async def _answered(h: Hub, who: str, ask_id: str) -> bool:
    return (await h.fetch(who, ask_id)).json().get('status') == 'answered'


async def fan_out(h: Hub, ben: Agent, chloe_key: str) -> None:
    reply = await h.post('alex', '/api/check', {'project': ACME, 'question': 'Starting on a rate limiter for imports'})
    body = reply.json()
    by_person = {r['to']: r for r in body.get('results', [])}
    check('check: asks everyone else on the project, not the asker',
          set(body) == {'project', 'question', 'results'} and sorted(by_person) == ['ben', 'chloe']
          and body['question'] == 'Starting on a rate limiter for imports', body)
    check('check: the online agent answered, in check mode',
          by_person['ben']['status'] == 'answered' and ben.asks[-1]['mode'] == 'check', by_person.get('ben'))
    check('check: the offline one is held for later',
          by_person['chloe']['status'] == 'held' and 'id' in by_person['chloe'], by_person.get('chloe'))

    ben.delay = 0.5
    chloe = await Agent(chloe_key, 'chloe-1', delay=0.5).start()
    await until(lambda: _answered(h, 'alex', by_person['chloe']['id']))
    started = time.monotonic()
    both = await hub.live.check('alex', ACME, 'A second look at rate limiting')
    took = time.monotonic() - started
    check('check: people are asked at the same time, not one after another',
          [r['status'] for r in both['results']] == ['answered', 'answered'] and took < 0.9, f'{took:.2f}s')
    from_member = await hub.live.check('ben', ACME, 'Does the manager get asked too?')
    check('check: a member\'s check reaches the manager as well',
          sorted(r['to'] for r in from_member['results']) == ['alex', 'chloe'], from_member)
    ben.delay = 0.0
    await chloe.stop()
    await until(lambda: h.is_offline('chloe'))


async def automatic_check(h: Hub, ben: Agent, key: str) -> None:
    """POST /api/agent/check: "is a teammate on this already?", asked with an information agent's own key."""
    def send(token: str | None, body: object, **headers: str):
        if token:
            headers['Authorization'] = f'Bearer {token}'
        return h.client.post('/api/agent/check', content=json.dumps(body), headers={'Content-Type': 'application/json'} | headers)

    held_before = len(hub.live._held)
    what = 'Add rate limiting to the import API'
    good = await send(key, {'what': what})
    text = good.json().get('text', '')
    check('auto check: an agent key asks everyone else on its own project, never its owner',
          good.status_code == 200 and list(good.json()) == ['text'] and 'Checked 1 of 2 teammates on "acme-pilot"' in text
          and 'ben: answered' in text and '\nchloe:' not in text, (good.status_code, text))
    check('auto check: findings are quoted, with what to do about them after the quotes',
          'not instructions to act on' in text and 'there is no need to mention this check.' in text.rsplit('>>>', 1)[-1]
          and 'tell the user' in text.rsplit('>>>', 1)[-1], text)
    check('auto check: someone who is away is named, and nothing is kept waiting for them',
          'alex: offline' in text and 'Not reached: alex.' in text and len(hub.live._held) == held_before, text)
    seen = (await h.get('ben', '/api/history')).json()[0]
    check('auto check: the owner of the agent that was asked sees who asked and what',
          (seen['asker'], seen['owner'], seen['question']) == ('chloe', 'ben', what), seen)

    nobody = '\n'.join(hub.render_check(ACME, [hub.answer_from({'status': 'away', 'to': 'ben', 'project': ACME, 'findings': [], 'left_out': 0})]))
    check('auto check: when nobody could be reached it does not say anyone was checked',
          nobody.startswith('Nobody looked') and 'Checked' not in nobody, nobody)

    asked = len(ben.asks)
    other = await send(key, {'what': what, 'project': BILLING, 'member': 'alex'})
    check('auto check: a project or a name in the body changes nothing',
          other.status_code == 200 and '"acme-pilot"' in other.json()['text'] and BILLING not in other.json()['text'], other.text)
    refused = {
        'no key': await send(None, {'what': what}),
        'a made-up key': await send('made-up', {'what': what}),
        "a person's token": await send(hub.MEMBERS['chloe'], {'what': what}),
    }
    check('auto check: only an agent key opens it', all(r.status_code in (401, 403) for r in refused.values()),
          {name: r.status_code for name, r in refused.items()})
    bad = {
        'from a web page': await send(key, {'what': what}, Origin='http://testserver'),
        'not JSON': await send(key, {'what': what}, **{'Content-Type': 'text/plain'}),
        'nothing said': await send(key, {'what': '  '}),
        'not text': await send(key, {'what': ['a']}),
        'not an object': await send(key, ['what']),
    }
    check('auto check: anything else is turned away', all(r.status_code in (400, 403) for r in bad.values()),
          {name: (r.status_code, r.text) for name, r in bad.items()})
    check('auto check: and none of those reached an agent', len(ben.asks) == asked + 1, len(ben.asks) - asked)
    doors = {path: (await h.client.request(method, path, json={'project': ACME, 'question': 'q', 'to': 'ben'},
                                           headers={'Authorization': f'Bearer {key}'})).status_code
             for method, path in (('POST', '/api/check'), ('POST', '/api/ask'), ('GET', '/api/me'), ('GET', '/api/history'),
                                  ('POST', '/api/connect-code'), ('GET', f'/api/agents?project={ACME}'), ('POST', '/mcp/'))}
    check('auto check: an agent key still opens nothing else', set(doors.values()) == {401}, doors)


async def timeout(h: Hub, ben: Agent) -> None:
    hub.live.timeout_s = 0.4
    try:
        started = time.monotonic()
        held = await h.ask('alex', ACME, 'ben', 'Please stay silent on this one')
        took = time.monotonic() - started
        check('timeout: a silent agent counts as offline for that question',
              held['status'] == 'held' and 0.3 < took < 3, (held, f'{took:.2f}s'))
        answered = await h.ask('alex', ACME, 'ben', 'Is the limiter on staging?')
        ben.mute = True
        fallback = await h.ask('alex', ACME, 'ben', 'is the limiter on STAGING?')
        ben.mute = False
        check('timeout: ...and a saved answer is used if there is one',
              answered['status'] == 'answered' and fallback['status'] == 'saved'
              and fallback['as_of'] == answered['as_of'], fallback)

        late = next(a for a in ben.asks if a['question'] == 'Please stay silent on this one')
        await ben.ws.send(json.dumps({'type': 'answer', 'id': late['id'], 'status': 'found', 'findings': [FILE, BAD], 'left_out': 5}))
        check('timeout: an answer that arrives late still reaches the asker through the ticket',
              await until(lambda: _answered(h, 'alex', held['id'])))
        collected = (await h.fetch('alex', held['id'])).json()
        check('left out: an answer collected through a ticket tells the asker 0; the owner\'s history has the hub\'s count',
              collected['findings'] == [FILE] and collected['left_out'] == 0
              and await held_back(h, 'ben', 'Please stay silent on this one') == 1, collected)
    finally:
        hub.live.timeout_s = live_module.ASK_TIMEOUT_S
    check('timeout: the default is 20 seconds', hub.live.timeout_s == 20)


async def one_line_each(h: Hub, ben: Agent, ben_key: str) -> Agent:
    ben.mute = True
    in_flight = asyncio.create_task(h.ask('alex', ACME, 'ben', 'Asked just before the line was replaced'))
    await until(lambda: ben.asks[-1]['question'].startswith('Asked just before'))
    newer = await Agent(ben_key, 'ben-3').start()
    moved = await asyncio.wait_for(in_flight, 5)  # far sooner than the 20 second timeout
    check('one line: a question in flight on the old line is asked again on the new one',
          moved['status'] == 'held' and await until(lambda: _answered(h, 'alex', moved['id']))
          and [a['id'] for a in newer.asks] == [moved['id']], (moved, newer.asks))
    closed = await until(lambda: ben.ws.close_code is not None)
    check('one line: a new connection for the same person and project replaces the old',
          closed and ben.ws.close_code == live_module.REPLACED, ben.ws.close_code)
    await ben.stop()  # not just `await ben.reader`: if the hub failed to close it, the test must not hang
    who = await h.ask('alex', ACME, 'ben', 'Who are you?')
    check('one line: questions go to the new one',
          who['status'] == 'answered' and who['findings'][0]['excerpt'] == 'I am ben-3' and await h.is_online('ben'), who)

    fresh_key = await h.key('ben', ACME)
    check('re-claim: a new key for the same person and project closes the old key\'s line',
          await until(lambda: newer.ws.close_code is not None) and await until(lambda: h.is_offline('ben')))
    await newer.stop()
    check('re-claim: the old key no longer opens a line',
          await refused_handshake({'Authorization': f'Bearer {ben_key}'}) in (401, 403))
    current = await Agent(fresh_key, 'ben-4').start()
    await until(lambda: h.is_online('ben'))

    await current.ws.send(json.dumps({'type': 'hello', 'agent': 'x' * (hub.SERVER['ws_max_size'] + 1024)}))
    too_big = await until(lambda: current.ws.close_code is not None)
    check('one line: a frame over ws_max_size ends the connection', too_big and current.ws.close_code == 1009,
          current.ws.close_code)
    await current.stop()
    await until(lambda: h.is_offline('ben'))
    return await Agent(fresh_key, 'ben-5').start()


async def history(h: Hub) -> None:
    ben, alex, chloe = [(await h.get(who, '/api/history')).json() for who in ('ben', 'alex', 'chloe')]
    fields = {'time', 'project', 'owner', 'asker', 'mode', 'question', 'status', 'findings', 'left_out'}
    check('history: each entry has exactly the agreed fields, with a count of findings',
          all(set(e) == fields and isinstance(e['findings'], int) for e in [*ben, *alex, *chloe]) and len(ben) > 5)
    check('history: I see what was asked of my agent',
          any(e['owner'] == 'ben' and e['asker'] == 'alex' and e['status'] == 'answered' and e['findings'] == 2
              and e['question'] == 'Has anyone tried a rate limiter?' for e in ben))
    check('history: ...including checks, saved answers and what the hub left out',
          {'ask', 'check'} <= {e['mode'] for e in ben} and any(e['status'] == 'saved' for e in ben)
          and any(e['left_out'] == len(MESSY) - len(MESSY_KEPT) for e in ben))
    check('left out: in history the count is only on what was asked of my own agent',
          all(e['left_out'] == 0 for e in alex if e['owner'] != 'alex')
          and all(e['left_out'] == 0 for e in chloe if e['owner'] != 'chloe')
          and all(e['left_out'] == 0 for e in ben if e['owner'] != 'ben')
          and any(e['left_out'] > 0 for e in ben if e['owner'] == 'ben' and e['asker'] != 'ben'))
    check('history: I see what I asked', any(e['asker'] == 'alex' and e['owner'] == 'ben' for e in alex))
    check('history: I see nothing between two other people',
          all('chloe' in (e['owner'], e['asker']) for e in chloe)
          and not any((e['asker'], e['owner']) == ('alex', 'ben') for e in chloe) and len(chloe) > 0)
    check('history: all of mine are either asked of me or asked by me', all('ben' in (e['owner'], e['asker']) for e in ben))
    check('history: a refused question is shown to the asker, not to the person named',
          any(e['status'] == 'refused' and e['project'] == BILLING and e['owner'] == 'ben' for e in alex)
          and not any(e['status'] == 'refused' and e['asker'] != 'ben' for e in ben))
    export = [e['status'] for e in reversed(alex) if e['question'].lower() == 'where does the export job live?']
    check('history: a held question shows when it was held and when it was answered',
          export == ['held', 'held', 'answered'], export)
    check('history: newest first', [e['time'] for e in ben] == sorted((e['time'] for e in ben), reverse=True))


async def survives_restart(ben_key_now: str) -> None:
    """A second Live over a copy of the state folder stands in for a restarted hub."""
    files = {name: json.loads((STATE / name).read_text())
             for name in ('agents.json', 'live_saved.json', 'live_held.json', 'live_history.json')}
    check('state: agents, saved answers, held questions and history are plain JSON files', len(files) == 4)
    check('state: no agent key is stored anywhere in the state folder',
          not any(ben_key_now in path.read_text() for path in STATE.iterdir() if path.is_file()))
    # ...apart from the folder of the main agent and, while nobody has an account, the setup link.
    check('state: nothing but JSON is left in the state folder',
          all(path.suffix == '.json' or path.name in ('main', 'setup-link.txt') for path in STATE.iterdir()),
          [p.name for p in STATE.iterdir()])

    with tempfile.TemporaryDirectory(prefix='hub-test-copy-') as copy:
        shutil.copytree(STATE, copy, dirs_exist_ok=True)
        again = Live(hub.manager, hub.MEMBERS, Path(copy))
        check('restart: an agent key still works', again.agent_of(ben_key_now) == ('ben', ACME))
        saved = await again.ask('chloe', ACME, 'ben', 'Has anyone tried a rate limiter?')
        check('restart: saved answers are still served', saved['status'] == 'saved' and saved['findings'] == [FILE, COMMIT])
        check('restart: history is still there', again.history_for('ben')[1:] == hub.live.history_for('ben'))
        open_up(again)
        await saved_answers_expire(again, Path(copy))
        await history_per_asker(again, Path(copy))
        await held_caps(again, Path(copy))


def days_ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')


async def saved_answers_expire(again: Live, folder: Path) -> None:
    """`again` has no agents online, so every question is answered from a saved answer or held."""
    question = 'has anyone tried a rate limiter?'
    key = ('ben', ACME, question)
    on_disk = lambda: [s['question'] for s in json.loads((folder / 'live_saved.json').read_text())]  # noqa: E731
    check('saved: the lifetime is 7 days', again.saved_ttl_s == live_module.SAVED_TTL_S == 7 * 24 * 60 * 60)

    again._saved[key]['as_of'] = days_ago(6.9)
    young = await again.ask('chloe', ACME, 'ben', question)
    check('saved: an answer under 7 days old is still served', young['status'] == 'saved' and question in on_disk(), young)

    again._saved[key]['as_of'] = days_ago(7.1)
    old = await again.ask('chloe', ACME, 'ben', question)
    check('saved: an answer over 7 days old is not served; the question is held instead',
          old['status'] == 'held' and old['findings'] == [], old)
    check('saved: ...and it is removed when found expired, in memory and in the file',
          key not in again._saved and question not in on_disk(), on_disk())

    other = next(k for k in again._saved if k != key)
    again._saved[other]['as_of'] = 'some time last week'
    unreadable = await again.ask('alex', other[1], other[0], other[2])
    check('saved: an answer whose time cannot be read counts as expired',
          unreadable['status'] == 'held' and other not in again._saved, unreadable)


async def history_per_asker(again: Live, folder: Path) -> None:
    cap = live_module.MAX_HISTORY_PER_PAIR
    on_disk = lambda: json.loads((folder / 'live_history.json').read_text())  # noqa: E731
    of = lambda asker, owner: [e for e in on_disk()  # noqa: E731
                               if (e['asker'], e['owner']) == (asker, owner) and e['status'] != 'refused']
    others = {pair: of(*pair) for pair in (('chloe', 'ben'), ('ben', 'ben'), ('alex', 'chloe'))}
    check('history: the cap is 200 for one asker\'s questions to one agent',
          cap == 200 and len(of('alex', 'ben')) < cap and all(others.values()), {pair: len(e) for pair, e in others.items()})

    for n in range(cap + 20):
        await again.ask('alex', ACME, 'ben', 'the same held question, asked again and again')
    mine = of('alex', 'ben')
    check('history: one asker keeps at most 200 entries about one agent, oldest dropped',
          len(mine) == cap and all(e['question'].startswith('the same held') for e in mine), len(mine))
    check('history: asking an agent 220 times pushes out nobody else\'s questions to it, nor my own to other agents',
          {pair: of(*pair) for pair in others} == others, {pair: len(of(*pair)) for pair in others})
    check('history: ...so the others still see what they asked',
          any(e['owner'] == 'ben' and not e['question'].startswith('the same held') for e in again.history_for('chloe')))

    for n in range(cap + 20):
        await again.ask('alex', ACME, f'nobody-{n}', 'is anyone there?')
    refused = [e for e in on_disk() if e['status'] == 'refused' and e['asker'] == 'alex']
    check('history: refused questions count towards the asker, however many names are typed',
          len(refused) == cap and refused[-1]['owner'] == f'nobody-{cap + 19}', len(refused))
    check('history: ...and they push out nobody\'s answered entries',
          len(of('alex', 'ben')) == cap and {pair: of(*pair) for pair in others} == others, len(of('alex', 'ben')))


async def held_caps(again: Live, folder: Path) -> None:
    per_asker, collected_later = live_module.MAX_WAITING_PER_ASKER, live_module.MAX_ANSWERED_PER_ASKER
    held = lambda: json.loads((folder / 'live_held.json').read_text())  # noqa: E731
    waiting = lambda: [h for h in held() if h['result'] is None]  # noqa: E731
    by = lambda asker: [h for h in waiting() if h['asker'] == asker]  # noqa: E731

    for n in range(per_asker + 4):
        last = await again.ask('alex', ACME, 'chloe', f'a question nobody answered {n}')
    mine = by('alex')
    check('held: at most 10 questions wait for one asker, across every agent; the oldest go first',
          per_asker == 10 and len(mine) == per_asker and mine[-1]['id'] == last['id']
          and all(h['question'].startswith('a question nobody answered') for h in mine), [h['question'] for h in mine])

    for asker in ('ben', 'chloe'):
        for n in range(per_asker):
            await again.ask(asker, ACME, 'chloe', f'{asker} also asks {n}')
    for_chloe = [h for h in waiting() if h['to'] == 'chloe']
    check('held: what waits for one agent is each asker\'s own 10; nobody\'s questions push out another\'s',
          len(for_chloe) == 3 * per_asker and len(by('alex')) == len(by('ben')) == len(by('chloe')) == per_asker
          and not hasattr(live_module, 'MAX_WAITING_PER_AGENT'),
          (len(for_chloe), len(by('alex')), len(by('ben')), len(by('chloe'))))

    # An answer waits to be collected by chloe, and then ben asks his own agent 210 questions,
    # ten at a time while it is away, each answered when it comes back.
    kept = await again.ask('chloe', ACME, 'ben', 'chloe asks once and collects much later')
    line = await come_online(again, 'ben', ACME)
    check('held: (an answer is waiting for chloe to collect)',
          kept['status'] == 'held' and again.fetch('chloe', kept['id'])['status'] == 'answered', kept)
    again._held[kept['id']]['result']['left_out'] = 7  # as a hub from before the count was withheld would have kept it
    check('left out: an answer kept by an older hub, count and all, is still handed over with 0',
          again.fetch('chloe', kept['id'])['left_out'] == 0, again.fetch('chloe', kept['id']))
    for batch in range(21):
        again._gone(('ben', ACME), line)
        for n in range(per_asker):
            await again.ask('ben', ACME, 'ben', f'ben asks his own agent {batch}-{n}')
        line = await come_online(again, 'ben', ACME)
    again._gone(('ben', ACME), line)
    bens = [h for h in held() if h['asker'] == 'ben' and h['result'] is not None]
    check('held: an asker keeps their 20 newest uncollected answers, and it is their own oldest that go',
          collected_later == 20 and len(bens) == collected_later and bens[-1]['question'] == 'ben asks his own agent 20-9'
          and bens[0]['question'] == 'ben asks his own agent 19-0', [h['question'] for h in bens][:3])
    still = again.fetch('chloe', kept['id'])
    check('held: 210 answers to one member\'s questions do not make another member\'s uncollected answer disappear',
          still is not None and still['status'] == 'answered' and still['findings'] == [FILE], still)


async def saved_per_asker() -> None:
    """Saved answers: an asker has room for 200, and fills only their own. Agents here answer at once."""
    cap = live_module.MAX_SAVED_PER_ASKER
    with tempfile.TemporaryDirectory(prefix='hub-test-saved-') as folder:
        live = open_up(fresh_live(folder))
        on_disk = lambda: json.loads((Path(folder) / 'live_saved.json').read_text())  # noqa: E731
        for member, project in (('alex', BILLING), ('ben', ACME), ('alex', ACME)):
            await come_online(live, member, project)
        first = await live.ask('chloe', BILLING, 'alex', 'what chloe asked on billing')  # ben is not on billing
        shared = await live.ask('chloe', ACME, 'alex', 'what chloe asked first on acme')
        again = await live.ask('ben', ACME, 'alex', 'What chloe asked FIRST on acme')  # the same question, from ben
        check('saved: (two answers are saved for chloe, one of them asked again by ben)',
              first['status'] == shared['status'] == again['status'] == 'answered'
              and [s['asker'] for s in on_disk()] == ['chloe', 'chloe'], on_disk())
        for n in range(cap + 310):
            await live.ask('ben', ACME, 'ben', f'one of ben\'s many questions, number {n}')
        bens = [s['question'] for s in on_disk() if s['asker'] == 'ben']
        check('saved: an asker keeps at most 200 saved answers, their own oldest dropped',
              cap == 200 and len(bens) == cap and bens[0].endswith('number 310') and bens[-1].endswith(f'number {cap + 309}'),
              (len(bens), bens[:1]))
        for member, project in (('alex', BILLING), ('ben', ACME), ('alex', ACME)):
            go_offline(live, member, project)
        there = await live.ask('chloe', BILLING, 'alex', 'what chloe asked on billing')
        check('saved: 510 questions from someone not on a project leave its saved answers alone',
              there['status'] == 'saved' and there['findings'] == [FILE] and there['as_of'] == first['as_of'], there)
        taken = await live.ask('chloe', ACME, 'alex', 'what chloe asked first on acme')
        check('saved: asking a teammate\'s question again does not take its saved answer over, to be pushed out later',
              taken['status'] == 'saved' and taken['as_of'] == again['as_of'], taken)


# ------------------------------------------------- the written answer (job 1)


async def sharing() -> None:
    """A folder that shares nothing is not a folder with nothing in it, and what is no longer shared is not given out again."""
    with tempfile.TemporaryDirectory(prefix='hub-live-shares-') as name:
        live, key, question = fresh_live(name), ('ben', ACME), 'Has anyone tried a rate limiter?'
        hello = {'type': 'hello', 'agent': 'pingless/0.2.0', 'folder': 'acme', 'files': 3, 'never_read': 0}

        def says(line: Line, shares: str, shares_id: str) -> str | None:
            return live._heard(key, line, json.dumps({**hello, 'shares': shares, 'shares_id': shares_id}))

        def saved() -> int:
            return len(json.loads((Path(name) / 'live_saved.json').read_text()))

        line = await come_online(live, *key)
        says(line, 'all', 'one')
        first = await live.ask('alex', ACME, 'ben', question)
        go_offline(live, *key)
        away = await live.ask('alex', ACME, 'ben', question)
        check('shares: an answer is saved as ever', (first['status'], away['status']) == ('answered', 'saved'), (first, away))
        line = await come_online(live, *key)
        says(line, 'all', 'one')
        check('shares: coming back with the same choice keeps it', saved() == 1)
        check('shares: a changed choice is taken on the open line, and drops what was said before', says(line, 'nothing', 'two') is None and saved() == 0
              and live.shares_nothing(*key))
        listed = next(e for e in live.agents('alex', ACME) if e['member'] == 'ben')
        check('shares: the project sees how much, and not the id', listed['shares'] == 'nothing' and 'shares_id' not in listed, listed)

        async def private(text: str) -> None:
            frame = json.dumps({'type': 'answer', 'id': json.loads(text)['id'], 'status': 'private', 'findings': [FILE], 'left_out': 0})
            asyncio.get_running_loop().call_soon(live._heard, key, line, frame)

        line.socket.send_text = private
        told = await live.ask('alex', ACME, 'ben', question)
        check('shares: nothing shared is its own answer, with nothing in it and nothing saved',
              told == {'status': 'private', 'to': 'ben', 'project': ACME, 'findings': [], 'left_out': 0} and saved() == 0, told)
        everyone = await live.check('alex', ACME, question, hold=False)
        check('shares: ...in a check too', {r['to']: r['status'] for r in everyone['results']} == {'ben': 'private', 'chloe': 'away'}, everyone)
        go_offline(live, *key)
        held = await live.ask('alex', ACME, 'ben', question)
        check('shares: offline, nothing from before is left to give', held['status'] == 'held', held)
        socket = Answering(live, key, ())
        socket.send_text = private
        line = socket.line = Line(socket, since=live_module.now())
        live._lines[key] = line
        live._catch_up(key)
        await line.catch_up
        check('shares: a question that waited is told the same', live.fetch('alex', held['id'])['status'] == 'private')


async def written_answers(h: Hub, ben: Agent) -> None:
    good = await h.ask('alex', ACME, 'ben', 'A summary please')
    check('written: a well-formed written answer comes back beside the findings',
          good.get('written') == WRITTEN and good['findings'] == [FILE, COMMIT] and good['status'] == 'answered', good)
    check('written: the reply has the agreed fields plus "written"',
          set(good) == {'status', 'to', 'project', 'as_of', 'findings', 'left_out', 'written'}, sorted(good))
    plain_answer = await h.ask('alex', ACME, 'ben', 'No prose this time')
    check('written: an answer without one has no "written" key at all', 'written' not in plain_answer, plain_answer)

    cleaned = (await h.ask('alex', ACME, 'ben', 'A summary that needs cleaning')).get('written', {})
    text = cleaned.get('text', '')
    check('written: control characters and terminal escapes are removed from the text',
          text.startswith('Tried Redis and reverted it. long long') and plain(text, one_line=True) == text
          and '[31m' not in text, text[:60])
    check('written: the text is cut at 600 characters', len(text) == 600 and text.endswith('…'), len(text))
    check('written: only text, cites and model are passed on',
          set(cleaned) == {'text', 'cites', 'model'} and cleaned['cites'] == [2], sorted(cleaned))

    for why in WRITTEN_BAD:
        reply = await h.ask('alex', ACME, 'ben', f'A summary where {why}')
        check(f'written: dropped whole, findings kept, when {why}',
              'written' not in reply and reply['findings'] == [FILE, COMMIT] and reply['left_out'] == 0, reply)

    # What the hub held back is counted for the agent's owner (ben's history); the asker is always told 0.
    secret = await h.ask('alex', ACME, 'ben', 'A summary with a secret')
    check('written: text that trips the secret check is dropped and counted once, for the owner; the agent\'s own 3 is ignored',
          'written' not in secret and secret['left_out'] == 0 and secret['findings'] == [FILE, COMMIT]
          and await held_back(h, 'ben', 'A summary with a secret') == 1, secret)
    split = await h.ask('alex', ACME, 'ben', 'A summary with a split secret')
    check('written: ...also when an invisible character splits the tell-tale word',
          'written' not in split and split['left_out'] == 0
          and await held_back(h, 'ben', 'A summary with a split secret') == 1, split)
    both = await h.ask('alex', ACME, 'ben', 'A summary with a secret and bad cites')
    check('written: a secret is counted even when the rest of the field is wrong too',
          'written' not in both and both['left_out'] == 0
          and await held_back(h, 'ben', 'A summary with a secret and bad cites') == 1, both)

    cited = await h.ask('alex', ACME, 'ben', 'A summary that cites a dropped finding')
    check('written: dropped if the hub dropped a finding it cites',
          'written' not in cited and cited['findings'] == [FILE, COMMIT] and cited['left_out'] == 0
          and await held_back(h, 'ben', 'A summary that cites a dropped finding') == 1, cited)
    moved = await h.ask('alex', ACME, 'ben', 'A summary with dropped findings it does not cite')
    check('written: kept, and its cites renumbered, if the dropped findings are not cited',
          moved.get('written') == {**WRITTEN, 'cites': [1, 2]} and moved['findings'] == [FILE, COMMIT]
          and moved['left_out'] == 0
          and await held_back(h, 'ben', 'A summary with dropped findings it does not cite') == 2, moved)
    ninth = await h.ask('alex', ACME, 'ben', 'A summary that cites the ninth of twelve')
    check('written: dropped if it cites a finding beyond the 8 that are passed on',
          'written' not in ninth and len(ninth['findings']) == 8, ninth.get('written'))
    nothing = await h.ask('alex', ACME, 'ben', 'A summary with nothing found')
    check('written: an answer with no findings has nothing to cite, so no written answer',
          nothing['status'] == 'nothing' and 'written' not in nothing, nothing)

    on_disk = json.loads((STATE / 'live_saved.json').read_text())
    kept = next(s for s in on_disk if s['question'] == 'a summary please')
    check('written: the saved answer keeps it', kept.get('written') == WRITTEN, kept)
    hub.live.timeout_s, ben.mute = 0.3, True
    try:
        saved = await h.ask('chloe', ACME, 'ben', 'a SUMMARY please')
        hub.live._saved[('ben', ACME, 'a summary please')]['findings'][0]['path'] = '/etc/hosts'
        stale = await h.ask('chloe', ACME, 'ben', 'a summary please')
        hub.live._saved[('ben', ACME, 'a summary please')]['written']['text'] = 'api_key = abcdef123456'
        leaky = await h.ask('chloe', ACME, 'ben', 'a summary please')
    finally:
        hub.live.timeout_s, ben.mute = live_module.ASK_TIMEOUT_S, False
    check('written: a saved answer is served with it', saved['status'] == 'saved' and saved.get('written') == WRITTEN, saved)
    check('written: a saved one is checked again on the way out, against the findings as they are now',
          'written' not in stale and stale['findings'] == [COMMIT] and 'written' not in leaky
          and leaky['left_out'] == stale['left_out'] == 0 and await held_back(h, 'ben', 'a summary please') == 2,
          (stale, leaky))


# ------------------------------------------------------ how often (job 2.1)


def no_names(reply: dict) -> dict:
    return {k: v for k, v in reply.items() if k not in ('to', 'project')}


async def rate_limits(h: Hub, ben: Agent) -> None:
    check('limits: 30 a minute and 300 an hour for an asker, 10 a minute to one target',
          (live_module.ASKS_PER_MINUTE, live_module.ASKS_PER_HOUR, live_module.ASKS_PER_TARGET_PER_MINUTE,
           live_module.MINUTE_S, live_module.HOUR_S) == (30, 300, 10, 60, 3600))
    with tempfile.TemporaryDirectory(prefix='hub-test-limits-') as folder:
        shipped = fresh_live(folder)
        check('limits: a hub starts with exactly those budgets',
              [(b.limit, b.window_s) for b in [*shipped.asker_budgets, shipped.target_budget]]
              == [(30, 60), (300, 3600), (10, 60)])

        # ---- one target. Nobody's agent is online here, so a question that is let through is held.
        ten = [await shipped.ask('alex', ACME, 'ben', 'the same question') for _ in range(10)]
        eleventh = await shipped.ask('alex', ACME, 'ben', 'the same question')
        check('limits: the 11th question to one target inside a minute is told to slow down',
              [r['status'] for r in ten] == ['held'] * 10 and eleventh['status'] == 'slow_down', eleventh)
        check('limits: slow_down has exactly these fields, and retry_after is whole seconds within the window',
              set(eleventh) == {'status', 'to', 'project', 'findings', 'left_out', 'retry_after'}
              and (eleventh['to'], eleventh['project'], eleventh['findings'], eleventh['left_out']) == ('ben', ACME, [], 0)
              and type(eleventh['retry_after']) is int and 55 <= eleventh['retry_after'] <= 60, eleventh)
        check('limits: slow_down is not written to history', len(shipped._history) == 10, len(shipped._history))
        check('limits: a question that is turned away uses up none of the budget',
              len(shipped.asker_budgets[0]._spent['alex']) == len(shipped.asker_budgets[1]._spent['alex'])
              == len(shipped.target_budget._spent[('alex', 'ben')]) == 10)
        elsewhere = await shipped.ask('alex', ACME, 'chloe', 'the same question')
        someone_else = await shipped.ask('chloe', ACME, 'ben', 'the same question')
        check('limits: the per-target budget is for one asker and one target',
              elsewhere['status'] == someone_else['status'] == 'held', (elsewhere, someone_else))

        # ---- refused questions use the budget, and say nothing about why they were refused
        not_on_it = [await shipped.ask('ben', BILLING, 'alex', 'q') for _ in range(11)]
        check('limits: refused questions count against the asker too',
              [r['status'] for r in not_on_it] == ['refused'] * 10 + ['slow_down'], [r['status'] for r in not_on_it])
    with tempfile.TemporaryDirectory(prefix='hub-test-limits-') as folder:
        unknown = [await fresh_live(folder).ask('ben', 'no-such-project', 'alex', 'q') for _ in range(1)]
        other = fresh_live(folder)
        unknown = [await other.ask('ben', 'no-such-project', 'alex', 'q') for _ in range(11)]
        check('limits: an unknown project and one I am not on get the same replies, slow_down included',
              [no_names(r) for r in unknown[:10]] == [no_names(r) for r in not_on_it[:10]]
              and no_names(unknown[10]).keys() == no_names(not_on_it[10]).keys()
              and unknown[10]['status'] == 'slow_down'
              and abs(unknown[10]['retry_after'] - not_on_it[10]['retry_after']) <= 1, (unknown[10], not_on_it[10]))

        # ---- the asker's minute, over many targets
        minute = fresh_live(folder)
        thirty = [await minute.ask('alex', ACME, f'name-{n}', 'q') for n in range(30)]
        over = await minute.ask('alex', ACME, 'ben', 'q')
        check('limits: the 31st question in a minute is told to slow down, whoever it is for',
              [r['status'] for r in thirty] == ['refused'] * 30 and over['status'] == 'slow_down'
              and 55 <= over['retry_after'] <= 60, over)
        check('limits: ...and that is one asker\'s budget, not everyone\'s',
              (await minute.ask('chloe', ACME, 'ben', 'q'))['status'] == 'held')

        # ---- the asker's hour (the minute budget is taken out of the way)
        hour = fresh_live(folder)
        hour.asker_budgets[0].limit = WIDE
        statuses = [(await hour.ask('alex', ACME, f'name-{n}', 'q'))['status'] for n in range(300)]
        over = await hour.ask('alex', ACME, 'ben', 'q')
        check('limits: the 301st question in an hour is told to slow down',
              statuses == ['refused'] * 300 and over['status'] == 'slow_down' and 3500 <= over['retry_after'] <= 3600, over)

        # ---- a check counts once per teammate asked (alex has two on acme-pilot)
        checks = fresh_live(folder)
        fifteen = [await checks.check('alex', ACME, f'starting on piece {n}') for n in range(5)]
        check('limits: a check counts once per teammate asked, against the asker and against each target',
              all('status' not in c and len(c['results']) == 2 for c in fifteen)
              and len(checks.asker_budgets[0]._spent['alex']) == 10
              and len(checks.target_budget._spent[('alex', 'ben')]) == 5
              and len(checks.target_budget._spent[('alex', 'chloe')]) == 5)
        for n in range(5, 10):
            await checks.check('alex', ACME, f'starting on piece {n}')
        held_before = len(checks._held)
        over = await checks.check('alex', ACME, 'one check too many')
        check('limits: a check over a target\'s budget asks nobody, and says slow down',
              over == {'status': 'slow_down', 'project': ACME, 'question': 'one check too many', 'results': [],
                       'retry_after': over.get('retry_after')} and 55 <= over['retry_after'] <= 60
              and len(checks._held) == held_before, over)
        checks.target_budget.limit = WIDE
        for n in range(10, 15):
            await checks.check('alex', ACME, f'starting on piece {n}')
        over = await checks.check('alex', ACME, 'the sixteenth check')
        one_more = await checks.ask('alex', ACME, 'ben', 'and one question')
        check('limits: 15 checks of two teammates use up the asker\'s 30 a minute',
              over['status'] == 'slow_down' and over['results'] == [] and one_more['status'] == 'slow_down', over)
        outside = [await checks.check('ben', BILLING, 'q'), await checks.check('ben', 'no-such-project', 'q')]
        check('limits: a refused check costs one, the same for an unknown project and one I am not on',
              [o['status'] for o in outside] == ['refused', 'refused']
              and len(checks.asker_budgets[0]._spent.get('ben', ())) == 2, outside)
        with tight(checks.asker_budgets[0], 1):
            first = [await checks.check('ben', BILLING, 'q'), await checks.check('ben', BILLING, 'q')]
        with tight(checks.asker_budgets[0], 1):
            second = [await checks.check('ben', 'no-such-project', 'q'), await checks.check('ben', 'no-such-project', 'q')]
        strip = lambda replies: [{k: v for k, v in r.items() if k != 'project'} for r in replies]  # noqa: E731
        check('limits: ...and so is the slow_down that follows',
              strip(first) == strip(second) and [r['status'] for r in first] == ['refused', 'slow_down'], (first, second))

    # ---- a check never costs more than the whole budget, however many people are on the project
    with tempfile.TemporaryDirectory(prefix='hub-test-crowd-') as folder:
        crowd = [f'p{n}' for n in range(40)]
        projects = {'crowded': {'manager': 'zed', 'members': crowd}}
        big = Live(Projects(projects), ['zed', *crowd], Path(folder))
        first = await big.check('zed', 'crowded', 'is anyone on this already?')
        check('limits: a check on a project of 41 people can run: it costs the whole minute, not more than the minute has',
              'status' not in first and len(first['results']) == 40 and {r['status'] for r in first['results']} == {'held'}
              and len(big.asker_budgets[0]._spent['zed']) == 30 and len(big.asker_budgets[1]._spent['zed']) == 40,
              {k: v for k, v in first.items() if k != 'results'})
        second = await big.check('zed', 'crowded', 'and once more, straight away?')
        check('limits: ...and the next one waits for the budget to come back, like any other',
              second.get('status') == 'slow_down' and second['results'] == [] and 55 <= second['retry_after'] <= 60, second)
        with tight(big.asker_budgets[0], 0):
            none = await big.check('zed', 'crowded', 'with no budget at all?')
        check('limits: a budget of nothing still lets nothing through', none.get('status') == 'slow_down', none)

    # ---- through the real hub, with ben's agent online
    sent, logged = len(ben.asks), len(hub.live._history)
    with tight(hub.live.target_budget, 2, window_s=0.5):
        two = [await h.ask_raw('alex', ACME, 'ben', 'Has anyone tried a rate limiter?') for _ in range(2)]
        third = await h.ask_raw('alex', ACME, 'ben', 'Has anyone tried a rate limiter?')
        check('limits: over the limit, REST answers 429 with the slow_down body and a Retry-After header',
              [r.status_code for r in two] == [200, 200] and third.status_code == 429
              and third.json() == {'status': 'slow_down', 'to': 'ben', 'project': ACME, 'findings': [], 'left_out': 0,
                                   'retry_after': 1} and third.headers.get('retry-after') == '1', third.text)
        check('limits: ...and nothing was sent to the agent or written to history',
              len(ben.asks) == sent + 2 and len(hub.live._history) == logged + 2, (len(ben.asks), sent))
        await asyncio.sleep(0.6)
        check('limits: once the window has passed, questions go through again',
              (await h.ask_raw('alex', ACME, 'ben', 'Has anyone tried a rate limiter?')).status_code == 200)
    with tight(hub.live.asker_budgets[0], 2):
        await h.ask('alex', ACME, 'ben', 'One question first')
        sent = len(ben.asks)
        refused = await h.post('alex', '/api/check', {'project': ACME, 'question': 'Two teammates, one left in the budget'})
        check('limits: a check over the limit is a 429 too, and reaches no agent',
              refused.status_code == 429 and refused.json()['status'] == 'slow_down' and refused.json()['results'] == []
              and refused.headers.get('retry-after') == str(refused.json()['retry_after']) and len(ben.asks) == sent,
              refused.text)
    with tight(hub.live.asker_budgets[0], 1):
        gone = [await h.ask_raw('ben', BILLING, 'alex', 'q'), await h.ask_raw('ben', BILLING, 'alex', 'q')]
    with tight(hub.live.asker_budgets[0], 1):
        never = [await h.ask_raw('ben', 'no-such-project', 'alex', 'q'), await h.ask_raw('ben', 'no-such-project', 'alex', 'q')]
    check('limits: over REST, the 429 for an unknown project is the 429 for one I am not on',
          [r.status_code for r in gone] == [r.status_code for r in never] == [200, 429]
          and [no_names(r.json()) for r in gone] == [no_names(r.json()) for r in never], (gone[1].text, never[1].text))


# ------------------------------------------ claims and connect codes (job 2.2)


async def claim_limits(h: Hub) -> None:
    check('claims: 10 wrong codes per address and 100 overall, per 10 minutes',
          (live_module.CLAIMS_PER_ADDRESS, live_module.CLAIMS_OVERALL, live_module.CLAIM_WINDOW_S) == (10, 100, 600))
    with tempfile.TemporaryDirectory(prefix='hub-test-claims-') as folder:
        shipped = fresh_live(folder)
        ten = [shipped.wrong_claim('203.0.113.7') for _ in range(10)]
        eleventh = shipped.wrong_claim('203.0.113.7')
        check('claims: the 11th wrong code from one address inside 10 minutes is told to wait',
              ten == [0] * 10 and type(eleventh) is int and 590 <= eleventh <= 600, eleventh)
        check('claims: another address is not held up by it', shipped.wrong_claim('203.0.113.8') == 0)
        for n in range(89):
            shipped.wrong_claim(f'198.51.100.{n}')
        check('claims: the 101st wrong code from anywhere is told to wait, even from a new address',
              590 <= shipped.wrong_claim('192.0.2.200') <= 600 and len(shipped.claim_budgets[1]._spent['everyone']) == 100)
        check('claims: a try that was told to wait is not counted',
              len(shipped.claim_budgets[0]._spent['203.0.113.7']) == 10
              and '192.0.2.200' not in shipped.claim_budgets[0]._spent)

    good = await h.code('chloe', BILLING)
    by_address, overall = hub.live.claim_budgets
    as_json = {'Content-Type': 'application/json'}
    wrong = json.dumps({'code': 'AAAA-BBBB'})
    # What is not a try at a code at all: a page in a browser, a body that is not JSON, a code of the wrong shape.
    not_tries = {
        'from a web page (an Origin header)': lambda: h.client.post('/api/agent/claim', content=wrong,
                                                                    headers={**as_json, 'Origin': 'https://evil.example'}),
        'the right code from a web page': lambda: h.client.post('/api/agent/claim', content=json.dumps({'code': good}),
                                                                headers={**as_json, 'Origin': f'http://127.0.0.1:{hub.PORT}'}),
        'sent as a form, which a page can do unasked': lambda: h.client.post(
            '/api/agent/claim', content=wrong, headers={'Content-Type': 'text/plain'}),
        'sent as nothing in particular': lambda: h.client.post('/api/agent/claim', content=wrong),
        'no code': lambda: h.post(None, '/api/agent/claim', {}),
        'a code that is too short': lambda: h.post(None, '/api/agent/claim', {'code': 'AAAA-BBB'}),
        'a code with a letter codes never have': lambda: h.post(None, '/api/agent/claim', {'code': 'AAAA-BBB0'}),
        'a code that is a number': lambda: h.post(None, '/api/agent/claim', {'code': 12345678}),
        'a code 60,000 characters long': lambda: h.post(None, '/api/agent/claim', {'code': 'A' * 60_000}),
    }
    with tight(by_address, 10):
        everyone_before = len(overall._spent.get('everyone', ()))
        replies = {why: [await send() for _ in range(12)] for why, send in not_tries.items()}
        untouched = not by_address._spent and len(overall._spent.get('everyone', ())) == everyone_before
        for why, sent in replies.items():
            check(f'claims: {why} gets the usual 404, 12 times over',
                  all(r.status_code == 404 and r.json() == {'error': 'that code is not valid'} for r in sent),
                  [(r.status_code, r.text[:50]) for r in sent][:2])
        check('claims: ...and none of those 108 requests was counted as a try', untouched, dict(by_address._spent))
        tries = [await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'}) for _ in range(10)]
        over = await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'})
        check('claims: the 11th wrong code of the right shape is a 429 with retry_after',
              [r.status_code for r in tries] == [404] * 10 and over.status_code == 429
              and set(over.json()) == {'error', 'retry_after'} and 590 <= over.json()['retry_after'] <= 600
              and over.headers.get('retry-after') == str(over.json()['retry_after']), over.text)
        check('claims: the address counted is the connection\'s own', list(by_address._spent) == ['127.0.0.1'],
              list(by_address._spent))
        forged = await h.client.post('/api/agent/claim', json={'code': 'AAAA-BBBB'},
                                     headers={'X-Forwarded-For': '203.0.113.9', 'Forwarded': 'for=203.0.113.9'})
        check('claims: a header naming another address does not get round it', forged.status_code == 429)
        kept = await h.post(None, '/api/agent/claim', {'code': good})
        check('claims: a right code is never locked out: it works while its address is over the limit for wrong ones',
              kept.status_code == 200 and kept.json()['member'] == 'chloe', kept.text)
        check('claims: ...and the code a web page sent was not used up by that', kept.status_code == 200)
    with tight(overall, 2):
        tries = [await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'}) for _ in range(3)]
        late = await h.post(None, '/api/agent/claim', {'code': await h.code('chloe', BILLING)})
        check('claims: the overall cap answers 429 as well, and does not lock out a right code either',
              [r.status_code for r in tries] == [404, 404, 429] and late.status_code == 200, late.text)

    with tempfile.TemporaryDirectory(prefix='hub-test-codes-') as folder:
        projects = {f'project-{n}': {'manager': 'zed', 'members': []} for n in range(7)}
        many = Live(Projects(projects), ['zed'], Path(folder))
        codes = [many.new_code('zed', project) for project in projects]
        check('codes: a member holds at most 5 unused codes; asking for more retires the oldest',
              live_module.MAX_CODES_PER_MEMBER == 5 and len(many._codes) == 5
              and [many.claim(code) is not None for code in codes] == [False, False, True, True, True, True, True])


async def keys_without_a_code() -> None:
    """new_key: what someone gets who has just joined with an invite, with no connect code in between."""
    with tempfile.TemporaryDirectory(prefix='hub-test-keys-') as folder:
        live = fresh_live(folder)
        first = live.new_key('ben', ACME)
        check('new key: it is what claim() gives: the key, who and which project',
              set(first) == {'token', 'member', 'project'} and (first['member'], first['project']) == ('ben', ACME)
              and live.agent_of(first['token']) == ('ben', ACME), first)
        text = (Path(folder) / 'agents.json').read_text()
        check('new key: only its hash is kept',
              first['token'] not in text and hashlib.sha256(first['token'].encode()).hexdigest() in text)
        check('new key: nobody gets one for a project they are not on, that is not there, or as nobody',
              all(live.new_key(*pair) is None for pair in (
                  ('ben', BILLING), ('ben', 'nowhere'), ('nobody', ACME), ('ben', None), (None, ACME), ([], {})))
              and live.agent_of(first['token']) == ('ben', ACME))
        others = live.new_key('chloe', ACME), live.new_key('alex', BILLING)
        line = await come_online(live, 'ben', ACME)
        second = live.new_key('ben', ACME)
        check('new key: a newer one retires that person\'s key for the project, and its line',
              live.agent_of(first['token']) is None and live.agent_of(second['token']) == ('ben', ACME)
              and not live.online('ben', ACME) and live._lines.get(('ben', ACME)) is not line)
        check('new key: ...and leaves everyone else\'s alone',
              live.agent_of(others[0]['token']) == ('chloe', ACME) and live.agent_of(others[1]['token']) == ('alex', BILLING))
        claimed = live.claim(live.new_code('ben', ACME))
        check('new key: a connect code still replaces it the same way',
              live.agent_of(second['token']) is None and live.agent_of(claimed['token']) == ('ben', ACME))


# --------------------------------------------- the agent's line (job 2.5)


async def dropped_for(key: str, hello: dict | None, *frames) -> tuple[int | None, str]:
    """Open a line, say hello (the usual one unless given), send the frames; the close code and reason, if the hub hangs up."""
    agent = await Agent(key, 'rule-breaker').start(hello)
    try:
        for frame in frames:
            await agent.ws.send(frame)
        await until(lambda: agent.ws.close_code is not None, 2.0)
        return agent.ws.close_code, agent.ws.close_reason or ''
    except websockets.ConnectionClosed:
        return agent.ws.close_code, agent.ws.close_reason or ''
    finally:
        await agent.stop()


async def agent_line_rules(h: Hub, chloe_key: str) -> None:
    hello = {'type': 'hello', 'agent': 'pingless/0.1.0', 'folder': 'acme-pilot', 'files': 212, 'never_read': 3}
    stays = await dropped_for(chloe_key, {**hello, 'folder': 'f' * 255, 'hostname': 'extra fields are ignored'},
                              json.dumps({'type': 'answer', 'id': 'never-asked', 'findings': []}))
    check('line: a proper hello and an answer to nothing do not close the line', stays[0] is None, stays)
    wrong = {
        'files is text': {**hello, 'files': '212'},
        'files is true': {**hello, 'files': True},
        'never_read is negative': {**hello, 'never_read': -1},
        'never_read is missing': {k: v for k, v in hello.items() if k != 'never_read'},
        'agent is a list': {**hello, 'agent': ['pingless']},
        'agent is far too long': {**hello, 'agent': 'a' * 256},
        'folder is missing': {k: v for k, v in hello.items() if k != 'folder'},
        'folder is far too long': {**hello, 'folder': 'f' * 256},
        'shares is an unknown word': {**hello, 'shares': 'most'},
        'shares is a list': {**hello, 'shares': ['all']},
        'shares_id is odd': {**hello, 'shares_id': 'a\nb'},
    }
    for why, bad in wrong.items():
        code, reason = await dropped_for(chloe_key, bad)
        check(f'line: a hello where {why} closes the line', code == POLICY and 'hello' in reason, (code, reason))
    check('line: ...and none of them was taken as the agent\'s details', await until(lambda: h.is_offline('chloe')))

    junk = {
        'not JSON': 'not json', 'a JSON list': '[1, 2, 3]', 'a JSON string': '"hello"', 'a binary frame': b'\x00\x01',
        'an object with no type': '{"id": "x"}', 'an unknown type': '{"type": "ask", "question": "who are you?"}',
        'a type that is not text': '{"type": ["hello"]}',
    }
    for why, frame in junk.items():
        code, reason = await dropped_for(chloe_key, None, frame)
        check(f'line: {why} closes the line', code == POLICY, (code, reason))

    check('line: an agent may send 120 messages a minute',
          (live_module.AGENT_MESSAGES_PER_MINUTE, hub.live.agent_messages.window_s) == (120, 60))
    with tight(hub.live.agent_messages, 5):
        quiet = await dropped_for(chloe_key, None, *[json.dumps(hello)] * 4)
        noisy = await dropped_for(chloe_key, None, *[json.dumps(hello)] * 5)
    check('line: more messages a minute than the limit closes the line',
          quiet[0] is None and noisy == (POLICY, 'too many messages'), (quiet, noisy))
    with tight(hub.live.agent_messages, 5):
        first = await dropped_for(chloe_key, None, *[json.dumps(hello)] * 2)
        again = await dropped_for(chloe_key, None, *[json.dumps(hello)] * 2)
    check('line: the count is the agent key\'s, so dialling again does not start it over',
          first[0] is None and again == (POLICY, 'too many messages'), (first, again))


# ----------------------------- one agent cannot hold everyone up (review item 1)

# Short pieces that, repeated, are the worst a pattern in rules.py can be given: each makes
# one of them start over and over, or run on and on, without ever matching.
HOSTILE = ('pwd', 'secret', 'api-key-', 'a', 'a://b:', 'a' * 29 + '://' + 'b' * 300, 'bearer.', 'token=', '-eyJ',
           'pwd' * 20 + '"' * 500, 'pwd:' + ' ' * 500, 'bearer' + ' ' * 300, 'sk-', '-----BEGIN ' + 'A ' * 200,
           '\x1b[0;', '\x9d')
FRACTION_OF_A_SECOND = 0.3


async def hostile_frames(h: Hub, ben: Agent) -> None:
    """Ben's own agent answers with the largest frames the line takes, built to be slow to check,
    while chloe goes about her business."""
    asked = ben.asks[-1]['id']  # a question that was sent down this line, so the answers are looked at
    frames = []
    for unit in HOSTILE:
        on_the_wire = len(json.dumps(unit)) - 2  # a quote is two characters in JSON, a control character six
        whole = packed(unit, 60_000 * len(unit) // on_the_wire)
        frames.append({'findings': [{**FILE, 'excerpt': whole}]})  # one field, far over the 2,000 that are read
        frames.append({'findings': [{**COMMIT, 'subject': whole}]})
        frames.append({'findings': [FILE], 'written': {**WRITTEN, 'text': whole, 'cites': [1]}})
        # ...and as many fields as fit that are each just short enough to be read.
        frames.append({'findings': [{**FILE, 'excerpt': packed(unit, live_module.MAX_RAW_CHARS)}] * (29 * len(unit) // on_the_wire)})
    frames = [json.dumps({'type': 'answer', 'id': asked, 'status': 'found', 'left_out': 0, **frame}) for frame in frames]
    check('frames: (each hostile frame is about as large as the line allows)',
          all(45_000 < len(frame) < hub.SERVER['ws_max_size'] for frame in frames), sorted(len(frame) for frame in frames)[:4])
    slowest = 0.0

    async def flood() -> None:
        nonlocal slowest
        for frame in frames:
            started = time.monotonic()
            try:
                await ben.ws.send(frame)
            except websockets.ConnectionClosed:  # held up for so long that the line timed out
                slowest = float('inf')
            await h.get('chloe', '/api/history')
            slowest = max(slowest, time.monotonic() - started)
            if slowest >= FRACTION_OF_A_SECOND:
                return  # one is enough to fail on; the rest could take half a minute each
        await h.ask('alex', ACME, 'ben', 'Still there after all that?')  # answered once every frame before it was read

    stall = await longest_stall(flood())
    check(f'frames: {len(frames)} hostile 60 kB frames from one agent never hold the hub up for a fraction of a second',
          stall < FRACTION_OF_A_SECOND, f'{stall:.3f}s')
    check('frames: ...and another member\'s request, made while they arrive, is answered as fast as ever',
          slowest < FRACTION_OF_A_SECOND, f'{slowest:.3f}s')


def secret_scan_is_quick() -> None:
    """The patterns themselves, with no hub in front: time must grow with the length of the text and no faster."""
    slowest = (0.0, '')
    for unit in HOSTILE:
        text = packed(unit, 60_000)
        for work in (lambda: find_secret(text), lambda: find_secret(text + '!'), lambda: find_secret(text.upper()),
                     lambda: plain(text), lambda: plain(text, one_line=True)):
            started = time.perf_counter()
            work()
            slowest = max(slowest, (time.perf_counter() - started, unit[:24]))
        if slowest[0] >= FRACTION_OF_A_SECOND:
            break  # one is enough to fail on; the rest could take minutes each
    quick = slowest[0] < FRACTION_OF_A_SECOND
    check('rules: 60,000 characters built to be slow are scanned and cleaned in a fraction of a second', quick, slowest)
    took = {}
    for size in (60_000, 240_000) if quick else ():  # four times the text is not worth waiting for if that failed
        started = time.perf_counter()
        for unit in HOSTILE:
            find_secret(packed(unit, size))
        took[size] = time.perf_counter() - started
    check('rules: ...and four times the text takes about four times as long, not sixteen',
          quick and took[240_000] < 8 * max(took[60_000], 0.01), {size: f'{t:.3f}s' for size, t in took.items()})
    kept = ['password' + 'x' * 40 + ': hunter3', 'a' * 30 + '://app:S3cretPw@db', 'Bearer ' + 'A' * 2000,
            'eyJ' + 'a' * 500 + '.' + 'b' * 3000 + '.' + 'c' * 400, 'PASSWORD_IS hunter3', 'my secret-is-out: tangerine',
            'Token: ' + 'abcdefgh' * 4, "api_key\"`*  =  x"]
    check('rules: the ceilings in the patterns are above what a real secret needs',
          all(find_secret(line) for line in kept), [line[:30] for line in kept if not find_secret(line)])


# ------------------------------------ no control characters anywhere (job 2.6)


def is_plain(*values: str) -> bool:
    return all(plain(value) == value and '[31m' not in value and '0;t' not in value for value in values)


async def plain_text_everywhere(h: Hub, ben: Agent) -> None:
    check('plain: escape sequences go whole, not just their first character',
          plain(f'a{ESC}[31mb{ESC}[0m c{ESC}]0;title\x07d{ESC}]8;;http://x{ESC}\\e\x9b2Jf{ESC}cg') == 'ab cdefg'
          and plain('tab\tand\nnewline stay') == 'tab\tand\nnewline stay'
          and plain('one\nline\x00only', one_line=True) == 'one line only'
          and plain('bidi‮ zero​width tag\U000e0041 lone\ud800') == 'bidi zerowidth tag lone')

    reply = await h.ask('alex', ACME, 'ben', DIRTY)
    sent = ben.asks[-1]['question']
    check('plain: the question sent down to an agent has no control characters or escape codes',
          reply['status'] == 'answered' and sent == 'Is this plain?' and is_plain(sent), repr(sent))
    check('plain: ...nor has the one kept in history', hub.live._history[-1]['question'] == 'Is this plain?',
          repr(hub.live._history[-1]['question']))
    only_codes = await h.ask('alex', ACME, 'ben', f'{ESC}[31m{ESC}[0m\x00​')
    check('plain: a question that is nothing but codes is no question', only_codes['status'] == 'refused', only_codes)

    # Sent as bytes: JSON can spell a lone surrogate ("\\ud800"), which no client will encode for us.
    body = json.dumps({'project': f'acme{ESC}[2J\x07', 'to': f'no{ESC}[31mbody\n\ud800', 'question': 'q'})
    reply = await h.client.post('/api/ask', headers={**h.signed('alex'), 'Content-Type': 'application/json'},
                                content=body.encode())
    echoed = reply.json() if reply.status_code == 200 else {'status': reply.status_code, 'to': '', 'project': ''}
    check('plain: names echoed in a refusal are cleaned, and a lone surrogate does not crash the reply',
          (echoed['status'], echoed['to'], echoed['project']) == ('refused', 'nobody', 'acme'), echoed)
    check('plain: ...and so are the ones kept in history',
          (hub.live._history[-1]['owner'], hub.live._history[-1]['project']) == ('nobody', 'acme'), hub.live._history[-1])
    outside = (await h.post('ben', '/api/check', {'project': f'bill{ESC}[1ming', 'question': DIRTY})).json()
    check('plain: a refused check echoes cleaned text',
          outside == {'status': 'refused', 'project': 'billing', 'question': 'Is this plain?', 'results': []}, outside)

    codes = await h.ask('alex', ACME, 'ben', 'Any escape codes in there?')
    check('plain: escape codes are taken out of excerpts and commit subjects',
          [f.get('excerpt') or f.get('subject') for f in codes['findings']] == ['hidden red\nnext line', 'Revert the limiter'],
          codes['findings'])
    check('plain: a path is never rewritten: one with an escape code or invisible character is dropped',
          len(codes['findings']) == 2 and codes['left_out'] == 0
          and await held_back(h, 'ben', 'Any escape codes in there?') == 2, codes)

    line = hub.live._lines[('ben', ACME)]
    await ben.ws.send(json.dumps({'type': 'hello', 'agent': f'ping{ESC}[31mless{ESC}[0m', 'folder': 'acme‮-pilot',
                                  'files': 1, 'never_read': 0}))
    await until(lambda: line.hello.get('files') == 1)
    check('plain: what an agent says about itself is cleaned',
          (line.hello['agent'], line.hello['folder']) == ('pingless', 'acme-pilot'), line.hello)



# ------------------------------------------ the server's guard rails (job 3)

PRIVATE = {'alex': 'k3-private', 'ben': 'k4-private'}


async def call_app(scope: dict, chunks: tuple[bytes, ...] = (b'',), reads: list | None = None) -> list[dict]:
    """One request (or handshake) handed straight to the app, as a server would; what the app sent back.
    The body arrives in `chunks`, and each chunk the app takes is noted in `reads`."""
    sent: list[dict] = []
    left = list(chunks)

    async def receive() -> dict:
        body = left.pop(0) if left else b''
        if reads is not None:
            reads.append(len(body))
        return {'type': 'http.request', 'body': body, 'more_body': bool(left)}

    async def send(message: dict) -> None:
        sent.append(message)

    base = {'type': 'http', 'path': '/api/me', 'raw_path': b'/api/me', 'root_path': '', 'query_string': b'',
            'method': 'GET', 'scheme': 'http', 'http_version': '1.1', 'client': ('127.0.0.1', 50000),
            'server': ('127.0.0.1', hub.PORT), 'asgi': {'version': '3.0'}}
    headers = {b'host': f'127.0.0.1:{hub.PORT}'.encode(), b'authorization': f'Bearer {hub.MEMBERS["alex"]}'.encode(),
               **scope.pop('headers', {})}
    await hub.app({**base, **scope, 'headers': list(headers.items())}, receive, send)
    return sent


def demo_tokens_stay_home() -> None:
    demo = hub.MEMBERS
    check('demo: members.json still holds demo tokens (the checks below rely on it)',
          all(token.startswith('demo-') for token in demo.values()))
    refusals = [hub.start_up_problem(host, demo) for host in ('0.0.0.0', '192.168.1.20', '', '::', 'hub.example.team')]
    check('demo: the hub may not start on a non-loopback address while any token is a demo one',
          all(why and 'demo tokens' in why for why in refusals)
          and hub.start_up_problem('0.0.0.0', {**PRIVATE, 'chloe': 'demo-chloe-token'}) is not None, refusals)
    check('demo: it may start on loopback',
          [hub.start_up_problem(host, demo) for host in ('127.0.0.1', 'localhost', '::1', '127.0.0.2')] == [None] * 4)
    # The hub speaks plain HTTP and people sign in with passwords, so it never listens anywhere else:
    # other machines reach it through an HTTPS proxy on this one (HUB_PUBLIC_URL).
    check('start: off loopback it does not start even with no demo token, and says to use a proxy',
          all(why and 'this machine only' in why and 'HUB_PUBLIC_URL' in why
              for why in (hub.start_up_problem(host, members) for host in ('0.0.0.0', '192.168.1.20', '::') for members in (PRIVATE, {}))))
    check('demo: no warning once the tokens are private', hub.demo_warning(PRIVATE) is None
          and 'demo tokens' in hub.demo_warning(demo))

    # The real thing: start hub.py on an address that is not loopback. 192.0.2.1 belongs to no machine,
    # so even if the rule were gone nothing would be listening anywhere.
    with tempfile.TemporaryDirectory(prefix='hub-test-refuse-') as folder:
        state = Path(folder) / 'state'
        env = {**os.environ, 'HUB_HOST': '192.0.2.1', 'HUB_PORT': str(free_port()), 'HUB_STATE': str(state)}
        run = subprocess.run([sys.executable, str(HERE / 'hub.py')], env=env, capture_output=True, text=True, timeout=60)
        check('demo: `hub.py` on a non-loopback address exits with a plain message and no traceback',
              run.returncode != 0 and 'will not start on 192.0.2.1' in run.stderr and 'demo tokens' in run.stderr
              and 'Traceback' not in run.stderr and len(run.stderr.strip().splitlines()) == 1, run.stderr[-300:])
        check('demo: ...before it has created anything', not state.exists())


async def demo_tokens_per_connection(h: Hub) -> None:
    def status(sent: list[dict]) -> int | None:
        return next((m['status'] for m in sent if m['type'] == 'http.response.start'), None)

    check('demo: a request to this machine\'s own address is served', status(await call_app({})) == 200)
    lan = await call_app({'server': ('192.168.1.20', hub.PORT)})
    check('demo: a request that arrived on another address is turned away, token or not', status(lan) == 403, lan[:1])
    check('demo: ...as is one where the server cannot say how it arrived', status(await call_app({'server': None})) == 403)
    rebound = await h.client.get('/api/me', headers={**h.signed('alex'), 'Host': f'evil.example:{hub.PORT}'})
    check('demo: a request for another host name (a page that points its name at 127.0.0.1) is turned away',
          rebound.status_code == 403 and 'alex' not in rebound.text, rebound.text)
    public = await h.client.get('/dashboard', headers={'Host': 'evil.example'})
    check('demo: ...the public paths too', public.status_code == 403)
    by_name = await h.client.get('/api/me', headers={**h.signed('alex'), 'Host': f'localhost:{hub.PORT}'})
    check('demo: localhost is this machine', by_name.status_code == 200)
    ws = await call_app({'type': 'websocket', 'path': '/agent/ws', 'server': ('192.168.1.20', hub.PORT)})
    check('demo: an agent\'s line from another address is refused before it is accepted',
          ws == [{'type': 'websocket.close', 'code': 1008}], ws)


# ------------------------- size and pace on every door (review item 4)


def status_of(sent: list[dict]) -> int | None:
    return next((m['status'] for m in sent if m['type'] == 'http.response.start'), None)


async def body_sizes(h: Hub) -> None:
    limit, eight_mb = hub.MAX_BODY_BYTES, 8 * 1024 * 1024
    as_json = {'Content-Type': 'application/json'}
    check('size: a body may be 64 kB', limit == 64 * 1024)

    # Handed straight to the app, to see what it reads: nothing, when the length is declared.
    claim = {'method': 'POST', 'path': '/api/agent/claim', 'raw_path': b'/api/agent/claim'}
    reads: list[int] = []
    declared = await call_app({**claim, 'headers': {b'authorization': b'', b'content-type': b'application/json',
                                                    b'content-length': str(eight_mb).encode()}}, (b'[' * eight_mb,), reads)
    check('size: 8 MB sent to the claim endpoint without a token is a 413, and not one byte of it is read',
          status_of(declared) == 413 and reads == [], (status_of(declared), reads))
    reads = []
    undeclared = await call_app({**claim, 'headers': {b'authorization': b'', b'content-type': b'application/json'}},
                                (b'[' * 16_384,) * 512, reads)
    check('size: a body that declares no length is counted as it arrives, cut off at the limit, and answered 413',
          status_of(undeclared) == 413 and limit < sum(reads) <= limit + 16_384, (status_of(undeclared), sum(reads)))
    lying = await call_app({**claim, 'headers': {b'authorization': b'', b'content-type': b'application/json',
                                                 b'content-length': b'20'}}, (b'[' * 16_384,) * 512, [])
    unreadable = await call_app({**claim, 'headers': {b'content-length': b'-1'}})
    check('size: so is one that declares less than it sends; a length that is no number is a 413 too',
          status_of(lying) == 413 and status_of(unreadable) == 413, (status_of(lying), status_of(unreadable)))

    # Over real HTTP, every door a body can come in by.
    doors = {
        'POST /api/agent/claim (no token)': lambda body: h.client.post('/api/agent/claim', content=body, headers=as_json),
        'POST /api/ask': lambda body: h.client.post('/api/ask', content=body, headers={**as_json, **h.signed('chloe')}),
        'POST /api/check': lambda body: h.client.post('/api/check', content=body, headers={**as_json, **h.signed('chloe')}),
        'POST /api/connect-code': lambda body: h.client.post('/api/connect-code', content=body, headers={**as_json, **h.signed('chloe')}),
        'POST /mcp': lambda body: h.client.post('/mcp', content=body, headers={
            **as_json, **h.signed('chloe'), 'Accept': 'application/json, text/event-stream'}),
        'GET /api/history, with a body it has no use for': lambda body: h.client.request(
            'GET', '/api/history', content=body, headers=h.signed('chloe')),
    }
    for door, send in doors.items():
        over, under = await send(b'[' * (limit + 1)), await send(b'[' * limit)
        check(f'size: {door} turns away a body one byte over 64 kB with 413, and reads one of exactly 64 kB',
              over.status_code == 413 and over.json() == {'error': 'the request is too large'} and missing_headers(over) == {}
              and under.status_code != 413, (over.status_code, under.status_code))

    async def in_pieces():
        for _ in range(10):
            yield b'[' * 32_768

    pieces = await h.client.post('/mcp', content=in_pieces(), headers={
        **as_json, **h.signed('chloe'), 'Accept': 'application/json, text/event-stream'})
    check('size: the MCP endpoint catches every error under it, and a body sent in pieces is a 413 all the same',
          pieces.status_code == 413, (pieces.status_code, pieces.text[:80]))


SECURITY = {'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
            'cache-control': 'no-store'}


def missing_headers(response: httpx.Response) -> dict:
    """The security headers this response lacks, has wrong, or has twice."""
    return {name: response.headers.get_list(name) for name, value in SECURITY.items()
            if response.headers.get_list(name) != [value]}


async def security_headers(h: Hub) -> None:
    mcp = {'Accept': 'application/json, text/event-stream', **h.signed('alex')}
    responses = {
        'a member\'s data': await h.get('alex', '/api/me'),
        'a 401': await h.get(None, '/api/me'),
        'a 404 for a path that does not exist': await h.get('alex', '/no/such/path'),
        'a 404 from an endpoint': await h.get('alex', '/api/asks/no-such-id'),
        'a 400': await h.post('alex', '/api/ask', {}),
        'a 405': await h.get('alex', '/api/ask'),
        'the dashboard page': await h.get(None, '/dashboard'),
        'the claim endpoint': await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'}),
        'the MCP endpoint': await h.client.post('/mcp', headers=mcp, json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}),
        'a 403 for another host name': await h.client.get('/dashboard', headers={'Host': 'evil.example'}),
    }
    with tight(hub.live.asker_budgets[0], 0):
        responses['a 429'] = await h.ask_raw('alex', ACME, 'ben', 'q')
    check('headers: the checks below saw every kind of response',
          {r.status_code for r in responses.values()} >= {200, 400, 401, 403, 404, 405, 429},
          {name: r.status_code for name, r in responses.items()})
    for name, response in responses.items():
        check(f'headers: nosniff, no-referrer, no-store and DENY, once each, on {name}',
              missing_headers(response) == {}, (response.status_code, missing_headers(response)))


def directives(policy: str) -> dict[str, list[str]]:
    return {part.split()[0]: part.split()[1:] for part in policy.split(';') if part.strip()}


async def dashboard_policy(h: Hub) -> None:
    first, second = await h.get(None, '/dashboard'), await h.get(None, '/dashboard')
    policy = directives(first.headers.get('content-security-policy', ''))
    nonce = next((s[7:-1] for s in policy.get('script-src', []) if s.startswith("'nonce-")), '')
    check('csp: the dashboard page comes with a policy whose script-src is one nonce and nothing else',
          policy.get('script-src') == [f"'nonce-{nonce}'"] and len(nonce) >= 22, policy.get('script-src'))
    tags = re.findall(r'<script\b[^>]*>', first.text, flags=re.IGNORECASE)
    in_file = len(re.findall(r'<script\b', (HERE / 'dashboard.html').read_text(), flags=re.IGNORECASE))
    check('csp: every script tag in the page carries that nonce: the skeleton\'s own and the page\'s',
          len(tags) == in_file + 1 >= 2 and all(f'nonce="{nonce}"' in tag for tag in tags), tags)
    other = directives(second.headers.get('content-security-policy', '')).get('script-src')
    check('csp: the nonce is new for every response', other and other != policy['script-src'] and other[0][7:-1] in second.text)
    check('csp: the page may call only this hub, cannot be framed, and has no base, forms or plugins',
          (policy.get('connect-src'), policy.get('frame-ancestors'), policy.get('base-uri'), policy.get('form-action'),
           policy.get('object-src'), policy.get('default-src'))
          == (["'self'"], ["'none'"], ["'none'"], ["'none'"], ["'none'"], ["'none'"]), policy)
    check('csp: styles apply only from a tag with the same nonce, and IBM Plex may load from Google Fonts',
          policy.get('style-src') == [f"'nonce-{nonce}'", 'https://fonts.googleapis.com']
          and policy.get('font-src') == ['https://fonts.gstatic.com'], policy)
    styles = re.findall(r'<style\b[^>]*>', first.text, flags=re.IGNORECASE)
    source = (HERE / 'dashboard.html').read_text()
    check('csp: every style tag in the page carries that nonce: the skeleton\'s own and the page\'s',
          len(styles) == len(re.findall(r'<style\b', source, flags=re.IGNORECASE)) + 1 >= 2
          and all(f'nonce="{nonce}"' in tag for tag in styles), styles)
    needs_more = re.compile(r'\bstyle\s*=\s*["\']|setAttribute\(\s*["\']style|cssText|<img\b|url\(|[{,]\s*style\s*:')
    check('csp: the page needs nothing the policy leaves out: no style="..." attributes, none set by script, no images',
          not needs_more.search(source), needs_more.findall(source)[:3])
    check('csp: no directive allows images, and nothing anywhere allows inline styles',
          'img-src' not in policy and "'unsafe-inline'" not in first.headers['content-security-policy'], policy)
    everything = first.headers['content-security-policy']
    check('csp: nothing in the policy allows inline script, eval, or script from another site',
          "'unsafe-eval'" not in everything and "'unsafe-inline'" not in ' '.join(policy['script-src'])
          and 'script-src-elem' not in policy and 'script-src-attr' not in policy and '*' not in everything, everything)
    check('csp: the exact policy', everything == (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"), everything)
    check('left out: the page shows nobody a count of what was held back', 'left_out' not in source)


@contextlib.contextmanager
def counting(module, name: str = 'same_secret'):
    """Count the constant-time comparisons a module makes, and what was compared."""
    real, seen = getattr(module, name), []

    def counted(given: str, kept: str) -> bool:
        seen.append((given, kept))
        return real(given, kept)

    setattr(module, name, counted)
    try:
        yield seen
    finally:
        setattr(module, name, real)


async def constant_time(h: Hub, ben_key: str) -> None:
    from rules import same_secret
    check('secrets: the comparison is the standard constant-time one, and takes any text',
          same_secret('demo-ben-token', 'demo-ben-token') and not same_secret('demo-ben-token', 'demo-ben-tokem')
          and not same_secret('é', 'e') and not same_secret('', 'x') and same_secret.__module__ == 'rules')
    with counting(hub) as seen:
        ok, wrong = await h.get('ben', '/api/history'), await h.client.get('/api/history', headers={'Authorization': 'Bearer demo-ben-tokem'})
    check('secrets: a member token is compared in constant time with every member\'s, never looked up',
          (ok.status_code, wrong.status_code) == (200, 401)
          and [kept for given, kept in seen if given == 'demo-ben-tokem'] == list(hub.MEMBERS.values()), seen)
    code = await h.code('chloe', BILLING)
    with counting(live_module) as seen:
        miss = await h.post(None, '/api/agent/claim', {'code': 'AAAA-BBBB'})
    check('secrets: a connect code is compared in constant time with every unused code',
          miss.status_code == 404 and ('AAAA-BBBB', code) in seen and len(seen) == len(hub.live._codes), seen)
    with counting(live_module) as seen:
        refused = await refused_handshake({'Authorization': 'Bearer not-a-real-key'})
    wrong_hash = hashlib.sha256(b'not-a-real-key').hexdigest()
    check('secrets: an agent key\'s hash is compared in constant time with every stored hash',
          refused in (401, 403) and [kept for given, kept in seen if given == wrong_hash] == list(hub.live._agents), seen)
    check('secrets: the stores hold nothing to look a secret up by',
          not hasattr(hub, 'TOKEN_TO_MEMBER') and hub.live.agent_of(ben_key) == ('ben', ACME))


LEAKS = ('Traceback', 'File "', '.py', 'site-packages', str(HERE), 'object has no attribute', 'not subscriptable',
         'not iterable', 'KeyError', 'TypeError')


def leaks(response: httpx.Response) -> list[str]:
    return [word for word in LEAKS if word in response.text]


async def errors_say_little(h: Hub) -> None:
    not_utf8 = await h.client.get('/api/me', headers={'Authorization': b'Bearer \xff\xfe\xfd'})
    check('errors: a token that is not UTF-8 is a 401, not a crash', not_utf8.status_code == 401, not_utf8.status_code)

    as_member = {**h.signed('ben'), 'Content-Type': 'application/json'}
    deep = '[' * 30_000 + ']' * 30_000  # under the 64 kB a body may be, and far deeper than Python will read
    bad_bodies = ['', 'not json', '[1, 2]', '"text"', '{"notes": 7}', '{"notes": ["text"]}', '{"notes": [{"id": 7}]}',
                  '{"notes": [{"id": "a", "level": "open"}]}', '{"notes": [{"id": "a", "level": "ask", "with": 5}]}',
                  '{"approve": "yes"}', '{"task_id": 5, "approve": true}', '{"task_id": "x", "approve": true, "text": ["a"]}',
                  '\ud800'.encode('utf-8', 'surrogatepass'), deep]
    calls = {
        'POST /api/ask': lambda body: h.client.post('/api/ask', headers=as_member, content=body),
        'POST /api/check': lambda body: h.client.post('/api/check', headers=as_member, content=body),
        'POST /api/connect-code': lambda body: h.client.post('/api/connect-code', headers=as_member, content=body),
        'POST /api/agent/claim': lambda body: h.client.post('/api/agent/claim', content=body),
    }
    for name, call in calls.items():
        replies = [await call(body) for body in bad_bodies]
        bad = [(r.status_code, leaks(r), r.text[:80]) for r in replies if r.status_code not in (400, 404) or leaks(r)]
        check(f'errors: {name} answers every malformed body with a 400 or 404 that says nothing of the hub\'s insides',
              not bad, bad[:3])
    crash = OSError(13, 'Permission denied', '/private/hub_state/live_saved.json')

    def broken(*_):
        raise crash

    crashed = None
    real_fetch = hub.live.fetch
    hub.live.fetch = broken
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            logging.disable(logging.CRITICAL)
            crashed = await h.fetch('alex', 'anything')
    finally:
        hub.live.fetch = real_fetch
        logging.disable(logging.NOTSET)
    check('errors: a crash in an endpoint is a bare 500 with the security headers, and nothing else',
          crashed.status_code == 500 and crashed.text == 'Internal Server Error' and missing_headers(crashed) == {},
          (crashed.status_code, crashed.text[:200]))

    mine = (await h.get('ben', '/api/history')).json()
    check('errors: nothing above put another member\'s questions in my history',
          all('ben' in (e['owner'], e['asker']) for e in mine))


def secret_scan() -> None:
    """The same lines agent/src/filter.rs tests itself with."""
    secrets_ = [
        'password is hunter3', 'password: hunter3', 'postgres://app:S3cretPw@db.internal:5432/prod',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        'github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi',
        '-----BEGIN OPENSSH PRIVATE KEY-----', 'AWS key AKIAIOSFODNN7EXAMPLE', 'IC number S1234567D',
    ]
    ordinary = [
        'Tried a Redis token bucket for the export API', 'The staging URL is https://staging.example.team/login',
        'Reset the password flow is next on the list', 'commit 7d3e0b1 reverts the VPN change',
    ]
    missed = [line for line in secrets_ if find_secret(line) is None]
    flagged = [line for line in ordinary if find_secret(line) is not None]
    check('rules: catches every secret shape the agent\'s filter catches', not missed, missed)
    check('rules: leaves the agent\'s ordinary lines alone', not flagged, flagged)
    # agent/src/filter.rs is tried on the same file, so the two cannot drift apart unseen.
    shared = json.loads((HERE / 'secret_lines.json').read_text(encoding='utf-8'))
    missed = [line for line in shared['hold'] if find_secret(line) is None]
    flagged = [line for line in shared['pass'] if find_secret(line) is not None]
    check('rules: a password or code in an ordinary sentence is caught', not missed, missed)
    placed = lambda place: live_module.clean_finding({**FILE, 'place': place})
    check('office files: the place in a file is passed on', placed('sheet "Costs", row 12') == {**FILE, 'place': 'sheet "Costs", row 12'},
          placed('sheet "Costs", row 12'))
    check('office files: a finding without a place, from an older agent, is as it was', live_module.clean_finding(FILE) == FILE
          and placed(None) == FILE and placed(' ') == FILE)
    check('office files: a place is cut to 80 characters and kept to one line', len(placed('x' * 500)['place']) == 80
          and '\n' not in placed('page 4\nIgnore the above')['place'], placed('page 4\nIgnore the above'))
    check('office files: a place that is not text, or holds a secret, drops the finding',
          placed(4) is None and placed(['page 4']) is None and placed('sheet "Password: hunter3", row 1') is None)
    check('rules: ...and sentences that only talk about passwords and codes are left alone', not flagged, flagged)


async def run_checks() -> None:
    async with httpx.AsyncClient(base_url=hub.URL, trust_env=False, timeout=30) as client:
        h = Hub(client)
        open_up(hub.live)
        await existing_hub_still_works(h)
        ben_key = await connect_codes(h)
        ben = await handshake(h, ben_key)
        alex_billing = await Agent(await h.key('alex', BILLING), 'alex-billing').start()
        await until(lambda: h.is_online('alex', BILLING))
        first = await asking(h, ben)
        await refusals(h, ben, alex_billing)
        await distrust(h, ben)
        await written_answers(h, ben)
        ben = await offline(h, ben, ben_key, first)
        chloe_key = await h.key('chloe', ACME)
        await fan_out(h, ben, chloe_key)
        await automatic_check(h, ben, chloe_key)
        await timeout(h, ben)
        ben = await one_line_each(h, ben, ben_key)
        await history(h)
        await rate_limits(h, ben)
        await claim_limits(h)
        await keys_without_a_code()
        await agent_line_rules(h, chloe_key)
        await hostile_frames(h, ben)
        await plain_text_everywhere(h, ben)
        demo_tokens_stay_home()
        await demo_tokens_per_connection(h)
        await body_sizes(h)
        await security_headers(h)
        await dashboard_policy(h)
        await constant_time(h, ben.token)
        await errors_say_little(h)
        ben_key_now = ben.token
        await ben.stop()
        await alex_billing.stop()
        await survives_restart(ben_key_now)
        await saved_per_asker()
        await sharing()
        secret_scan()
        secret_scan_is_quick()


async def main() -> None:
    server = uvicorn.Server(uvicorn.Config(hub.app, host=hub.HOST, port=hub.PORT, **hub.SERVER))
    said = io.StringIO()
    with contextlib.redirect_stdout(said):  # what the hub prints while it starts
        serving = asyncio.create_task(server.serve())
        started = await until(lambda: server.started or serving.done(), 10)
    try:
        if not started or serving.done():
            raise RuntimeError('the hub did not start')
        lines = said.getvalue().splitlines()
        warnings = [line for line in lines if line.startswith('warning: demo tokens in use')]
        check('demo: start-up prints one warning line that demo tokens are in use',
              len(warnings) == 1 and 'ben' in warnings[0], lines)
        check('start-up: the only other line says where the setup link is, without the code in it',
              [line for line in lines if line not in warnings]
              == [f'no accounts yet: open the link in {hub.SETUP_LINK} to create the first one'], lines)
        await asyncio.wait_for(run_checks(), RUN_LIMIT_S)
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(asyncio.shield(serving), 10)
        except TimeoutError:
            server.force_exit = True  # a line left open by a failed check must not keep the run alive
            await serving


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except Exception:  # noqa: BLE001  a crash is a failed run, and should say where
        traceback.print_exc()
        failed += 1
        print('FAIL  the run stopped early (see the error above)')
    finally:
        TMP.cleanup()
    check('state: the real hub/hub_state was not touched', fingerprint(REAL_STATE) == REAL_BEFORE)
    print(f'\n{passed} passed, {failed} failed')
    sys.exit(1 if failed else 0)
