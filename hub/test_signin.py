"""Checks for signing in over HTTP: accounts, cookies, tokens, invites, and the public address.

    uv run hub/test_signin.py

Starts the real hub (hub.py) as its own process, twice, each time on a free port with a
throw-away state folder: once the way it runs for other machines (HUB_PUBLIC_URL set, no demo
members; this script plays the HTTPS proxy in front, so it sends the public Host, the
caller's address in X-Forwarded-For and the page's Origin), and once the way it runs on a
developer's machine (demo members). The real hub/hub_state is never touched.
"""

import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

from pathlib import Path

import httpx
import websockets.sync.client

HERE = Path(__file__).parent
PUBLIC = 'https://hub.test.example'
PUBLIC_HOST = 'hub.test.example'
passed = failed = 0


def check(name: str, ok, detail='') -> None:
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f'FAIL  {name}' + (f'   [{str(detail)[:300]}]' if detail != '' else ''))


def free_port() -> int:
    while True:
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        if port not in (9000, 9010, 9020):
            return port


class Running:
    """One hub process and a way to call it."""

    def __init__(self, state: Path, **env: str) -> None:
        self.port, self.state = free_port(), state
        self.out = open(state.parent / f'out-{self.port}.txt', 'w+')
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / 'hub.py')],
            env={**os.environ, 'HUB_PORT': str(self.port), 'HUB_STATE': str(state), **env},
            stdout=self.out, stderr=subprocess.STDOUT,
        )
        self.base = f'http://127.0.0.1:{self.port}'
        for _ in range(200):
            try:
                httpx.get(self.base + '/signin', headers={'Host': f'127.0.0.1:{self.port}'}, timeout=2)
                return
            except httpx.HTTPError:
                time.sleep(0.1)
        raise RuntimeError('the hub did not start: ' + self.said())

    def said(self) -> str:
        self.out.flush()
        return Path(self.out.name).read_text()

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=10)
        self.out.close()


def exits_with(env: dict) -> str:
    """Start the hub with settings it must refuse; what it said."""
    with tempfile.TemporaryDirectory(prefix='hub-signin-') as folder:
        run = subprocess.run(
            [sys.executable, str(HERE / 'hub.py')], capture_output=True, text=True, timeout=60,
            env={**os.environ, 'HUB_PORT': str(free_port()), 'HUB_STATE': folder, **env},
        )
        return f'{run.returncode}|{run.stdout}{run.stderr}'


class Browser:
    """A browser on its own address: keeps cookies, states an Origin, goes through 'the proxy'."""

    def __init__(self, hub: Running, address: str, origin: str | None = PUBLIC, host: str = PUBLIC_HOST) -> None:
        self.hub, self.address, self.origin, self.host = hub, address, origin, host
        self.cookies: dict[str, str] = {}
        self.last_set_cookie = ''

    def call(self, method: str, path: str, body=None, *, origin='same', cookies=True, headers=None, content=None) -> httpx.Response:
        sent = {'Host': self.host, 'X-Forwarded-For': self.address}
        origin = self.origin if origin == 'same' else origin
        if origin and method != 'GET':
            sent['Origin'] = origin
        if cookies and self.cookies:
            sent['Cookie'] = '; '.join(f'{k}={v}' for k, v in self.cookies.items())
        sent |= headers or {}
        kwargs = {'content': content} if content is not None else {'json': body} if body is not None else {}
        reply = httpx.request(method, self.hub.base + path, headers=sent, timeout=30, **kwargs)
        for line in reply.headers.get_list('set-cookie'):
            self.last_set_cookie = line
            name, _, value = line.split(';')[0].partition('=')
            if value:
                self.cookies[name] = value
            else:
                self.cookies.pop(name, None)
        return reply

    def post(self, path: str, body=None, **more) -> httpx.Response:
        return self.call('POST', path, {} if body is None else body, **more)

    def get(self, path: str, **more) -> httpx.Response:
        return self.call('GET', path, **more)


def tool(hub: Running, token: str, method: str, path: str, body=None, host: str = PUBLIC_HOST) -> httpx.Response:
    """A tool or coding agent: a bearer token, no cookie, no Origin."""
    headers = {'Host': host, 'Authorization': f'Bearer {token}', 'Accept': 'application/json, text/event-stream'}
    return httpx.request(method, hub.base + path, headers=headers, json=body, timeout=30)


def code_of(link: str) -> str:
    return link.split('#', 1)[1].strip()


GOOD = 'correct horse battery 42'


def public_mode() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-signin-')
    state = Path(folder.name) / 'state'
    hub = Running(state, HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'no-members.json'))
    try:
        # ---------------------------------------------------------------- start-up and the setup link
        said = hub.said()
        link_file = state / 'setup-link.txt'
        link = link_file.read_text().strip() if link_file.exists() else ''
        check('setup: with no accounts the hub writes a setup link for the first person', link.startswith(PUBLIC + '/join#'), link[:40])
        check('setup: the link file is readable by its owner only', link_file.exists() and stat.S_IMODE(link_file.stat().st_mode) == 0o600)
        check('setup: the log says where the link is, and does not contain the code', 'setup-link.txt' in said and code_of(link) not in said, said)
        check('state: the state folder is closed to other users', stat.S_IMODE(state.stat().st_mode) == 0o700)
        check('public: no demo warning, because there are no demo members', 'demo tokens' not in said, said)

        # ---------------------------------------------------------------- names the hub answers to
        elsewhere = httpx.get(hub.base + '/signin', headers={'Host': 'evil.example'})
        check('host: a request for another name is turned away (421)', elsewhere.status_code == 421, elsewhere.status_code)
        check('host: the public name and this machine\'s own name are answered',
              httpx.get(hub.base + '/signin', headers={'Host': PUBLIC_HOST}).status_code == 200
              and httpx.get(hub.base + '/signin').status_code == 200)

        # ---------------------------------------------------------------- pages
        ana = Browser(hub, '198.51.100.10')
        for path in ('/signin', '/join', '/dashboard'):
            page = ana.get(path)
            policy = page.headers.get('content-security-policy', '')
            nonce = re.search(r"script-src 'nonce-([^']+)'", policy)
            scripts = re.findall(r'<script\b([^>]*)>', page.text)
            check(f'page {path}: served with a strict policy, and every script tag carries its nonce',
                  page.status_code == 200 and nonce and scripts and all(f'nonce="{nonce.group(1)}"' in tag for tag in scripts)
                  and "default-src 'none'" in policy, policy)
            check(f'page {path}: tells the browser to use HTTPS only from now on',
                  page.headers.get('strict-transport-security', '').startswith('max-age='))
            check(f'page {path}: knows the public address and that this is no demo',
                  f'window.HUB_URL = "{PUBLIC}"' in page.text and 'window.HUB_DEMO = false' in page.text)
        front = ana.get('/')
        check('page /: sends the browser on to the dashboard', front.status_code == 307 and front.headers.get('location') == '/dashboard')
        check('nothing private without signing in', ana.get('/api/me').status_code == 401 and ana.get('/api/history').status_code == 401)

        # ---------------------------------------------------------------- the first account
        setup = code_of(link)
        seen = ana.post('/api/invites/look', {'code': setup})
        check('look: the setup code says it is for setting up', seen.status_code == 200 and seen.json() == {'kind': 'setup', 'project': None, 'by': None}, seen.text)
        check('look: a wrong code is "not valid" (404)', ana.post('/api/invites/look', {'code': 'x' * 32}).status_code == 404)
        for name, why in (('Ana Maria', 'spaces'), ('a', 'too short'), ('pm', 'reserved'), ('everyone', 'reserved'), ('../x', 'a path'), ('accounts', 'a state file')):
            bad = ana.post('/api/join', {'code': setup, 'name': name, 'password': GOOD})
            check(f'join: the name "{name}" is refused ({why})', bad.status_code == 400 and bad.json().get('field') == 'name', bad.text)
        for password, why in (('short', 'too short'), ('aaaaaaaaaaaaaaaa', 'one character'), ('ana-is-my-name-1', 'has the name in it'), (12345678901234, 'not text')):
            bad = ana.post('/api/join', {'code': setup, 'name': 'ana', 'password': password})
            check(f'join: a password that is {why} is refused', bad.status_code == 400 and bad.json().get('field') == 'password', bad.text)
        check('join: a refused try did not use the code up', ana.post('/api/invites/look', {'code': setup}).status_code == 200)
        other_site = ana.post('/api/join', {'code': setup, 'name': 'ana', 'password': GOOD}, origin='https://evil.example')
        check('join: a page on another site cannot post it (403)', other_site.status_code == 403, other_site.text)
        made = ana.post('/api/join', {'code': setup, 'name': 'ana', 'password': GOOD})
        check('join: the first person creates an account and is signed in', made.status_code == 200 and made.json() == {'name': 'ana', 'project': None}, made.text)
        cookie = ana.last_set_cookie
        flags = {part.strip().lower() for part in cookie.split(';')[1:]}
        check('cookie: __Host- name, HTTPS only, hidden from scripts, never sent from another site',
              cookie.startswith('__Host-hub=') and {'secure', 'httponly', 'samesite=strict', 'path=/'} <= flags, cookie.split('=')[0] + str(flags))
        check('setup: the link file is gone once the first account exists', not link_file.exists())
        check('setup: the setup code works once', ana.post('/api/invites/look', {'code': setup}).status_code == 404)
        me = ana.get('/api/me')
        check('me: says who I am, on no project yet', me.status_code == 200 and me.json() == {'name': 'ana', 'demo': False, 'hub': PUBLIC, 'projects': []}, me.text)

        # ---------------------------------------------------------------- a cookie is for the pages' own calls
        session = ana.cookies['__Host-hub']
        check('cookie: does not open the door for tools (/mcp)', ana.post('/mcp', {}).status_code == 401)
        check('cookie: a change with no Origin is refused (403)', ana.post('/api/projects', {'id': 'apollo'}, origin=None).status_code == 403)
        check('cookie: a change from another site is refused (403)', ana.post('/api/projects', {'id': 'apollo'}, origin='https://evil.example').status_code == 403)
        check('cookie: a change from a look-alike origin is refused (403)',
              ana.post('/api/projects', {'id': 'apollo'}, origin=PUBLIC + '.evil.example').status_code == 403
              and ana.post('/api/projects', {'id': 'apollo'}, origin='http://' + PUBLIC_HOST).status_code == 403)
        form = ana.call('POST', '/api/projects', content='{"id": "apollo"}', headers={'Content-Type': 'text/plain'})
        check('cookie: a change not sent as JSON is refused (415)', form.status_code == 415, form.status_code)
        check('cookie: none of those created the project', ana.get('/api/me').json()['projects'] == [])
        signout_elsewhere = ana.post('/api/signout', origin='https://evil.example')
        check('cookie: another site cannot sign me out', signout_elsewhere.status_code == 403 and ana.get('/api/me').status_code == 200)

        # ---------------------------------------------------------------- projects and invites
        check('project: a bad name is refused', ana.post('/api/projects', {'id': 'Apollo/11'}).status_code == 400
              and ana.post('/api/projects', {'id': 'pm'}).status_code == 400)
        created = ana.post('/api/projects', {'id': 'apollo'})
        check('project: I create one and manage it', created.status_code == 200 and ana.get('/api/me').json()['projects']
              == [{'id': 'apollo', 'role': 'manager', 'manager': 'ana', 'members': []}], created.text)
        check('project: the name is then taken (409)', ana.post('/api/projects', {'id': 'apollo'}).status_code == 409)
        invited = ana.post('/api/invites', {'project': 'apollo'})
        invite = invited.json().get('link', '') if invited.status_code == 200 else ''
        check('invite: the manager gets a link with the code after the #', invite.startswith(PUBLIC + '/join#') and invited.json()['expires_in'] == 3 * 24 * 3600, invited.text)
        check('invite: not for a project I do not manage', ana.post('/api/invites', {'project': 'nope'}).status_code == 404)

        ben = Browser(hub, '198.51.100.20')
        seen = ben.post('/api/invites/look', {'code': code_of(invite)})
        check('look: the invite says which project and who invited', seen.json() == {'kind': 'project', 'project': 'apollo', 'by': 'ana'}, seen.text)
        taken = ben.post('/api/join', {'code': code_of(invite), 'name': 'ana', 'password': GOOD})
        check('join: a name that is taken is refused (409) and the invite still works', taken.status_code == 409
              and ben.post('/api/invites/look', {'code': code_of(invite)}).status_code == 200, taken.text)
        joined = ben.post('/api/join', {'code': code_of(invite), 'name': 'Ben', 'password': 'another long pass 77'})
        check('join: a teammate joins with the invite (name lower-cased) and is on the project',
              joined.status_code == 200 and joined.json() == {'name': 'ben', 'project': 'apollo'}
              and ben.get('/api/me').json()['projects'] == [{'id': 'apollo', 'role': 'member', 'manager': 'ana', 'members': ['ben']}], joined.text)
        known = json.loads((state / 'accounts.json').read_text())
        check('join: the address a person joined from is the first one they are known at',
              known['ben'].get('known') == ['198.51.100.20'] and known['ana'].get('known') == ['198.51.100.10'], known)
        check('invite: works once', Browser(hub, '198.51.100.21').post('/api/invites/look', {'code': code_of(invite)}).status_code == 404)
        check('member: cannot invite or remove people', ben.post('/api/invites', {'project': 'apollo'}).status_code == 404
              and ben.call('DELETE', '/api/projects/apollo/members/ana').status_code == 404)

        # one more project, joined by an existing account with the code alone
        ana.post('/api/projects', {'id': 'gemini'})
        second = code_of(ana.post('/api/invites', {'project': 'gemini'}).json()['link'])
        check('join: the code alone needs a signed-in person', Browser(hub, '198.51.100.22').post('/api/join', {'code': second}).status_code == 401)
        also = ben.post('/api/join', {'code': second})
        check('join: an existing account joins one more project with the code alone',
              also.status_code == 200 and also.json() == {'name': 'ben', 'project': 'gemini'}
              and {p['id'] for p in ben.get('/api/me').json()['projects']} == {'apollo', 'gemini'}, also.text)

        # ---------------------------------------------------------------- signing in
        cara = Browser(hub, '198.51.100.30')
        unknown = cara.post('/api/signin', {'name': 'nobody', 'password': GOOD})
        wrong = cara.post('/api/signin', {'name': 'ana', 'password': 'not the password 1'})
        check('signin: an unknown name and a wrong password get the same reply (401)',
              unknown.status_code == wrong.status_code == 401 and unknown.json() == wrong.json(), (unknown.text, wrong.text))
        check('signin: malformed tries get that reply too', all(
            cara.post('/api/signin', body).status_code == 401
            for body in ({}, {'name': 'ana'}, {'name': 5, 'password': GOOD}, {'name': 'ana', 'password': 'x' * 500}, {'token': 'demo-ben-token'})
        ))
        right = cara.post('/api/signin', {'name': ' ANA ', 'password': GOOD})
        check('signin: the right password signs in (the name is trimmed and lower-cased)',
              right.status_code == 200 and right.json() == {'name': 'ana'} and cara.get('/api/me').json()['name'] == 'ana', right.text)
        guesser = Browser(hub, '203.0.113.5')
        tries = [guesser.post('/api/signin', {'name': 'ben', 'password': f'wrong guess number {n}'}).status_code for n in range(7)]
        held = guesser.post('/api/signin', {'name': 'ben', 'password': 'another long pass 77'})
        check('signin: after 5 wrong tries from one address, even the right password must wait (429)',
              tries[:5] == [401] * 5 and tries[5] == 429 and held.status_code == 429 and held.json().get('retry_after', 0) > 0, (tries, held.text))
        check('signin: the owner, on another address, still gets in', Browser(hub, '198.51.100.20').post(
            '/api/signin', {'name': 'ben', 'password': 'another long pass 77'}).status_code == 200)
        # A burst: 12 wrong tries at one name, sent at the same moment from one address.
        from concurrent.futures import ThreadPoolExecutor
        burster = Browser(hub, '203.0.113.9')
        with ThreadPoolExecutor(12) as pool:
            burst = list(pool.map(lambda n: burster.post('/api/signin', {'name': 'ana', 'password': f'burst guess number {n}'}).status_code, range(12)))
        check('signin: a burst of tries sent at once gets no more than the 5 the limit allows',
              burst.count(401) == 5 and burst.count(429) == 7, sorted(burst))
        spoof = httpx.post(hub.base + '/api/signin', json={'name': 'ben', 'password': 'wrong guess again 1'},
                           headers={'Host': PUBLIC_HOST, 'Origin': PUBLIC, 'X-Forwarded-For': '203.0.113.5, 192.0.2.77'})
        check('address: the last X-Forwarded-For entry (the proxy\'s own) is the one counted', spoof.status_code == 401, spoof.status_code)

        # ---------------------------------------------------------------- the limits cannot be used to keep the owner out
        for n in range(4):   # 20 wrong tries at ben's name, from four addresses
            stranger = Browser(hub, f'203.0.113.{40 + n}')
            for k in range(5):
                stranger.post('/api/signin', {'name': 'ben', 'password': f'stranger guess {n} {k} x'})
        check('lock-out: after 20 wrong tries from strangers, a new address must wait for ben\'s name',
              Browser(hub, '203.0.113.50').post('/api/signin', {'name': 'ben', 'password': 'another long pass 77'}).status_code == 429)
        own = ben   # his browser is on the address he has signed in from before
        check('lock-out: ...but ben, from the address he has signed in from before, still gets in',
              own.post('/api/signin', {'name': 'ben', 'password': 'another long pass 77'}).status_code == 200)
        check('lock-out: ...and can still change his password (he holds his session)',
              own.post('/api/password', {'old': 'another long pass 77', 'new': 'another long pass 78'}).status_code == 200
              and own.post('/api/password', {'old': 'another long pass 78', 'new': 'another long pass 77'}).status_code == 200)
        mapped = httpx.post(hub.base + '/api/invites/look', json={'code': 'x' * 32}, headers={'Host': PUBLIC_HOST, 'Origin': PUBLIC, 'X-Forwarded-For': '::ffff:203.0.113.70'})
        plain4 = [httpx.post(hub.base + '/api/invites/look', json={'code': 'y' * 32}, headers={'Host': PUBLIC_HOST, 'Origin': PUBLIC, 'X-Forwarded-For': a}).status_code
                  for a in ['203.0.113.70'] * 9 + ['::ffff:203.0.113.70'] + ['::ffff:203.0.113.71']]
        check('address: an IPv4 address written the IPv6 way counts as that address, not as one shared by all',
              mapped.status_code == 404 and plain4 == [404] * 9 + [429] + [404], plain4)
        odd_host = httpx.get(hub.base + '/signin', headers={'Host': '[::1].evil.example'})
        twice = httpx.post(hub.base + '/api/projects', json={'id': 'twice'}, headers=[
            ('Host', PUBLIC_HOST), ('Cookie', f'__Host-hub={session}'), ('Origin', 'https://evil.example'), ('Origin', PUBLIC)])
        bare = httpx.get(hub.base + '/api/me', headers={'Host': PUBLIC_HOST, 'Authorization': 'not-a-bearer-token'})
        check('headers: a Host that only starts like this machine, a repeated Origin and a token without "Bearer" are all refused',
              (odd_host.status_code, twice.status_code, bare.status_code) == (421, 403, 401), (odd_host.status_code, twice.status_code, bare.status_code))

        # ---------------------------------------------------------------- personal tokens
        made = ana.post('/api/tokens', {'label': 'Claude Code on my laptop'})
        token = made.json().get('token', '') if made.status_code == 200 else ''
        check('token: made on the page, shown once, starts with hub_', token.startswith('hub_') and len(token) > 40, made.text)
        listed = ana.get('/api/tokens')
        check('token: the list has the label and never the token', listed.status_code == 200 and listed.json()[0]['label'] == 'Claude Code on my laptop'
              and token not in listed.text and set(listed.json()[0]) == {'id', 'label', 'manage', 'created', 'last_used', 'expires'}, listed.text)
        check('token: opens the data calls as me', tool(hub, token, 'GET', '/api/me').json().get('name') == 'ana'
              and tool(hub, token, 'GET', '/api/history').status_code == 200)
        mcp = tool(hub, token, 'POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'my_projects', 'arguments': {}}})
        check('token: opens the MCP door under the public name', mcp.status_code == 200 and 'apollo' in mcp.text, mcp.text[:200])
        check('token: cannot make tokens, list them, change the password, create projects, invite, remove, or connect an agent', all(
            tool(hub, token, method, path, body).status_code == 403
            for method, path, body in (
                ('POST', '/api/tokens', {'label': 'more'}), ('GET', '/api/tokens', None), ('POST', '/api/password', {'old': GOOD, 'new': GOOD + '!'}),
                ('POST', '/api/projects', {'id': 'sneaky'}), ('POST', '/api/invites', {'project': 'apollo'}),
                ('DELETE', '/api/projects/apollo/members/ben', None), ('POST', '/api/connect-code', {'project': 'apollo'}),
            )
        ))
        check('token: a wrong or demo token is nobody (401)', tool(hub, token[:-1] + 'x', 'GET', '/api/me').status_code == 401
              and tool(hub, 'demo-ben-token', 'GET', '/api/me').status_code == 401)
        check('token: another person cannot remove it', ben.call('DELETE', f'/api/tokens/{made.json()["id"]}').status_code == 404)
        dropped = ana.call('DELETE', f'/api/tokens/{made.json()["id"]}')
        check('token: removed by its owner, it stops working at once', dropped.status_code == 200 and tool(hub, token, 'GET', '/api/me').status_code == 401)

        # ---------------------------------------------------------------- removing a member cuts off their agent
        got = ben.post('/api/connect-code', {'project': 'apollo'})
        claim = httpx.post(hub.base + '/api/agent/claim', json={'code': got.json()['code']}, headers={'Host': PUBLIC_HOST})
        key = claim.json().get('token', '')
        ws = f'ws://127.0.0.1:{hub.port}/agent/ws'
        with websockets.sync.client.connect(ws, additional_headers={'Authorization': f'Bearer {key}'}) as line:
            line.send(json.dumps({'type': 'hello', 'agent': 'test', 'folder': 'x', 'files': 1, 'never_read': 0}))
            time.sleep(0.3)
            online = [e for e in ana.get('/api/agents?project=apollo').json() if e['member'] == 'ben' and e['online']]
            listing = ana.get('/api/agents?project=apollo')
            check('agent: a member connects an agent with a code from the page', claim.status_code == 200 and len(online) == 1, (claim.status_code, listing.status_code, listing.text))
            check('remove: not by a member, and not the manager themselves', ben.call('DELETE', '/api/projects/apollo/members/ben').status_code == 404
                  and ana.call('DELETE', '/api/projects/apollo/members/ana').status_code == 404)
            removed = ana.call('DELETE', '/api/projects/apollo/members/ben')
            check('remove: the manager takes a member off the project', removed.status_code == 200
                  and 'apollo' not in {p['id'] for p in ben.get('/api/me').json()['projects']}, removed.text)
            time.sleep(0.5)
        try:
            with websockets.sync.client.connect(ws, additional_headers={'Authorization': f'Bearer {key}'}):
                refused = False
        except Exception:  # noqa: BLE001  the handshake is refused
            refused = True
        check('remove: their agent\'s key for that project stops working', refused)
        check('remove: they keep their account and their other project', {p['id'] for p in ben.get('/api/me').json()['projects']} == {'gemini'})

        # ---------------------------------------------------------------- password change, sign-out
        elsewhere = Browser(hub, '198.51.100.11')
        elsewhere.post('/api/signin', {'name': 'ana', 'password': GOOD})
        check('password: a wrong current password is refused (401), and I stay signed in',
              ana.post('/api/password', {'old': 'not the password 1', 'new': 'a brand new pass 99'}).status_code == 401 and ana.get('/api/me').status_code == 200)
        check('password: a weak new one is refused (400)', ana.post('/api/password', {'old': GOOD, 'new': 'short'}).status_code == 400)
        changed = ana.post('/api/password', {'old': GOOD, 'new': 'a brand new pass 99'})
        check('password: changed; this browser stays signed in, my other browsers are signed out',
              changed.status_code == 200 and ana.get('/api/me').status_code == 200 and elsewhere.get('/api/me').status_code == 401
              and cara.get('/api/me').status_code == 401, changed.text)
        fresh = Browser(hub, '198.51.100.12')
        check('password: the old one no longer signs in, the new one does',
              fresh.post('/api/signin', {'name': 'ana', 'password': GOOD}).status_code == 401
              and fresh.post('/api/signin', {'name': 'ana', 'password': 'a brand new pass 99'}).status_code == 200)
        # A sign-in with the old password that lands at the very moment of a change must not keep its session.
        outlived, current = 0, 'a brand new pass 99'
        for trial in range(4):
            coming = f'racing password {trial} zz'
            # Ana's other address: a sign-in that loses the race is a wrong try, and five of those
            # hold up the address they came from, which the checks further down need free.
            racer = Browser(hub, '198.51.100.11')
            with ThreadPoolExecutor(2) as pool:
                change = pool.submit(ana.post, '/api/password', {'old': current, 'new': coming})
                race = pool.submit(racer.post, '/api/signin', {'name': 'ana', 'password': current})
                changed, raced = change.result(), race.result()
            if changed.status_code == 200:
                outlived += raced.status_code == 200 and racer.get('/api/me').status_code == 200
                current = coming
        check('password: a sign-in with the old password at the moment of a change does not outlive the change',
              outlived == 0 and current == 'racing password 3 zz', (outlived, current))
        out = fresh.post('/api/signout')
        check('signout: ends the session and clears the cookie', out.status_code == 200 and 'Max-Age=0' in fresh.last_set_cookie
              and not fresh.cookies and fresh.get('/api/me').status_code == 401, fresh.last_set_cookie)
        stolen = Browser(hub, '198.51.100.13')
        stolen.cookies['__Host-hub'] = session
        check('cookie: a made-up or ended session value is nobody', Browser(hub, '198.51.100.14').call(
            'GET', '/api/me', headers={'Cookie': '__Host-hub=' + 'A' * 43}).status_code == 401 and stolen.get('/api/me').status_code == 200)

        # ---------------------------------------------------------------- strangers cannot use up what the owner needs
        # Strangers on three addresses send 90 tries at made-up names: as many as the limits let through.
        with ThreadPoolExecutor(20) as pool:
            flood = list(pool.map(lambda n: Browser(hub, f'203.0.113.{60 + n % 3}').post(
                '/api/signin', {'name': f'nobody{n % 7}', 'password': f'flood guess number {n}'}).status_code, range(90)))
        check('busy: the hub does at most a minute\'s allowance of password checks for strangers (60), then says it is busy',
              0 < flood.count(401) <= 60 and flood.count(401) + flood.count(429) == 90, (flood.count(401), flood.count(429)))
        busy = Browser(hub, '203.0.113.80').post('/api/signin', {'name': 'nobody9', 'password': 'one more stranger try'})
        check('busy: ...a further stranger is told to come back', busy.status_code == 429 and 'busy' in busy.json()['error'], busy.text)
        owner = Browser(hub, '198.51.100.20').post('/api/signin', {'name': 'ben', 'password': 'another long pass 77'})
        change = ana.post('/api/password', {'old': 'not the password 1', 'new': 'yet another pass 55'})
        check('busy: ...but that allowance is not the one the owner on a known address, or a password change, draws on',
              owner.status_code == 200 and change.status_code == 401, (owner.status_code, owner.text, change.status_code, change.text))

        # ---------------------------------------------------------------- what is on disk
        on_disk = '\n'.join(path.read_text() for path in state.rglob('*') if path.is_file())
        secrets_used = {'password': GOOD, 'new password': 'a brand new pass 99', 'newest password': 'racing password 3 zz', 'session': session, 'token': token,
                        'invite code': code_of(invite), 'setup code': setup, 'agent key': key}
        leaked = [what for what, value in secrets_used.items() if value and value in on_disk]
        check('disk: no password, session, token, code or agent key is stored as it is', not leaked, leaked)
        modes = {path.name: oct(stat.S_IMODE(path.stat().st_mode)) for path in state.iterdir() if path.name in
                 ('accounts.json', 'sessions.json', 'tokens.json', 'invites.json', 'projects.json')}
        check('disk: the account files are readable by their owner only', len(modes) == 5 and set(modes.values()) == {'0o600'}, modes)
        check('log: nothing secret was printed', not [what for what, value in secrets_used.items() if value and value in hub.said()])

        # ---------------------------------------------------------------- a restart keeps people signed in
        hub.stop()
        hub = Running(state, HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'no-members.json'))
        check('restart: sessions, projects and people are kept; no new setup link',
              ana.__class__ is Browser and Browser(hub, '198.51.100.10').call('GET', '/api/me', headers={'Cookie': f'__Host-hub={ana.cookies["__Host-hub"]}'}).json().get('name') == 'ana'
              and not (state / 'setup-link.txt').exists())
    finally:
        hub.stop()
        folder.cleanup()


def refusals() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-signin-') as folder:
        none = str(Path(folder) / 'no-members.json')
        said = exits_with({'HUB_PUBLIC_URL': PUBLIC})
        check('start: will not start for other machines while members.json lists (demo) members',
              said.startswith('1|') and 'members.json' in said and 'Traceback' not in said, said)
        for bad in ('http://hub.test.example', 'https://hub.test.example/path', 'hub.test.example', 'https://user@hub.test.example'):
            said = exits_with({'HUB_PUBLIC_URL': bad, 'HUB_MEMBERS': none})
            check(f'start: HUB_PUBLIC_URL="{bad}" is refused in plain words', said.startswith('1|') and 'HUB_PUBLIC_URL must look like' in said and 'Traceback' not in said, said)
        said = exits_with({'HUB_PUBLIC_URL': PUBLIC, 'HUB_MEMBERS': none, 'HUB_HOST': '192.0.2.1'})
        check('start: with a public address the hub itself must stay on this machine', said.startswith('1|') and 'this machine only' in said, said)
        said = exits_with({'HUB_MEMBERS': none, 'HUB_HOST': '192.0.2.1'})
        check('start: accounts are never served off this machine without the HTTPS proxy', said.startswith('1|') and 'this machine only' in said and 'Traceback' not in said, said)
        for bad in ('https://hub.test.example?', 'https://hub.test.example#', 'https://hub test.example', 'https://hub.test.example:port'):
            said = exits_with({'HUB_PUBLIC_URL': bad, 'HUB_MEMBERS': none})
            check(f'start: HUB_PUBLIC_URL="{bad}" is refused too', said.startswith('1|') and 'HUB_PUBLIC_URL must look like' in said, said)


def pages_say_where_they_are() -> None:
    """Firefox and Safari send "Origin: null" on a page's own fetch if its referrer policy is
    no-referrer, and the hub rightly refuses that. Chrome does not, so only this check would tell."""
    for page in sorted(Path(__file__).parent.glob('*.html')):
        text = page.read_text()
        check(f'origin: every call {page.name} makes lets the browser name the page it comes from',
              text.count('await fetch(') == text.count("referrerPolicy: 'same-origin'") and "referrerPolicy: 'no-referrer'" not in text)


def installing() -> None:
    """What a person pastes: the script and the program it fetches, and what they hold."""
    folder = tempfile.TemporaryDirectory(prefix='hub-signin-')
    hub = Running(Path(folder.name) / 'state', HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'none.json'), HUB_SIGNIN='tailscale')
    try:
        script = httpx.get(hub.base + '/install', headers={'Host': PUBLIC_HOST})
        program = httpx.get(hub.base + '/agent/mac', headers={'Host': PUBLIC_HOST}, timeout=30)
        if program.status_code == 404:  # a fresh copy of the code: agent/build-mac.sh has not been run
            check('install: with no program to hand out, the script says so and stops', 'no agent to hand out' in script.text and 'exit 1' in script.text, script.text)
            return
        check('install: the script is plain text and names this hub', script.status_code == 200 and script.headers['content-type'].startswith('text/plain') and f"HUB='{PUBLIC}'" in script.text)
        check('install: nothing is left to fill in', '@HUB@' not in script.text and '@SHA@' not in script.text)
        check('install: the script expects exactly the program the hub hands out', program.status_code == 200 and f"SHA='{hashlib.sha256(program.content).hexdigest()}'" in script.text)
        check('install: half a download runs nothing', script.text.rstrip().endswith('main "$@"') and subprocess.run(['sh', '-s', 'x'], input=script.text[:-20], text=True, capture_output=True).stdout == '')
        missing = subprocess.run(['sh', '-s'], input=script.text, text=True, capture_output=True, env={'HOME': folder.name, 'PATH': '/usr/bin:/bin'})
        check('install: without a code it stops and says so', missing.returncode == 1 and 'code is missing' in missing.stderr and not (Path(folder.name) / '.local').exists())
    finally:
        hub.stop()
        folder.cleanup()


def pasting() -> None:
    """The script run for real in a home folder of its own, with a stand-in for curl and for the program."""
    with tempfile.TemporaryDirectory(prefix='hub-signin-') as folder:
        root = Path(folder).resolve()
        home, work, stubs = root / 'home', root / 'work', root / 'stubs'
        for made in (home, work, stubs):
            made.mkdir()
        program = '#!/bin/sh\nprintf "%s\\n" "$@" > "$HOME/said.txt"\n'
        (root / 'program').write_text(program)
        (stubs / 'curl').write_text(f'#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && cp "{root}/program" "$2"; shift; done\n')
        (stubs / 'uname').write_text('#!/bin/sh\necho Darwin\n')
        for stub in stubs.iterdir():
            stub.chmod(0o755)
        text = (HERE / 'install.sh').read_text().replace('@HUB@', PUBLIC).replace('@SHA@', hashlib.sha256(program.encode()).hexdigest())

        def paste(script: str, *words: str) -> subprocess.CompletedProcess:
            (home / 'said.txt').unlink(missing_ok=True)
            return subprocess.run(['sh', '-s', *words], input=script, text=True, capture_output=True, cwd=work, timeout=60,
                                  env={'HOME': str(home), 'PATH': f'{stubs}:/usr/bin:/bin'})

        wanted = ['connect', 'join_made-up', '--hub', PUBLIC, '--folder', str(work), '--stay']
        for form in (('--', 'join_made-up'), ('join_made-up',)):
            run = paste(text, *form)
            said = (home / 'said.txt').read_text().splitlines() if (home / 'said.txt').exists() else run.stderr
            check(f'install: "sh -s {" ".join(form)}" connects this folder with that code', run.returncode == 0 and said == wanted, said)
        installed = home / '.local/bin'
        check('install: one program is left behind, and nothing else', [p.name for p in installed.iterdir()] == ['pingless'])
        (installed / 'pingless').write_text('the one from before')
        run = paste(text.replace("SHA='", "SHA='0"), '--', 'join_made-up')
        check('install: a damaged download is not installed and not run', run.returncode == 1 and 'damaged' in run.stderr and not (home / 'said.txt').exists()
              and [p.read_text() for p in installed.iterdir()] == ['the one from before'], run.stderr)


def tailscale_mode() -> None:
    """HUB_SIGNIN=tailscale. The headers here are what `tailscale serve` puts on a request."""
    folder = tempfile.TemporaryDirectory(prefix='hub-signin-')
    state, none = Path(folder.name) / 'state', str(Path(folder.name) / 'no-members.json')
    env = {'HUB_PUBLIC_URL': PUBLIC, 'HUB_MEMBERS': none, 'HUB_SIGNIN': 'tailscale'}
    hub = Running(state, **env)

    def as_(login: str, shown: str = ''):
        def go(method: str, path: str, body=None, origin: str | None = PUBLIC, **headers) -> httpx.Response:
            sent = {'Host': PUBLIC_HOST, **({'Origin': origin} if origin else {}), **{k.replace('_', '-'): v for k, v in headers.items()}}
            if login:
                sent |= {'Tailscale-User-Login': login, 'Tailscale-User-Name': shown}
            return httpx.request(method, hub.base + path, headers=sent, json=body, timeout=30)
        return go

    try:
        check('tailscale: no setup link is written, and nothing says to open one', not (state / 'setup-link.txt').exists() and 'no accounts yet' not in hub.said(), hub.said())
        nobody = as_('')
        check('tailscale: a request Tailscale put no name on is from nobody', all(nobody('GET', p).status_code == 401 for p in ('/api/me', '/api/history', '/api/main?project=x')))
        check('tailscale: ...and gets no account by asking', not (state / 'accounts.json').exists())
        ana, ben = as_('Ana.Lee@example.com', 'Ana Lee'), as_('ben@example.com', '=?utf-8?q?B=C3=A9n_M?=')
        check('tailscale: the first visit makes an account from the first name', ana('GET', '/api/me').json().get('name') == 'ana')
        check('tailscale: a name in mail encoding, with an accent, is read', ben('GET', '/api/me').json().get('name') == 'ben')
        check('tailscale: the same login is the same person, whatever name it shows and however it is written',
              as_('ANA.LEE@example.com', 'Ben')('GET', '/api/me').json().get('name') == 'ana')
        check('tailscale: another Ana gets another name', as_('ana@other.example', 'Ana')('GET', '/api/me').json().get('name') == 'ana2')
        odd = [as_(f'{n}@example.com', shown)('GET', '/api/me').json().get('name') for n, shown in (('zed', '=?utf-8?q?=E9=99=88_=E4=BC=9F?='), ('pm', 'pm'), ('x', '../../etc'), ('_', ''))]
        check('tailscale: a name that cannot be used gives way to the login, or a plain one', odd == ['zed', 'pm2', 'etc', 'member'], odd)
        check('tailscale: two logins on one request are nobody', as_('ana.lee@example.com, ben@example.com')('GET', '/api/me').status_code == 401
              and httpx.get(hub.base + '/api/me', headers=[('Host', PUBLIC_HOST), ('Tailscale-User-Login', 'ana.lee@example.com'), ('Tailscale-User-Login', 'x@example.com')]).status_code == 401)
        check('tailscale: another website cannot act as me, nor can a call with no Origin',
              ana('POST', '/api/projects', {'id': 'stolen'}, origin='https://evil.example').status_code == 403 and ana('POST', '/api/projects', {'id': 'stolen'}, origin=None).status_code == 403)
        check('tailscale: the door for tools still wants a token', ana('POST', '/mcp', {}).status_code == 401)
        check('tailscale: I can start a project', ana('POST', '/api/projects', {'id': 'apollo'}).status_code == 200)
        link = ana('POST', '/api/invites', {'project': 'apollo'}).json()['link']
        check('tailscale: before the invite ben sees nothing of it', ben('GET', '/api/main?project=apollo').status_code == 404)
        joined = ben('POST', '/api/join', {'code': code_of(link)})
        check('tailscale: an invite link puts a person on the project', joined.status_code == 200 and joined.json() == {'name': 'ben', 'project': 'apollo'}, joined.text)
        check('tailscale: ...and a member still cannot do what the lead can', ben('PUT', '/api/main/brief', {'project': 'apollo', 'goal': 'x', 'not_doing': ''}).status_code == 403)
        off = [ana('POST', '/api/signin', {'name': 'ana', 'password': GOOD}), ana('POST', '/api/signout', {}), ana('POST', '/api/password', {'old': GOOD, 'new': GOOD}),
               ana('POST', '/api/join', {'code': 'x' * 32, 'name': 'eve', 'password': GOOD})]
        check('tailscale: passwords, signing in and signing out are off', all(r.status_code == 400 and 'Tailscale' in r.json()['error'] for r in off), [r.text for r in off])
        token = ana('POST', '/api/tokens', {'label': 't'}).json()['token']
        check('tailscale: a token says who a tool is, whoever\'s device it is on', ben('GET', '/api/me', Authorization=f'Bearer {token}').json().get('name') == 'ana'
              and ben('GET', '/api/me', Authorization='Bearer wrong').status_code == 401)
        page = nobody('GET', '/signin').text
        check('tailscale: the sign-in page has no form and says what to do', 'not recognised' in page and '<form' not in page and '<input' not in page)
        hub.stop()
        hub = Running(state, **env)
        check('tailscale: a restart keeps who is who', ana('GET', '/api/me').json()['projects'][0]['role'] == 'manager' and ben('GET', '/api/me').json()['name'] == 'ben')
        hub.stop()
        hub = Running(state, HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=none)
        check('password hub: the Tailscale header is not believed', ana('GET', '/api/me').status_code == 401)
        check('password hub: no password opens an account made through Tailscale', all(
            nobody('POST', '/api/signin', {'name': 'ana', 'password': p}).status_code == 401 for p in ('', GOOD)))
    finally:
        hub.stop()
        folder.cleanup()
    with tempfile.TemporaryDirectory(prefix='hub-signin-') as folder:
        none = str(Path(folder) / 'none.json')
        said = exits_with({'HUB_SIGNIN': 'tailscale', 'HUB_MEMBERS': none})
        check('start: the Tailscale way needs the address Tailscale serves', said.startswith('1|') and 'HUB_PUBLIC_URL' in said, said)
        said = exits_with({'HUB_SIGNIN': 'none', 'HUB_MEMBERS': none})
        check('start: any other way of signing in is refused', said.startswith('1|') and 'HUB_SIGNIN' in said, said)


def demo_mode() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-signin-')
    hub = Running(Path(folder.name) / 'state')
    here, origin = f'127.0.0.1:{hub.port}', f'http://127.0.0.1:{hub.port}'
    try:
        dev = Browser(hub, '127.0.0.1', origin=origin, host=here)
        page = dev.get('/signin')
        check('demo: the pages are told this is a demo', 'window.HUB_DEMO = true' in page.text and 'strict-transport-security' not in page.headers)
        check('demo: a wrong demo token is refused', dev.post('/api/signin', {'token': 'demo-ben-tokem'}).status_code == 401)
        signed = dev.post('/api/signin', {'token': 'demo-ben-token'})
        flags = {part.strip().lower() for part in dev.last_set_cookie.split(';')[1:]}
        check('demo: a demo member signs in on the page with their token; the cookie works over plain HTTP here',
              signed.status_code == 200 and signed.json() == {'name': 'ben'} and dev.last_set_cookie.startswith('hub_session=')
              and 'secure' not in flags and {'httponly', 'samesite=strict'} <= flags, dev.last_set_cookie.split('=')[0])
        me = dev.get('/api/me').json()
        check('demo: /api/me marks a demo member and lists the sample project', me.get('demo') is True and 'acme-pilot' in {p['id'] for p in me['projects']}, me)
        check('demo: the page\'s own origin is accepted, another is not',
              dev.post('/api/connect-code', {'project': 'acme-pilot'}).status_code == 200
              and dev.post('/api/connect-code', {'project': 'acme-pilot'}, origin='http://evil.example').status_code == 403)
        check('demo: a demo member has no password to change', dev.post('/api/password', {'old': 'x', 'new': GOOD}).status_code == 400)
        check('demo: bearer demo tokens still work for tools', tool(hub, 'demo-chloe-token', 'GET', '/api/me', host=here).json().get('name') == 'chloe')
        rebind = httpx.get(hub.base + '/api/me', headers={'Host': 'evil.example', 'Authorization': 'Bearer demo-ben-token'})
        check('demo: a request under another name is still turned away', rebind.status_code == 403, rebind.status_code)
    finally:
        hub.stop()
        folder.cleanup()


if __name__ == '__main__':
    for part in (refusals, pages_say_where_they_are, public_mode, installing, pasting, tailscale_mode, demo_mode):
        try:
            part()
        except Exception as error:  # noqa: BLE001  a crash is a failed run, and should say where
            import traceback
            traceback.print_exc()
            failed += 1
            print(f'FAIL  {part.__name__} stopped early: {error}')
    print(f'\n{passed} passed, {failed} failed')
    sys.exit(1 if failed else 0)
