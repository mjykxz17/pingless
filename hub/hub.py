"""The hub: people's information agents connect to it, and people and their coding agents ask it.

It keeps who is on which project, passes a question to the right agents, checks what comes back,
and answers for an agent that is away from its last saved answer. docs/PROTOCOL.md describes every
message.

    The page     GET  /dashboard, /signin, /join   (public: a page holds no data)
    Asking       POST /api/ask, /api/check, GET /api/asks/<id>, /api/history,
                 /api/agents?project=...    (questions to people's information agents: live.py)
                 /api/main/...              (each project's main agent: main_agent.py)
                 POST /mcp                  (the same, as tools for a coding agent: mcp_door.py)
    Joining      POST /api/invites          the lead gets one message to send to a teammate (leads.py);
                 GET, DELETE                ...and sees, or takes back, the ones not used yet
                 GET  /install, /agent/mac  what the command in it fetches: a script, and the program (public)
                 POST /api/agent/join       the program trades the invite for a place on the project and
                                            its own key, in one step (public: the code is the credential)
                 POST /api/connect-code     someone on the project already gets a one-time code
                 POST /api/agent/claim      ...which their agent trades for its own key (public)
    With an      WS   /agent/ws             the agent's line
    agent's key  GET  /api/agent/brief      what the lead wrote: read when a session starts
                 POST /api/agent/check      "is a teammate on this already?"
                 POST /api/agent/ask        one question to the project's main agent
                 GET  /api/agent/news       what the owner has not heard yet: offers, answers, a new goal
                 POST /api/agent/work       close a note on the shared list, or leave work to someone (work.py)
    My account   /api/me, /api/signin, /api/signout, /api/join, /api/projects, /api/tokens,
                 /api/password (accounts.py)

Who is calling is settled in one place (Auth, below), before any route:
  - a browser has a session cookie, from signing in with a name and a password. A cookie
    counts only on /api/..., and a call that changes anything must come from the hub's own
    pages (its Origin is checked);
  - a coding agent or a tool sends "Authorization: Bearer <personal token>", made on the
    Settings page. That works on /api and /mcp. Over /mcp it may start projects and invite people
    only if it was made for that ("manage"); on /api those calls are for the page alone;
  - an information agent has its own key, from an invite or a one-time code (live.py). It belongs to
    one person on one project, and it opens the calls listed above, as that person, on that
    project, and nothing else. Nothing in a message can change who or which project. So whoever
    holds the key can read what that person's coding agent could: the brief, and what teammates'
    agents answer. All it can change is that person's own notes and offers on the shared list. It
    cannot invite anyone, or see another project.
With HUB_SIGNIN=tailscale there is nothing to sign in to. `tailscale serve` on this machine is
the proxy, only devices on the tailnet can reach it, and it writes on each request who the
device's owner is (Tailscale-User-Login, which it removes if a caller sent it). That takes the
place of the session cookie, under the same rules. A request without it, which is what public
traffic (Funnel) or a tagged device sends, is from nobody. Passwords, the setup link and the
sign-in and sign-out calls are off. What this trusts: any program on a person's own device is
that person to the hub, and any program on the hub's own machine could write the header itself.

Who joins with an invite (/api/agent/join) is, with Tailscale, the owner of the device, whatever
name the call gives. On a hub with passwords it is a new account with no password, under a name
nobody has yet: an account that exists cannot be taken this way.

The pages and the doors that take a code or a password need none of these.

To serve other machines, put an HTTPS proxy on this machine in front of the hub and set
HUB_PUBLIC_URL to the address people use (https://...). The hub itself stays on 127.0.0.1.

Every request has a ceiling on the size of its body, checked before the body
is read, and every question counts against the asker's one budget (live.py).

The tokens in members.json are demo values that anyone can read in docs/RUNNING.md.
While any of them is in use the hub answers on this machine only: it will not
start on another address or with HUB_PUBLIC_URL set, and it turns away a request
that arrived any other way.

Run:  uv run hub/hub.py     (HUB_PORT, HUB_STATE and HUB_HOST override the port, the state folder and the address;
                            HUB_PUBLIC_URL, HUB_SIGNIN and HUB_MEMBERS are described above and below;
                            HUB_MASTER_KEY_FILE is what opens the stored model keys: vault.py)
"""

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import secrets
import unicodedata

from contextlib import asynccontextmanager
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from pathlib import Path

import uvicorn

from starlette.applications import Starlette
from starlette.authentication import AuthCredentials, SimpleUser
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket

from accounts import Accounts, dummy_hash, hash_password, password_problem, verify_password
from accounts import SESSION_TTL_S
from accounts import NAME as PERSON
from board import Board
from leads import Leads
from live import Budget, Live, code_shaped, seconds
from main_agent import PROVIDER, Anthropic, MainAgent, Refused
from mcp.server.transport_security import TransportSecuritySettings
from mcp_door import Say, answer_from, create_mcp, main_answer_from, render_brief, render_check, render_main, render_news
from projects import Projects
from rules import same_secret
from vault import Ledger, Vault, master_key
from work import Work


HERE = Path(__file__).parent
# Overridable so a second hub (a test, a demo) never shares a port or state with the real one.
HOST, PORT = os.environ.get('HUB_HOST') or '127.0.0.1', int(os.environ.get('HUB_PORT') or 9000)
STATE = Path(os.environ.get('HUB_STATE') or HERE / 'hub_state')
# The address other machines reach the hub at, when an HTTPS proxy on this machine stands in
# front of it (https://name, nothing after the name). Unset: the hub serves this machine only.
PUBLIC_URL = (os.environ.get('HUB_PUBLIC_URL') or '').strip().rstrip('/')
# How people prove who they are: 'password' (accounts.py), or 'tailscale' (see the top of this file).
SIGNIN = (os.environ.get('HUB_SIGNIN') or 'password').strip().lower()
TAILSCALE = SIGNIN == 'tailscale'
URL = PUBLIC_URL or f'http://{HOST}:{PORT}'
# An agent's largest honest message is a few findings of a few hundred characters each.
# The pings are what agent/src/link.rs counts on to notice a dead line.
# proxy_headers off: uvicorn would otherwise take a caller on this machine at its word (X-Forwarded-For)
# about what its address is, and the claim endpoint counts tries by address.
SERVER = {
    'log_level': 'warning', 'lifespan': 'on', 'ws_max_size': 64 * 1024, 'ws_ping_interval': 20, 'ws_ping_timeout': 20,
    'proxy_headers': False,
}

# Demo members: name -> token. A hub for real use has no members.json, or an empty one;
# its people are accounts (accounts.py). HUB_MEMBERS names another file (one that does not
# exist means no demo members).
MEMBERS_FILE = Path(os.environ.get('HUB_MEMBERS') or HERE / 'members.json')
MEMBERS: dict[str, str] = json.loads(MEMBERS_FILE.read_text()) if MEMBERS_FILE.exists() else {}
# What a name on the hub looks like.
NAME = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}')
assert all(NAME.fullmatch(name) for name in MEMBERS), 'member names are lower-case letters, digits, "_", "." and "-"'

# The most a request may carry, checked before any of it is read or parsed. The largest honest
# body is a question; a frame from an agent has the same ceiling (ws_max_size).
MAX_BODY_BYTES = 64 * 1024


# ---------------------------------------- demo tokens stay on this machine

DEMO_PREFIX = 'demo-'


def is_loopback(host: str) -> bool:
    """True for an address or name that reaches only this machine."""
    if host.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def demo_members(members: dict[str, str]) -> list[str]:
    return sorted(name for name, token in members.items() if token.startswith(DEMO_PREFIX))


def public_host(url: str) -> str | None:
    """The host (with its port, if any) of a usable HUB_PUBLIC_URL: https, a name, and nothing else."""
    found = re.fullmatch(r'https://([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?)', url.lower())
    return found.group(1) if found else None


def start_up_problem(host: str, members: dict[str, str], public_url: str = '') -> str | None:
    """Why the hub must not start, in plain words, or None if it may."""
    demo = demo_members(members)
    if demo and not is_loopback(host):
        return (
            f'The hub will not start on {host or "every address"}: members.json still has demo tokens '
            f'({", ".join(demo)}), and those are public. Give every member a private token first, '
            'or leave HUB_HOST unset to stay on 127.0.0.1.'
        )
    if not is_loopback(host):
        # Accounts sign in with passwords and cookies, and the hub itself speaks plain HTTP.
        return (
            f'The hub listens on this machine only (HUB_HOST is "{host}"). To serve other machines, put an HTTPS '
            'proxy on this machine in front of it and set HUB_PUBLIC_URL to the address people use.'
        )
    if public_url:
        if public_host(public_url) is None:
            return f'HUB_PUBLIC_URL must look like https://hub.example.com, with nothing after the name; got "{public_url}".'
        if members:
            # Not only the demo ones: a token kept in a file in the code folder is not a way to sign in.
            return (
                f'The hub will not start with HUB_PUBLIC_URL set while members.json lists members ({", ".join(sorted(members))}): '
                'their tokens are in a file, and the demo ones are public. Empty or remove members.json; people then '
                'sign in with accounts.'
            )
    return None


def demo_warning(members: dict[str, str]) -> str | None:
    """The one line printed at start-up while demo tokens are in use."""
    demo = demo_members(members)
    if not demo:
        return None
    return (
        f'warning: demo tokens in use ({", ".join(demo)}). They are public, so this hub answers '
        'on this machine only. Replace them in members.json before it runs anywhere else.'
    )


# Before anything is opened or created: a hub that may not start leaves no trace.
if problem := start_up_problem(HOST, MEMBERS, PUBLIC_URL):
    raise SystemExit(problem)
if SIGNIN not in ('password', 'tailscale'):
    raise SystemExit(f'HUB_SIGNIN is "password" or "tailscale"; got "{SIGNIN}".')
if TAILSCALE and not PUBLIC_URL:
    raise SystemExit('HUB_SIGNIN=tailscale needs HUB_PUBLIC_URL, the https://...ts.net address that "tailscale serve" gives.')

PUBLIC_HOST = public_host(PUBLIC_URL) if PUBLIC_URL else None


# ------------------------------------------------------- what the hub keeps

STATE.mkdir(parents=True, exist_ok=True)
STATE.chmod(0o700)  # sessions, tokens and password hashes live here

# Who is on which project: {id: {'manager': name, 'members': [names]}}. One dict and one set,
# shared by everything below and changed in place by accounts.py when someone joins or is removed.
# A hub with demo members starts from the sample projects.json beside this file.
PROJECTS: dict[str, dict] = (
    json.loads(kept.read_text()) if (kept := STATE / 'projects.json').exists()
    else json.loads((HERE / 'projects.json').read_text()) if MEMBERS else {}
)
PEOPLE: set[str] = set(MEMBERS)
# Names nobody may take: the hub's own.
RESERVED = {
    'pm', 'hub', 'admin', 'everyone', 'shelves', 'setup-link', 'agents', 'live_saved', 'live_held', 'live_history',
    'pm_reports', 'board', 'accounts', 'sessions', 'tokens', 'invites', 'projects', 'main', 'main-agent',
}
accounts = Accounts(STATE, PROJECTS, PEOPLE, reserved=RESERVED)
manager = Projects(PROJECTS)
live = Live(manager, PEOPLE, STATE)  # questions to people's information agents (live.py)
# The main agent of each project (main_agent.py). HUB_MODEL_URL is a stand-in for the provider in tests.
(STATE / 'main').mkdir(parents=True, exist_ok=True)
main_agent = MainAgent(
    live, manager, STATE / 'main', Vault(STATE / 'main', master_key(STATE)), Ledger(STATE / 'main'),
    Anthropic(os.environ.get('HUB_MODEL_URL') or PROVIDER),
)
work = Work(live, Board(STATE), main_agent)  # who has started what, and who has the better start (work.py)
leads = Leads(accounts, main_agent, URL, tailscale=TAILSCALE)  # what a lead does, on the page and over MCP (leads.py)


# ------------------------------------------------------- authentication


# No sign-in needed here: the pages hold no data; an agent getting its key has a one-time code or
# an invite, and one that has its key shows it to the call itself; signing in and joining carry a
# password or an invite code, which those endpoints check themselves; signing out needs nothing.
PUBLIC_PATHS = (
    '/', '/dashboard', '/signin', '/join', '/install', '/agent/mac', '/api/agent/claim', '/api/agent/join',
    '/api/agent/brief', '/api/agent/check', '/api/agent/ask',
    '/api/agent/news', '/api/agent/work',
    '/api/signin', '/api/signout', '/api/invites/look', '/api/join',
)
# The session cookie. "__Host-" makes a browser keep it only if it came over HTTPS, for this
# exact host and every path. On a developer's own machine the hub is plain HTTP, so no prefix.
COOKIE = '__Host-hub' if PUBLIC_URL else 'hub_session'
SESSION_SECONDS = int(SESSION_TTL_S)  # as long as accounts.py keeps a session
# Everything under here is for the program on someone's machine, which proves itself its own way.
# Neither a cookie nor Tailscale's word signs anyone in there: a wrong code must not make an account.
AGENT_CALLS = '/api/agent/'
# These two turn away any request with an Origin at all, a stricter rule than the one in Auth.
CODE_CALLS = ('/api/agent/claim', '/api/agent/join')
UNSAFE = ('POST', 'PUT', 'PATCH', 'DELETE')


def bearer(header: str) -> str:
    """The token in "Authorization: Bearer <token>"; nothing for any other form."""
    scheme, _, token = header.strip().partition(' ')
    return token.strip() if scheme.lower() == 'bearer' else ''


def member_for(token: str) -> str | None:
    """Whose demo token this is. It is compared with every member's, each in constant time,
    rather than looked up, so the time taken says nothing about how close a guess was."""
    matches = [name for name, theirs in MEMBERS.items() if same_secret(token, theirs)]
    return matches[0] if matches and token else None  # no token is nobody, even if members.json has a blank one


def host_name(header: str) -> str:
    """The name in a Host header, without the port; nothing if it is not a name and a port
    ("[::1].evil.example" is neither ::1 nor anything else)."""
    if header.startswith('['):
        name, _, rest = header[1:].partition(']')
        return name if re.fullmatch(r'(:\d{1,5})?', rest) else ''
    name, _, port = header.partition(':')
    return name if re.fullmatch(r'\d{0,5}', port) else ''


def header_of(scope, name: bytes) -> str:
    """One header's value. Sent on several lines, the lines are joined with ", " as HTTP reads
    them, so a repeated Origin, Host or Authorization matches nothing instead of the last
    line quietly winning."""
    # latin-1 reads any bytes: a header that is not UTF-8 must be a refusal, not a crash.
    return ', '.join(value.decode('latin-1') for key, value in scope['headers'] if key == name)


def not_from_here(scope) -> bool:
    """True if demo tokens are in use and this connection is not this machine talking to
    itself. Two checks, because the start-up check alone can be walked around: the address
    the connection arrived on (the hub may have been started some other way, on every
    address), and the Host it asked for (a web page elsewhere can point its own name at
    127.0.0.1 and have a browser on this machine call the hub with the public tokens)."""
    if not demo_members(MEMBERS):
        return False
    server = scope.get('server')
    return not (server and is_loopback(str(server[0])) and is_loopback(host_name(header_of(scope, b'host'))))


def asked_by_name(scope) -> bool:
    """True if the request asks for this hub by one of its own names: the public one, or this
    machine's. Any other name means a web page somewhere pointed a name of its own at this
    address so that a browser would treat the hub as part of that page's site."""
    host = header_of(scope, b'host').lower()
    return is_loopback(host_name(host)) or (PUBLIC_HOST is not None and host == PUBLIC_HOST)


def own_origin(scope, origin: str) -> bool:
    """True if a browser's Origin header names this hub's own pages."""
    if PUBLIC_URL and origin.lower() == PUBLIC_URL.lower():
        return True
    host = header_of(scope, b'host')
    return is_loopback(host_name(host)) and origin == f'http://{host}'


def caller_address(scope) -> str:
    """The address a request came from, for the limits that count by address. Behind the proxy
    every connection arrives from this machine, so there (and only there) the proxy's word is
    taken: the last X-Forwarded-For entry, which it writes itself. Nowhere else is a header
    believed. An IPv6 address counts as its /64, the smallest block one customer is given."""
    client = scope.get('client')
    address = str(client[0]) if client else 'unknown'
    if PUBLIC_URL and is_loopback(address):
        address = header_of(scope, b'x-forwarded-for').split(',')[-1].strip() or address
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return 'unknown'
    parsed = getattr(parsed, 'ipv4_mapped', None) or parsed  # ::ffff:1.2.3.4 is 1.2.3.4
    return str(ipaddress.ip_network(f'{parsed}/64', strict=False).network_address) if parsed.version == 6 else str(parsed)


def session_cookie(scope) -> str:
    """The value of our cookie. A browser may send its cookies on several header lines."""
    for line in (value for key, value in scope['headers'] if key == b'cookie'):
        for part in line.decode('latin-1').split(';'):
            name, _, value = part.strip().partition('=')
            if name == COOKIE:
                return value
    return ''


def cookie_line(value: str, seconds_left: int = SESSION_SECONDS) -> str:
    """Set-Cookie for the session: not readable by scripts, never sent from another site."""
    return f'{COOKIE}={value}; Path=/; Max-Age={seconds_left}; HttpOnly; SameSite=Strict' + ('; Secure' if PUBLIC_URL else '')


class Caller:
    """Who a request is from and how they proved it: 'token' (a bearer token), 'cookie' (a
    browser session, whose value is kept so it can be ended), 'tailscale', or '' for nobody.

    `by_browser` is the middle two: a browser adds them by itself to whatever page makes it call,
    so those calls must show they come from the hub's own pages. They may do what a token may not.

    `manage`: a token whose owner lets it start projects and invite people over MCP. A demo token may
    too: it works on this machine only."""

    def __init__(self, name: str | None = None, how: str = '', session: str = '', manage: bool = False) -> None:
        self.name, self.how, self.session, self.manage = name, how, session, manage
        self.by_browser = how in ('cookie', 'tailscale')


def shown_name(scope) -> str:
    """The name Tailscale has for the person, which it may send in the encoding mail headers use."""
    raw = header_of(scope, b'tailscale-user-name')[:400]
    try:
        return str(make_header(decode_header(raw)))
    except (ValueError, LookupError, HeaderParseError):
        return ''


def tailscale_login(scope) -> str:
    """The login of the device's owner, or '' if Tailscale named nobody."""
    login = header_of(scope, b'tailscale-user-login').strip()
    # One login and nothing else: a header sent twice is joined with a comma, and matches nothing.
    return login if re.fullmatch(r'[^\s,]{1,200}', login) else ''


def who_calls(scope) -> Caller:
    """A bearer token if one is sent (and then nothing else is tried), else the session cookie.
    The cookie counts only on /api/...: the door made for tools (/mcp)
    takes a token, so a web page cannot drive it through someone's browser."""
    if scope['path'].startswith(AGENT_CALLS):
        return Caller()
    header = header_of(scope, b'authorization')
    if header:
        token = bearer(header)
        if info := accounts.token_info(token):
            return Caller(info['name'], 'token', manage=info['manage'])
        name = member_for(token)
        return Caller(name, 'token', manage=True) if name else Caller()
    if TAILSCALE:
        login = tailscale_login(scope)
        if not scope['path'].startswith('/api/') or not login:
            return Caller()
        return Caller(accounts.by_login(login, shown_name(scope)), 'tailscale')
    value = session_cookie(scope)
    name = accounts.session(value) if value and scope['path'].startswith('/api/') else None
    return Caller(name, 'cookie', value) if name else Caller()


def refusal(status: int, error: str, **headers: str) -> JSONResponse:
    return JSONResponse({'error': error}, status_code=status, headers=headers)


class Auth:
    """Settles who is calling before any route runs. The pages stay public."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope['type'] == 'lifespan':  # start-up and shut-down carry no path and no caller
            return await self.app(scope, receive, send)
        if not_from_here(scope):
            if scope['type'] != 'http':
                return await send({'type': 'websocket.close', 'code': 1008})  # before accepting: a 403
            response = refusal(403, 'this hub is running with demo tokens and answers on its own machine only')
            return await response(scope, receive, send)
        if not asked_by_name(scope):
            if scope['type'] != 'http':
                return await send({'type': 'websocket.close', 'code': 1008})
            return await refusal(421, 'this hub does not answer to that name')(scope, receive, send)
        # Anything that is not plain HTTP passes: the one WebSocket route (/agent/ws)
        # carries an agent key, not a member's sign-in, and checks it itself.
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        path, method = scope['path'], scope['method']
        caller = who_calls(scope)
        # A call that changes something, on the doors a browser uses. A browser states the page
        # a call comes from (Origin) on every one of these, and another site's page cannot
        # forge it. With a cookie the Origin must be there and be ours; without one, a foreign
        # Origin is still turned away, so no other site can sign a browser in or out either.
        if path.startswith('/api/') and method in UNSAFE and path not in CODE_CALLS:
            origin = header_of(scope, b'origin')
            if (origin and not own_origin(scope, origin)) or (caller.by_browser and not origin):
                return await refusal(403, "this call must come from the hub's own pages")(scope, receive, send)
            sends_json = header_of(scope, b'content-type').split(';')[0].strip().lower() == 'application/json'
            if caller.by_browser and method != 'DELETE' and not sends_json:
                return await refusal(415, 'send the body as JSON')(scope, receive, send)
        public = path in PUBLIC_PATHS
        if caller.name is None and not public:
            response = refusal(401, 'not signed in', **{'WWW-Authenticate': 'Bearer'})
            return await response(scope, receive, send)
        scope['hub'] = caller
        if caller.name is not None:
            scope['user'] = SimpleUser(caller.name)
            scope['auth'] = AuthCredentials(['authenticated'])
        return await self.app(scope, receive, send)


# Sent on every HTTP response, whoever made it: a route, the MCP SDK, the 401
# above, or a crash. Nothing here should be cached, framed, guessed at or given a referrer.
SECURITY_HEADERS = {
    b'x-content-type-options': b'nosniff',
    b'referrer-policy': b'no-referrer',
    b'x-frame-options': b'DENY',
    b'cache-control': b'no-store',
    b'cross-origin-opener-policy': b'same-origin',
    b'cross-origin-resource-policy': b'same-origin',
}
if PUBLIC_URL:
    # Once a browser has seen the hub over HTTPS it must never try it any other way.
    SECURITY_HEADERS[b'strict-transport-security'] = b'max-age=31536000'


class SecurityHeaders:
    """Wraps the whole app, so that no response can leave without these."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)

        async def send_with_headers(message) -> None:
            if message['type'] == 'http.response.start':
                # Replace, not add: two Cache-Control lines would leave the choice to the browser.
                theirs = [(k, v) for k, v in message.get('headers', []) if k.lower() not in SECURITY_HEADERS]
                message = {**message, 'headers': [*theirs, *SECURITY_HEADERS.items()]}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def too_large() -> JSONResponse:
    return JSONResponse({'error': 'the request is too large'}, status_code=413)


class BodyLimit:
    """Turns away a request whose body is over the ceiling, before the body is
    read: by the length the caller declared, and, for a body that declares none or more than
    it declared, by counting as it arrives. The count stops what is handed on at the ceiling
    and answers 413 in place of whatever the route makes of the cut-off rest, because the
    MCP route is not ours and catches every error raised under it."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        limit = MAX_BODY_BYTES
        declared = dict(scope['headers']).get(b'content-length', b'0')
        if not declared.isdigit() or int(declared) > limit:
            return await too_large()(scope, receive, send)
        seen, over, started = 0, False, False

        async def counted() -> dict:
            nonlocal seen, over
            message = await receive()
            if message['type'] == 'http.request':
                seen += len(message.get('body', b''))
                if seen > limit:
                    over = True
                    return {'type': 'http.request', 'body': b'', 'more_body': False}
            return message

        async def unless_over(message) -> None:
            nonlocal started
            if over and not started:
                if message['type'] == 'http.response.start':
                    await too_large()(scope, receive, send)
                return  # the rest of the route's own reply is dropped
            started = True
            await send(message)

        await self.app(scope, counted, unless_over)


def page_policy(nonce: str) -> str:
    """The Content-Security-Policy for the dashboard page. Scripts run and styles apply only if
    their tag carries this response's nonce, so text that reaches the page from a teammate's
    machine can become neither, and the page may talk only to this hub. The page has no
    images and no style="..." attributes, so nothing allows those; the fonts are IBM Plex
    from Google Fonts."""
    return '; '.join([
        "default-src 'none'",
        f"script-src 'nonce-{nonce}'",
        f"style-src 'nonce-{nonce}' https://fonts.googleapis.com",
        'font-src https://fonts.gstatic.com',
        "connect-src 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ])


def too_many(body: dict) -> JSONResponse:
    """HTTP 429, with the wait in the body and in the header browsers and clients know."""
    return JSONResponse(body, status_code=429, headers={'Retry-After': str(body['retry_after'])})


# ---------------------------------------------------------- the pages


def js_text(value: str) -> str:
    """Text as a JavaScript string that cannot end the script tag it sits in."""
    return json.dumps(value).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


def page(name: str):
    """One of the hub's pages (hub/<name>.html). A page holds no data, so it is public; what it
    shows comes from /api/..., which needs the session cookie."""

    async def serve(request: Request) -> HTMLResponse:
        nonce = secrets.token_urlsafe(18)  # new for every response: a nonce seen once is worth nothing later
        # Every script and style tag in the page gets the nonce, as do the two below. Nothing else
        # can run or restyle the page.
        body = re.sub(r'(?i)<(script|style)\b', rf'<\1 nonce="{nonce}"', (HERE / f'{name}.html').read_text())
        settings = (
            f'window.HUB_LIVE = true; window.HUB_DEMO = {"true" if MEMBERS else "false"}; '
            f'window.HUB_TAILSCALE = {"true" if TAILSCALE else "false"}; window.HUB_URL = {js_text(URL)}'
        )
        return HTMLResponse(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'
            f'<style nonce="{nonce}">body{{margin:0}}[hidden]{{display:none!important}}</style>'
            f'<script nonce="{nonce}">{settings}</script></head><body>' + body + '</body></html>',
            headers={'Content-Security-Policy': page_policy(nonce)},
        )

    return serve


# What a person pastes to connect a folder: a script, and the program it fetches. Both are the same
# for everyone and hold nothing private; the one-time code the person adds is what lets them in.
AGENT_FOR_MAC = HERE / 'dist' / 'pingless-mac'  # made by agent/build-mac.sh


async def install_script(request: Request) -> Response:
    if not AGENT_FOR_MAC.exists():
        return PlainTextResponse("echo 'This hub has no agent to hand out yet (agent/build-mac.sh makes it).' >&2; exit 1\n")
    digest = hashlib.sha256(await asyncio.to_thread(AGENT_FOR_MAC.read_bytes)).hexdigest()
    return PlainTextResponse((HERE / 'install.sh').read_text().replace('@HUB@', URL).replace('@SHA@', digest))


async def agent_program(request: Request) -> Response:
    if not AGENT_FOR_MAC.exists():
        return refusal(404, 'This hub has no agent to hand out yet.')
    return FileResponse(AGENT_FOR_MAC, media_type='application/octet-stream')


async def front_door(request: Request) -> RedirectResponse:
    return RedirectResponse('/dashboard', status_code=307)


# ------------------------------------------- signing in, joining, my account

# Sign-in, looking at an invite and joining are open to anyone who can reach the hub, so each
# is counted by the address it came from before anything is read.
KNOCKS = Budget(30, 60)
# Wrong invite codes from one address. Counted after the code was looked at, so a right code
# is never held up; what a guesser faces is the code itself (192 random bits, one use).
WRONG_CODES = Budget(10, 600)
# Checking or setting a password costs a good fraction of a second of processor on purpose.
# No more than two run at once, off the loop that serves everyone else, and this is the most
# of that work the hub does in a minute for each kind of caller, counted only when the work
# really runs:
#   'signin'  a sign-in from an address that person has not signed in from before (anyone can
#             cause these, so anyone can use this allowance up, but only this one);
#   'known'   a sign-in from an address the person has signed in from before;
#   'join'    someone holding a valid invite;  'change'  someone signed in, changing a password.
PASSWORD_WORK = Budget(60, 60)
hash_gate = asyncio.Semaphore(2)
# Sign-ins waiting their turn (see SIGNIN_LOCKS). Past this many the next is told to come back.
MAX_WAITING = 40
waiting = {'signin': 0}
# Tries at one name's password go one after another: each is counted before the next is
# looked at, so a burst sent at the same moment gets no more guesses than the limit allows.
# A fixed set of locks shared out by name, so that made-up names cannot make it grow.
SIGNIN_LOCKS = [asyncio.Lock() for _ in range(64)]
MAX_SECRET_CHARS = 200  # the longest password or code read at all
SETUP_LINK = STATE / 'setup-link.txt'

NOT_A_CODE = {'error': 'That link is not valid, was already used, or has run out. Ask for a new one.'}
NAME_RULE = 'A name is 2 to 32 characters: lower-case letters, digits, "_", "." or "-", starting with a letter or digit.'
BUSY = 'The hub is busy. Try again in a moment.'


def knock(budget: Budget, key: str) -> int:
    """Count one event. 0 if it fits, otherwise the seconds to wait (and it is not counted)."""
    if wait := budget.wait(key):
        return seconds(wait)
    budget.spend(key)
    return 0


def wait_reply(wait: int, error: str = 'Too many tries. Wait and try again.') -> JSONResponse:
    return too_many({'error': error, 'retry_after': wait})


def one_at_a_time(name: str) -> asyncio.Lock:
    return SIGNIN_LOCKS[hash(name) % len(SIGNIN_LOCKS)]


def name_in_use(name: str) -> bool:
    """Someone on the hub, or a name any project still lists. A newcomer who took a listed
    name would step into that place on the project, the manager's included."""
    return name in PEOPLE or any(name == info['manager'] or name in info['members'] for info in PROJECTS.values())


async def slowly(work, *args):
    async with hash_gate:
        return await asyncio.to_thread(work, *args)


def caller(request: Request) -> Caller:
    return request.scope['hub']


def with_session(response: JSONResponse, value: str) -> JSONResponse:
    response.headers.append('set-cookie', cookie_line(value))
    return response


def page_only(request: Request) -> JSONResponse | None:
    """The calls that change an account or a project's people take the browser session and not a
    token: a token that leaked from a tool's settings must not be able to make more tokens,
    change the password, or change who is on a project."""
    if not caller(request).by_browser:
        return refusal(403, 'Do this on the hub\'s web page' + ('.' if TAILSCALE else ', signed in with your password.'))
    return None


def said_no(no: Refused) -> JSONResponse:
    return too_many({'error': no.error, 'retry_after': 3600}) if no.status == 429 else refusal(no.status, no.error)


def short_text(value, limit: int = MAX_SECRET_CHARS) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= limit else None


NO_PASSWORDS = 'This hub knows you from Tailscale. There is no password and nothing to sign in to.'


async def no_passwords(request: Request) -> JSONResponse:
    return refusal(400, NO_PASSWORDS)


async def signin(request: Request) -> JSONResponse:
    address = caller_address(request.scope)
    if wait := knock(KNOCKS, address):
        return wait_reply(wait)
    body = await json_body(request)
    if MEMBERS and isinstance(body.get('token'), str):
        # A demo member has a token and no password. This machine only (see not_from_here).
        name = member_for(body['token'].strip())
        value = accounts.start_session(name) if name else None
        if value is None:
            return refusal(401, 'That is not a demo token of this hub.')
        return with_session(JSONResponse({'name': name}), value)
    # One reply for a name that does not exist, a wrong password and anything malformed.
    wrong = refusal(401, 'That name and password do not match.')
    name, password = short_text(body.get('name'), 64), short_text(body.get('password'))
    if name is None or password is None:
        return wrong
    name = name.strip().lower()
    if waiting['signin'] >= MAX_WAITING:
        return wait_reply(2, BUSY)
    waiting['signin'] += 1
    try:
        async with one_at_a_time(name):
            begin = accounts.signin_begin(name, address)
            if 'wait' in begin:  # refused before any password work: costs the hub nothing
                return wait_reply(seconds(begin['wait']), 'Too many wrong tries. Wait and try again.')
            if wait := knock(PASSWORD_WORK, 'known' if begin['known'] else 'signin'):
                return wait_reply(wait, BUSY)
            ok = await slowly(verify_password, begin['stored'], password)
            value = accounts.signin_end(name, address, ok)
    finally:
        waiting['signin'] -= 1
    return wrong if value is None else with_session(JSONResponse({'name': name}), value)


async def signout(request: Request) -> JSONResponse:
    who = caller(request)
    if who.how == 'cookie':
        accounts.end_session(who.session)
    response = JSONResponse({'ok': True})
    response.headers.append('set-cookie', cookie_line('', 0))
    return response


async def my_account(request: Request) -> JSONResponse:
    name = request.user.username
    return JSONResponse({
        'name': name,
        'demo': name in MEMBERS,
        'hub': URL,
        'projects': [
            {'id': project, 'role': 'manager' if info['manager'] == name else 'member',
             'manager': info['manager'], 'members': list(info['members'])}
            for project, info in PROJECTS.items() if name == info['manager'] or name in info['members']
        ],
    })


def wrong_code(address: str) -> JSONResponse:
    if wait := knock(WRONG_CODES, address):
        return wait_reply(wait)
    return JSONResponse(NOT_A_CODE, status_code=404)


async def invite_look(request: Request) -> JSONResponse:
    """What an invite is for, so the join page can say it before asking for a name."""
    address = caller_address(request.scope)
    if wait := knock(KNOCKS, address):
        return wait_reply(wait)
    code = short_text((await json_body(request)).get('code'))
    found = accounts.look(code) if code else None
    if not found:
        return wrong_code(address)
    # Who it is for is the lead's own note, so it is not shown to whoever holds the code.
    return JSONResponse({k: v for k, v in found.items() if k != 'for'})


async def join(request: Request) -> JSONResponse:
    """Use an invite: make an account (code, name, password), or, signed in, join one more
    project (the code alone)."""
    address = caller_address(request.scope)
    if wait := knock(KNOCKS, address):
        return wait_reply(wait)
    body, who = await json_body(request), caller(request)
    code = short_text(body.get('code'))
    if code is None:
        return wrong_code(address)
    if TAILSCALE and ('name' in body or 'password' in body):
        return refusal(400, NO_PASSWORDS)
    if 'name' not in body and 'password' not in body:
        if not who.by_browser:
            return refusal(401, 'Sign in first.')
        result = accounts.accept(code, who.name)
        return JSONResponse({'name': who.name, 'project': result['project']}) if result['ok'] else wrong_code(address)
    found = accounts.look(code)
    if found is None:
        return wrong_code(address)
    name = body['name'].strip().lower() if isinstance(body.get('name'), str) else ''
    if not PERSON.fullmatch(name):
        return JSONResponse({'error': NAME_RULE, 'field': 'name'}, status_code=400)
    if name in RESERVED:  # before any password work, like every other refusal here
        return JSONResponse({'error': 'That name cannot be used. Pick another.', 'field': 'name'}, status_code=400)
    password = body.get('password')
    if problem := password_problem(password, name):
        return JSONResponse({'error': problem, 'field': 'password'}, status_code=400)
    taken = JSONResponse({'error': 'That name is taken. Pick another.', 'field': 'name'}, status_code=409)
    if name_in_use(name):
        return taken
    if wait := knock(PASSWORD_WORK, 'join'):
        return wait_reply(wait, BUSY)
    result = accounts.join(code, name, await slowly(hash_password, password))
    if not result['ok']:
        return {
            'code': wrong_code(address), 'taken': taken,
        }.get(result['error'], JSONResponse({'error': 'That name cannot be used. Pick another.', 'field': 'name'}, status_code=400))
    if found['kind'] == 'setup':
        SETUP_LINK.unlink(missing_ok=True)  # the first account exists: the setup link is spent
    accounts.remember_address(name, address)  # where they joined from is the first address they are known at
    return with_session(JSONResponse({'name': name, 'project': result['project']}), accounts.start_session(name))


async def project_new(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    body = await json_body(request)
    try:
        return JSONResponse(leads.create(request.user.username, body.get('id'), body.get('goal') or '', body.get('not_doing') or ''))
    except Refused as no:
        return said_no(no)


async def invite_new(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    body = await json_body(request)
    try:
        made = leads.invite(request.user.username, body.get('project'), body.get('for'))
    except Refused as no:
        return said_no(no)
    return JSONResponse({k: made[k] for k in ('link', 'message', 'first', 'id', 'for', 'expires_in')})


async def invites_open(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    waiting_for = accounts.open_invites(request.user.username, request.query_params.get('project'))
    return refusal(404, 'You do not lead a project with that name.') if waiting_for is None else JSONResponse(waiting_for)


async def invite_cancel(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    gone = accounts.cancel_invite(request.user.username, request.path_params['project'], request.path_params['id'])
    return JSONResponse({'ok': True}) if gone else refusal(404, 'No such open invite on a project you lead.')


async def member_remove(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    project, name = request.path_params['project'], request.path_params['name']
    if not accounts.remove_member(request.user.username, project, name):
        return refusal(404, 'No such member on a project you lead.')
    live.forget_agent(name, project)  # their agent's key for this project stops working now
    work.board.forget(name, project)
    return JSONResponse({'ok': True})


async def tokens_list(request: Request) -> JSONResponse:
    return page_only(request) or JSONResponse(accounts.tokens(request.user.username))


async def token_new(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    body = await json_body(request)
    label = body.get('label')
    made = accounts.new_token(request.user.username, label if isinstance(label, str) else '', manage=body.get('manage') is True)
    return JSONResponse(made) if made else refusal(409, 'You have 10 tokens already. Remove one first.')


async def token_drop(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    dropped = accounts.drop_token(request.user.username, request.path_params['id'])
    return JSONResponse({'ok': True}) if dropped else refusal(404, 'No such token.')


async def password_change(request: Request) -> JSONResponse:
    if refused := page_only(request):
        return refused
    me, address = request.user.username, caller_address(request.scope)
    if not accounts.has(me):
        return refusal(400, 'A demo member has a token, not a password.')
    body = await json_body(request)
    old, new = short_text(body.get('old')), body.get('new')
    if problem := password_problem(new, me):
        return refusal(400, problem)
    # The whole change holds this name's turn: a sign-in with the old password cannot land
    # between the check and the change and keep a session the change was meant to end.
    async with one_at_a_time(me):
        # Trusted: the caller holds my session, so strangers' wrong guesses at my name do not count here.
        begin = accounts.signin_begin(me, address, trusted=True)
        if 'wait' in begin:
            return wait_reply(seconds(begin['wait']), 'Too many wrong tries. Wait and try again.')
        if wait := knock(PASSWORD_WORK, 'change'):
            return wait_reply(wait, BUSY)
        if old is None or not await slowly(verify_password, begin['stored'], old):
            accounts.signin_end(me, address, False)  # a wrong current password counts like a wrong sign-in
            return refusal(401, 'The current password is not right.')
        # Every other browser of mine is signed out; this one stays.
        accounts.set_password(me, await slowly(hash_password, new), keep=caller(request).session)
    return JSONResponse({'ok': True})


# ---------------------------- live questions to information agents (live.py)

# One reply whether the project does not exist or I am not on it.
NOT_ON_PROJECT = {'error': 'you are not on a project with that name'}


async def json_body(request: Request) -> dict:
    """The body as a JSON object; anything else counts as an empty one."""
    try:
        body = await request.json()
    except (ValueError, RecursionError):  # not JSON, not UTF-8, or nested past what Python will read
        return {}
    return body if isinstance(body, dict) else {}


def text_fields(body: dict, *names: str) -> list[str] | None:
    """The named fields, if every one is non-empty text."""
    values = [body.get(name) for name in names]
    return values if all(isinstance(v, str) and v.strip() for v in values) else None


async def connect_code(request: Request) -> JSONResponse:
    """A one-time code for my own agent on one of my projects. I read it out to the agent.

    From the web page only (demo members aside, who have nothing but a token): the agent key a
    code turns into does not run out, so a personal token that leaked must not be able to make one."""
    if request.user.username not in MEMBERS and (refused := page_only(request)):
        return refused
    code = live.new_code(request.user.username, (await json_body(request)).get('project'))
    if code is None:
        return JSONResponse(NOT_ON_PROJECT, status_code=404)
    return JSONResponse({'code': code, 'expires_in': int(live.code_ttl_s)})


def sent_as_json(request: Request) -> bool:
    return request.headers.get('content-type', '').split(';')[0].strip().lower() == 'application/json'


async def agent_claim(request: Request) -> JSONResponse:
    """Public: the code is the credential. The key in the reply is shown this once; the hub keeps only its hash."""
    # Unknown, used and expired look the same from outside, and so does everything that is not a try at all.
    not_valid = JSONResponse({'error': 'that code is not valid'}, status_code=404)
    # An agent sends JSON and no Origin. A page in a browser puts an Origin on every POST it makes
    # to another site, and can send JSON there only with leave this hub never gives. So neither
    # of these is an agent: turned away before anything is read, looked up or counted.
    if 'origin' in request.headers or not sent_as_json(request):
        return not_valid
    code = code_shaped((await json_body(request)).get('code'))
    if code is None:
        return not_valid  # could not be a code, so it is no guess at one: not counted either
    claimed = live.claim(code)
    if claimed is not None:
        return JSONResponse(claimed)  # a right code is never held up by wrong ones (see live.wrong_claim)
    # A wrong code is counted by the address the connection came from, never by a header the caller wrote.
    if wait := live.wrong_claim(caller_address(request.scope)):
        return too_many({'error': 'too many attempts; try again later', 'retry_after': wait})
    return not_valid


def name_from(label: str) -> str:
    """A name on the hub from the lead's note of who an invite is for ("Ben Tan" is ben), or ''."""
    word = (label.split() or [''])[0].partition('@')[0]
    name = re.sub(r'[^a-z0-9_.-]', '', unicodedata.normalize('NFKD', word).lower()).strip('_.-')
    return name if PERSON.fullmatch(name) else ''


# Someone with an account signs in to use a code, or shows an agent key. A name alone does not prove that it is them.
TAKEN_HERE = (
    f'Someone with that name is on this hub already. If it is you and you have a password, open {URL}/join#THE_CODE in your '
    'browser instead, with your code in it. Without a password you need another name here.'
)


async def agent_join(request: Request) -> JSONResponse:
    """Public: an invite is the credential. In one step, the person who was sent it is on the project and
    the program they ran has its key, which is shown this once. A program that is connected already sends
    the key it has, and then it is that key's owner who joins."""
    # Unknown, used and expired look the same, here too.
    not_valid = JSONResponse({'error': 'that code is not valid'}, status_code=404)
    if 'origin' in request.headers or not sent_as_json(request):  # a web page, not an agent (see agent_claim)
        return not_valid
    address = caller_address(request.scope)
    if wait := knock(KNOCKS, address):
        return wait_reply(wait)
    login = tailscale_login(request.scope) if TAILSCALE else ''
    if TAILSCALE and not login:
        return refusal(401, 'The hub cannot tell whose device this is. Turn Tailscale on, signed in as yourself, and try again.')
    body = await json_body(request)
    code = short_text(body.get('code'))
    if code is None:
        return not_valid
    # Looked at first: a wrong code must neither make an account nor learn which names are taken.
    found = accounts.look(code)
    if found is None or found['kind'] != 'project':  # the setup link is for the hub's first person, on the page
        wait = knock(WRONG_CODES, address)
        return wait_reply(wait) if wait else not_valid
    if TAILSCALE:
        joined = accounts.accept(code, accounts.by_login(login, shown_name(request.scope)))
    elif known := live.agent_of(bearer(request.headers.get('authorization', ''))):
        joined = accounts.accept(code, known[0])
    else:
        joined = accounts.arrive(code, given_name(body.get('name'), found.get('for', '')))
    if not joined['ok']:  # the code is as good as it was
        if joined['error'] == 'taken':
            return JSONResponse({'error': TAKEN_HERE, 'field': 'name'}, status_code=409)
        if joined['error'] == 'name':
            asked = '' if 'name' in body else 'Say what your teammates should call you. '
            return JSONResponse({'error': asked + NAME_RULE, 'field': 'name'}, status_code=400)
        return not_valid
    if accounts.setup_code is None:
        SETUP_LINK.unlink(missing_ok=True)  # someone has an account now, so it opens nothing
    return JSONResponse(live.new_key(joined['name'], joined['project']))


def given_name(typed, meant_for: str) -> str:
    """What a newcomer asked to be called or, if they said nothing, what the lead called them."""
    if typed is None:
        return name_from(meant_for)
    return typed.strip().lower() if isinstance(typed, str) else ''


def agent_call(work, takes: str = ''):
    """A call the program makes with its agent key: `work(member, project, body)` returns the reply. Who
    and which project come from the key, never from the body. `takes` is the body it needs, if any."""

    async def answer(request: Request) -> JSONResponse:
        agent = live.agent_of(bearer(request.headers.get('authorization', '')))
        if agent is None:
            return refusal(401, 'that key is not valid')
        if 'origin' in request.headers or (takes and not sent_as_json(request)):  # a web page, not an agent (see agent_claim)
            return refusal(400, f'send {takes} as JSON' if takes else 'this call is not for a web page')
        try:
            reply = await work(*agent, await json_body(request) if takes else {})
        except Refused as no:
            return said_no(no)
        return reply if isinstance(reply, JSONResponse) else JSONResponse(reply)

    return answer


class Commands(Say):
    """The same things as commands of the program on the person's machine, which puts its own path in."""

    def done(self, note: str) -> str:
        return f'run: {{pingless}} done {note} "what was learned", or {{pingless}} drop {note} "why" if it is given up (the sentence can be left out)'

    def offer(self, note: str, to: str) -> str:
        return f'run: {{pingless}} offer {note} {to}'

    def ask(self) -> str:
        return 'run: {pingless} ask "one plain question"'

    def answer(self, offer: str) -> str:
        return f'run: {{pingless}} take {offer}, or {{pingless}} decline {offer}'


SAY = Commands()
DEED = '{"do": "done", "id": "..."}'
WHAT, QUESTION = '{"what": "..."}', '{"question": "..."} or {"id": "..."}'
AGENT_ASK_WAIT_S = 25  # shorter than any proxy's patience; the program then sends the id to go on waiting


async def agent_brief(member: str, project: str, body: dict) -> dict:
    """For the start of a session: what the lead wrote, and what this person has not heard yet."""
    brief, news = render_brief(leads.brief(member, project)), render_news(work.news(member, project, again=True), SAY)
    return {'project': project, 'text': '\n'.join([*brief, *([''] if brief and news else []), *news])}


async def agent_check(member: str, project: str, body: dict) -> dict | JSONResponse:
    """The automatic check: a coding agent describes what it is about to start, and the owner's
    information agent brings it here."""
    fields = text_fields(body, 'what')
    if fields is None:
        raise Refused(400, f'send {WHAT} as JSON')
    found = await work.check(member, project, fields[0], hold=False)
    if found.get('status') == 'slow_down':
        return too_many({'error': 'too many checks; try again later', 'retry_after': found['retry_after']})
    if 'status' in found:
        raise Refused(400, 'that is not something to check')
    answers = [answer_from(r) for r in found['results']]
    return {'text': '\n'.join(render_check(project, answers, leads.brief(member, project), found.get('shared'), SAY))}


async def agent_work(member: str, project: str, body: dict) -> dict:
    """Close a note on the shared list, leave the work to someone, or answer an offer."""
    return {'text': work.act(member, project, *(body.get(k) or '' for k in ('do', 'id', 'to', 'learned')))}


async def agent_news(member: str, project: str, body: dict) -> dict:
    """What this person has not heard yet, for the middle of a session."""
    return {'text': '\n'.join(render_news(work.news(member, project), SAY, brief=leads.brief(member, project)))}


async def agent_ask(member: str, project: str, body: dict) -> dict:
    """One question to the main agent, as this person, under the same limits as over MCP. An answer that
    is not ready in time is asked for again by its id."""
    if text_fields(body, 'question'):
        turn = await main_agent.ask(member, project, body['question'], AGENT_ASK_WAIT_S)
    elif text_fields(body, 'id'):
        if main_agent.turn(member, body['id'])['project'] != project:  # mine, but this key is for one project
            raise Refused(404, 'no such question')
        turn = await main_agent.wait(member, body['id'], AGENT_ASK_WAIT_S)
    else:
        raise Refused(400, f'send {QUESTION} as JSON')
    answer = main_answer_from(turn)
    return {'done': answer.done, 'id': answer.id, 'text': '\n'.join(render_main(answer)) if answer.done else ''}


async def agent_line(websocket: WebSocket) -> None:
    agent = live.agent_of(bearer(websocket.headers.get('authorization', '')))
    if agent is None:
        # Closing before accepting makes the server answer the handshake with HTTP 403,
        # which the agent reads as "key refused" and stops redialling.
        await websocket.close(code=1008)
        return
    await websocket.accept()
    await live.serve(websocket, *agent)


async def live_ask(request: Request) -> JSONResponse:
    fields = text_fields(await json_body(request), 'project', 'to', 'question')
    if fields is None:
        return JSONResponse({'error': 'send project, to and question as text'}, status_code=400)
    # A refusal is an answer like any other (status "refused"), so it is not an HTTP error.
    # Asking too fast is one: 429, with the same body.
    result = await live.ask(request.user.username, *fields)
    return too_many(result) if result['status'] == 'slow_down' else JSONResponse(result)


async def live_check(request: Request) -> JSONResponse:
    fields = text_fields(await json_body(request), 'project', 'question')
    if fields is None:
        return JSONResponse({'error': 'send project and question as text'}, status_code=400)
    result = await live.check(request.user.username, *fields)
    return too_many(result) if result.get('status') == 'slow_down' else JSONResponse(result)


async def live_fetch(request: Request) -> JSONResponse:
    result = live.fetch(request.user.username, request.path_params['id'])
    if result is None:
        # Same reply for "no such question" and "not yours".
        return JSONResponse({'error': 'no such question'}, status_code=404)
    return JSONResponse(result)


async def live_history(request: Request) -> JSONResponse:
    return JSONResponse(live.history_for(request.user.username))


async def live_agents(request: Request) -> JSONResponse:
    listing = live.agents(request.user.username, request.query_params.get('project'))
    if listing is None:
        return JSONResponse(NOT_ON_PROJECT, status_code=404)
    return JSONResponse(listing)


# ------------------------------------------------- the main agent (main_agent.py)


def main_call(work, lead: bool = False):
    """One of the main agent's calls: `work(me, request, body)` returns the reply. Who may do what is
    decided in main_agent.py. A change by the lead takes the browser session, like every other change
    to a project, so a leaked token cannot swap the key or the goal. (Demo members have only a token.)"""

    async def answer(request: Request) -> Response:
        me = request.user.username
        if lead and me not in MEMBERS and (refused := page_only(request)):
            return refused
        body = await json_body(request) if request.method in ('POST', 'PUT') else {}
        try:
            reply = work(me, request, body)
            return JSONResponse(await reply if asyncio.iscoroutine(reply) else reply)
        except Refused as no:
            return said_no(no)

    return answer


def done(_=None) -> dict:
    return {'ok': True}


async def main_key_put(me: str, request: Request, body: dict) -> dict:
    # Each try asks the provider whether a key is good, so tries are few: the hub is no place to test stolen keys.
    if wait := knock(KEY_TRIES, me):
        raise Refused(429, f'Too many tries. Wait {wait} seconds.')
    return done(await main_agent.set_key(me, body.get('project'), body.get('key')))


KEY_TRIES = Budget(5, 600)
MAIN_ROUTES = [
    Route('/api/board', main_call(lambda me, r, b: work.overview(me, r.query_params.get('project')))),
    Route('/api/board/{project}/{id}', main_call(  # as careful as a change by the lead: from the page alone
        lambda me, r, b: done(work.unlearn(me, r.path_params['project'], r.path_params['id'])), lead=True), methods=['DELETE']),
    Route('/api/main', main_call(lambda me, r, b: main_agent.overview(me, r.query_params.get('project')))),
    Route('/api/main/ask', main_call(
        lambda me, r, b: main_agent.start(me, b.get('project'), b.get('question'), b.get('thread'))), methods=['POST']),
    Route('/api/main/turns', main_call(lambda me, r, b: {'turns': main_agent.turns(me, r.query_params.get('project'))})),
    Route('/api/main/turns/{id}', main_call(lambda me, r, b: main_agent.turn(me, r.path_params['id']))),
    Route('/api/main/brief', main_call(
        lambda me, r, b: done(main_agent.set_brief(me, b.get('project'), b.get('goal'), b.get('not_doing'))), lead=True), methods=['PUT']),
    Route('/api/main/decisions', main_call(
        lambda me, r, b: {'id': main_agent.add_decision(me, b.get('project'), b.get('text'))}, lead=True), methods=['POST']),
    Route('/api/main/decisions/{project}/{id}', main_call(
        lambda me, r, b: done(main_agent.drop_decision(me, r.path_params['project'], r.path_params['id'])), lead=True), methods=['DELETE']),
    Route('/api/main/settings', main_call(
        lambda me, r, b: done(main_agent.set_settings(me, b.get('project'), b.get('model'), b.get('cap_usd'))), lead=True), methods=['PUT']),
    Route('/api/main/key', main_call(main_key_put, lead=True), methods=['PUT']),
    Route('/api/main/key/{project}', main_call(
        lambda me, r, b: done(main_agent.drop_key(me, r.path_params['project'])), lead=True), methods=['DELETE']),
]


# ------------------------------------------------------------------ app

# The MCP way in: any coding agent that speaks MCP can check and ask (mcp_door.py).
# Its library answers only to this machine's own names unless told the public one.
door = create_mcp(live, manager.projects_of, main_agent, leads=leads, work=work, transport_security=TransportSecuritySettings(
    allowed_hosts=[PUBLIC_HOST, '127.0.0.1:*', 'localhost:*', '[::1]:*'],
    allowed_origins=[PUBLIC_URL, 'http://127.0.0.1:*', 'http://localhost:*', 'http://[::1]:*'],
) if PUBLIC_URL else None)



@asynccontextmanager
async def lifespan(site: Starlette):
    """Start-up: say once that demo tokens are in use, then run what the MCP door needs."""
    if warning := demo_warning(MEMBERS):
        print(warning, flush=True)
    if TAILSCALE:
        accounts.setup_code = None  # whoever comes over the tailnet is known already; there is nobody to let in
    if accounts.setup_code:
        # Nobody has an account yet. The link that makes the first one goes into a file only
        # this user can read, never into the log.
        SETUP_LINK.touch(mode=0o600)
        SETUP_LINK.chmod(0o600)
        SETUP_LINK.write_text(f'{URL}/join#{accounts.setup_code}\n')
        print(f'no accounts yet: open the link in {SETUP_LINK} to create the first one', flush=True)
    else:
        SETUP_LINK.unlink(missing_ok=True)
    # Made once, here, so the first sign-in for a name that does not exist takes as long as any other.
    await asyncio.to_thread(dummy_hash)
    async with door.lifespan(site):  # the MCP session manager must be running
        yield


app = SecurityHeaders(Starlette(
    routes=[
        Route('/', front_door),
        Route('/dashboard', page('dashboard')),
        Route('/signin', page('not_known' if TAILSCALE else 'signin')),
        Route('/join', page('join')),
        Route('/install', install_script),
        Route('/agent/mac', agent_program),
        Route('/api/signin', no_passwords if TAILSCALE else signin, methods=['POST']),
        Route('/api/signout', no_passwords if TAILSCALE else signout, methods=['POST']),
        Route('/api/me', my_account),
        Route('/api/invites/look', invite_look, methods=['POST']),
        Route('/api/join', join, methods=['POST']),
        Route('/api/projects', project_new, methods=['POST']),
        Route('/api/projects/{project}/members/{name}', member_remove, methods=['DELETE']),
        Route('/api/invites', invite_new, methods=['POST']),
        Route('/api/invites', invites_open, methods=['GET']),
        Route('/api/invites/{project}/{id}', invite_cancel, methods=['DELETE']),
        Route('/api/tokens', tokens_list, methods=['GET']),
        Route('/api/tokens', token_new, methods=['POST']),
        Route('/api/tokens/{id}', token_drop, methods=['DELETE']),
        Route('/api/password', no_passwords if TAILSCALE else password_change, methods=['POST']),
        Route('/api/connect-code', connect_code, methods=['POST']),
        Route('/api/agent/claim', agent_claim, methods=['POST']),
        Route('/api/agent/join', agent_join, methods=['POST']),
        Route('/api/agent/brief', agent_call(agent_brief)),
        Route('/api/agent/check', agent_call(agent_check, WHAT), methods=['POST']),
        Route('/api/agent/news', agent_call(agent_news)),
        Route('/api/agent/work', agent_call(agent_work, DEED), methods=['POST']),
        Route('/api/agent/ask', agent_call(agent_ask, QUESTION), methods=['POST']),
        WebSocketRoute('/agent/ws', agent_line),
        Route('/api/ask', live_ask, methods=['POST']),
        Route('/api/check', live_check, methods=['POST']),
        Route('/api/asks/{id}', live_fetch),
        Route('/api/history', live_history),
        Route('/api/agents', live_agents),
        *MAIN_ROUTES,
        *door.routes,  # POST /mcp
    ],
    middleware=[Middleware(BodyLimit), Middleware(Auth)],  # size first, then who; both before any route
    lifespan=lifespan,
))

if __name__ == '__main__':
    uvicorn.run(app, host=HOST, port=PORT, **SERVER)
