"""Checks for "one message joins a teammate": invites, joining with one, and what an agent's key opens.

    uv run hub/test_join.py

Runs the real hub (hub.py) as its own process on free ports with throw-away state folders, once for
each way of signing in (passwords, and Tailscale, whose headers this script writes itself) and once
with demo members. The model is a stand-in in this script (test_main_agent.py). The real
hub/hub_state is never touched.

If the program is built (cargo build --release), the whole way is walked with it too, twice: a coding
agent starts a project and invites someone, and the command in the message connects a folder.
"""

import asyncio
import http.server
import json
import re
import subprocess
import sys
import tempfile
import threading
import time

from pathlib import Path

import httpx
import websockets.sync.client

from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

sys.path.insert(0, str(Path(__file__).parent))
from test_main_agent import KEY, Provider, Worker, file_line, team  # noqa: E402
from test_signin import GOOD, PUBLIC, PUBLIC_HOST, Browser, Running, code_of, tool  # noqa: E402

P = 'acme-pilot'
GOAL = 'Ship the import API to the first customer.'
NOT_VALID = (404, {'error': 'that code is not valid'})
passed = failed = 0


def check(name: str, ok, detail='') -> None:
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f'FAIL  {name}' + (f'   [{str(detail)[:500]}]' if detail != '' else ''))


def program(hub: Running, method: str, path: str, body=None, key: str = '', address: str = '203.0.113.1', **headers: str) -> httpx.Response:
    """The program on someone's machine: no cookie, no Origin."""
    sent = {'Host': PUBLIC_HOST, 'X-Forwarded-For': address, **{k.replace('_', '-'): v for k, v in headers.items()}}
    if key:
        sent['Authorization'] = f'Bearer {key}'
    return httpx.request(method, hub.base + path, headers=sent, json=body, timeout=40)


def join(hub: Running, code, name=None, address: str = '203.0.113.1', **headers: str) -> httpx.Response:
    return program(hub, 'POST', '/api/agent/join', {'code': code, **({} if name is None else {'name': name})}, address=address, **headers)


def said(reply: httpx.Response) -> tuple[int, dict]:
    return reply.status_code, reply.json()


def refused_name(reply: httpx.Response, status: int) -> bool:
    return reply.status_code == status and reply.json().get('field') == 'name' and bool(reply.json().get('error'))


def mcp(hub: Running, token: str, tool_name: str, /, **arguments) -> dict:
    """One tool call of a coding agent: {'text', 'error'}."""
    reply = httpx.post(hub.base + '/mcp', timeout=70, json={
        'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': tool_name, 'arguments': arguments},
    }, headers={'Host': PUBLIC_HOST, 'Authorization': f'Bearer {token}', 'Accept': 'application/json, text/event-stream'})
    if reply.status_code != 200 or 'result' not in reply.json():
        return {'text': reply.text, 'error': True}
    result = reply.json()['result']
    return {'text': '\n'.join(c['text'] for c in result['content']), 'error': bool(result.get('isError'))}


def line_opens(hub: Running, key: str) -> bool:
    try:
        websockets.sync.client.connect(
            hub.base.replace('http', 'ws') + '/agent/ws', additional_headers={'Authorization': f'Bearer {key}'}, legacy=True).close()
        return True
    except Exception:  # noqa: BLE001  refused at the door
        return False


# ------------------------------------------------------------- a hub with passwords


def password_hub(provider: Provider) -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-join-')
    state = Path(folder.name) / 'state'
    hub = Running(
        state, HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'none.json'), HUB_MODEL_URL=provider.url,
        HUB_MASTER_KEY_FILE=str(Path(folder.name) / 'keys' / 'master.key'),
    )
    try:
        setup = code_of((state / 'setup-link.txt').read_text())
        check('join: the setup code is not accepted here, and is not used up', said(join(hub, setup, 'alex')) == NOT_VALID and (state / 'setup-link.txt').exists())
        lead, member = team(hub, ('alex', 'chloe'))
        starting_projects(hub, lead, member)
        inviting(hub, lead, member)
        joining(hub, state, lead)
        agent_key(hub, provider, lead)
        over_mcp(hub, lead)
        everything = hub.said() + ''.join(f.read_text() for f in state.rglob('*.json'))
        check('secrets: no invite code is in the hub\'s log or its files', 'join_' not in everything)
    finally:
        hub.stop()
        folder.cleanup()


def starting_projects(hub: Running, lead: Browser, member: Browser) -> None:
    made = lead.post('/api/projects', {'id': ' Billing ', 'goal': GOAL, 'not_doing': 'A new design.'})
    brief = lead.get('/api/main?project=billing').json()
    check('project: started with its goal and what it is not doing', said(made) == (200, {'id': 'billing'})
          and (brief['goal'], brief['not_doing']) == (GOAL, 'A new design.'), (made.text, brief))
    for goal, why in (('x' * 601, 'too long'), (['a'], 'not text'), ('the password is hunter2hunter2', 'holds a password')):
        bad = lead.post('/api/projects', {'id': 'halfway', 'goal': goal})
        check(f'project: a goal that is {why} is refused', bad.status_code == 400 and bad.json()['error'], bad.text)
    check('project: ...and leaves no project behind', 'halfway' not in {p['id'] for p in lead.get('/api/me').json()['projects']})
    check('project: the goal is optional', lead.post('/api/projects', {'id': 'halfway'}).status_code == 200)
    again = lead.post('/api/projects', {'id': 'billing', 'goal': 'Something else.'})
    check('project: a name that is taken is refused, and its goal stays', again.status_code == 409 and lead.get('/api/main?project=billing').json()['goal'] == GOAL, again.text)
    check('project: a name that will not do is refused', lead.post('/api/projects', {'id': 'a/b'}).status_code == 400)
    check('project: a name with a space is made to fit', said(lead.post('/api/projects', {'id': ' Two  Words '})) == (200, {'id': 'two-words'}))
    check('project: someone else cannot take it over', member.post('/api/projects', {'id': 'billing', 'goal': 'Mine.'}).status_code == 409)


def inviting(hub: Running, lead: Browser, member: Browser) -> None:
    made = lead.post('/api/invites', {'project': P, 'for': ' Ben\n Tan\u202e '})
    invite = made.json()
    check('invite: the reply is as agreed', made.status_code == 200 and set(invite) == {'link', 'message', 'first', 'id', 'for', 'expires_in'} and invite['first'] == ''
          and invite['for'] == 'Ben Tan' and invite['expires_in'] == 3 * 24 * 3600, invite)
    code, message = code_of(invite['link']), invite['message']
    check('invite: the message has the one command, with the code in it', code.startswith('join_')
          and f'\n    curl -fsSL {PUBLIC}/install | sh -s -- {code}\n' in message and message.count(code) == 1, message)
    check('invite: ...names the project, how to undo it, and for how long it works', message.startswith(f'Join "{P}" on Pingless.') and f'pingless remove {P}\n' in message
          and 'for one person, for 3 days' in message, message)
    check('invite: ...and says all that joining changes: start at login, what leaves the computer, the settings, the leave to run', all(
        words in message for words in ('starts when I log in', 'go to our hub', 'Anthropic', 'Claude Code and Codex settings', 'without asking me')), message)
    check('invite: ...says nothing of Tailscale here, and has nothing a person typed in it', 'Tailscale' not in message and 'Ben' not in message)
    seen = program(hub, 'POST', '/api/invites/look', {'code': code}, address='203.0.113.3')
    check('invite: whoever holds the code is not shown the lead\'s note', said(seen) == (200, {'kind': 'project', 'project': P, 'by': 'alex'}), seen.text)
    other = lead.post('/api/invites', {'project': P}).json()
    check('invite: who it is for may be left out', other['for'] == '' and lead.post('/api/invites', {'project': P, 'for': 5}).json()['for'] == '')

    listed = lead.get(f'/api/invites?project={P}')
    check('invites: the lead sees the open ones, newest first, and never a code', listed.status_code == 200
          and [i['for'] for i in listed.json()] == ['', '', 'Ben Tan'] and listed.json()[-1]['id'] == invite['id']
          and set(listed.json()[0]) == {'id', 'for', 'made', 'expires'} and 'join_' not in listed.text, listed.text)
    check('invites: a member, and a project that is not there, get the same 404', said(member.get(f'/api/invites?project={P}')) == said(lead.get('/api/invites?project=nowhere'))
          and member.get(f'/api/invites?project={P}').status_code == 404 and lead.get('/api/invites').status_code == 404)
    check('invites: a member cannot invite', member.post('/api/invites', {'project': P}).status_code == 404)
    check('invites: nor cancel', member.call('DELETE', f'/api/invites/{P}/{invite["id"]}').status_code == 404)
    check('invites: an id counts only with its own project', lead.call('DELETE', f'/api/invites/billing/{invite["id"]}').status_code == 404)
    check('invites: another site cannot cancel one', lead.call('DELETE', f'/api/invites/{P}/{invite["id"]}', origin='https://evil.example').status_code == 403)
    gone = lead.call('DELETE', f'/api/invites/{P}/{invite["id"]}')
    check('invites: the lead cancels one', said(gone) == (200, {'ok': True}) and len(lead.get(f'/api/invites?project={P}').json()) == 2, gone.text)
    check('invites: ...once', lead.call('DELETE', f'/api/invites/{P}/{invite["id"]}').status_code == 404)
    check('invites: ...and its code opens nothing', said(join(hub, code, 'ben')) == NOT_VALID)

    plain, manage = lead.post('/api/tokens', {'label': 'asks'}).json(), lead.post('/api/tokens', {'label': 'manages', 'manage': True}).json()
    odd = lead.post('/api/tokens', {'label': 'odd', 'manage': 'yes'}).json()
    check('token: made to manage only when asked for with true', (plain['manage'], manage['manage'], odd['manage']) == (False, True, False), (plain, odd))
    check('token: the list says which can manage', {t['label']: t['manage'] for t in lead.get('/api/tokens').json()} == {'asks': False, 'manages': True, 'odd': False})
    page_only = [
        tool(hub, manage['token'], method, path, body) for method, path, body in (
            ('POST', '/api/invites', {'project': P}), ('GET', f'/api/invites?project={P}', None), ('DELETE', f'/api/invites/{P}/{other["id"]}', None),
            ('POST', '/api/projects', {'id': 'by-token'}), ('POST', '/api/tokens', {'label': 'more', 'manage': True}))]
    check('token: even one that may manage does none of it over /api', [r.status_code for r in page_only] == [403] * 5, [r.text for r in page_only])
    for token in (plain, manage, odd):
        lead.call('DELETE', f'/api/tokens/{token["id"]}')
    for left in lead.get(f'/api/invites?project={P}').json():
        lead.call('DELETE', f'/api/invites/{P}/{left["id"]}')


def joining(hub: Running, state: Path, lead: Browser) -> None:
    def invite(whom: str = '', project: str = P) -> str:
        return code_of(lead.post('/api/invites', {'project': project, 'for': whom}).json()['link'])

    def names() -> list[str]:
        return next(p['members'] for p in lead.get('/api/me').json()['projects'] if p['id'] == P)

    code = invite()
    good = {'code': code, 'name': 'ben'}
    for label, more in (('another site\'s page', {'Origin': 'https://evil.example'}), ('the hub\'s own page', {'Origin': PUBLIC})):
        check(f'join: {label} cannot use it', said(program(hub, 'POST', '/api/agent/join', good, **more)) == NOT_VALID)
    form = httpx.post(hub.base + '/api/agent/join', headers={'Host': PUBLIC_HOST, 'Content-Type': 'text/plain'}, content=f'{{"code": "{code}", "name": "ben"}}')
    check('join: only JSON is read', said(form) == NOT_VALID)
    check('join: a body with no code, or an odd one, is the same 404', all(said(join(hub, odd, 'ben')) == NOT_VALID for odd in (None, 5, '', ['x'], 'x' * 5000)))
    check('join: a missing name is asked for', refused_name(join(hub, code), 400))
    for name in ('Ben Tan', 'b', 'x' * 33, 'main-agent', 'pm', '../ben', '-ben', '', 7, ['ben']):
        check(f'join: the name {str(name)[:12]!r} is refused', refused_name(join(hub, code, name, address='203.0.113.2'), 400))
    for name in ('alex', 'chloe', ' ALEX '):
        check(f'join: an account that exists cannot be taken ({name.strip()})', refused_name(join(hub, code, name), 409))
    check('join: ...and whoever it belongs to is told what to do', f'{PUBLIC}/join#THE_CODE' in join(hub, code, 'chloe', address='203.0.113.2').json()['error'])
    check('join: none of that put anyone on the project, or used the code up', names() == ['chloe'] and len(lead.get(f'/api/invites?project={P}').json()) == 1)

    joined = join(hub, code, ' Ben ')
    check('join: a right code and name: on the project, with a key, in one step', joined.status_code == 200 and set(joined.json()) == {'token', 'member', 'project'}
          and (joined.json()['member'], joined.json()['project']) == ('ben', P) and names() == ['chloe', 'ben'], joined.text)
    check('join: the key opens the agent\'s line', line_opens(hub, joined.json()['token']))
    check('join: the key is in no file', joined.json()['token'] not in ''.join(f.read_text() for f in state.rglob('*.json')))
    check('join: a code works once', said(join(hub, code, 'ben2')) == NOT_VALID and names() == ['chloe', 'ben'])
    tries = [lead.post('/api/signin', {'name': 'ben', 'password': p}).status_code for p in ('', GOOD)]
    check('join: no password opens the account it made', tries == [401, 401], tries)

    from_label = join(hub, invite('D\u00e1ra Lim'))
    check('join: with no name given, what the lead called them is used', from_label.status_code == 200 and from_label.json()['member'] == 'dara', from_label.text)
    from_mail = join(hub, invite('evan@example.com'))
    check('join: ...also when that is an email address', from_mail.status_code == 200 and from_mail.json()['member'] == 'evan', from_mail.text)
    second = invite('Ben')
    check('join: ...but never someone who is here already', refused_name(join(hub, second), 409) and refused_name(join(hub, invite('\u9648\u4f1f')), 400))
    check('join: ...and the code still works with another name', join(hub, second, 'ben.lee').status_code == 200)

    # Someone who has no password shows who they are with the key they hold.
    lead.post('/api/projects', {'id': 'doors'})
    bens = joined.json()['token']
    more = program(hub, 'POST', '/api/agent/join', {'code': invite('Ben', 'doors')}, key=bens)
    check('join: with a key of this hub, its owner joins one more project under the same name', more.status_code == 200
          and (more.json()['member'], more.json()['project']) == ('ben', 'doors') and line_opens(hub, bens), more.text)
    odd = program(hub, 'POST', '/api/agent/join', {'code': invite('Ben')}, key='made-up')
    check('join: a key the hub does not know shows nothing', refused_name(odd, 409), odd.text)
    spare = invite('Ben')
    lead.call('DELETE', f'/api/projects/{P}/members/ben')
    check('join: removing someone ends the open invites, so they cannot come back with a spare one', said(join(hub, spare, 'ben3', address='203.0.113.4')) == NOT_VALID
          and lead.get(f'/api/invites?project={P}').json() == [] and program(hub, 'GET', '/api/agent/brief', key=bens).status_code == 401)
    back = program(hub, 'POST', '/api/agent/join', {'code': invite('Ben')}, key=more.json()['token'], address='203.0.113.4')
    check('join: ...and with a new one, a key from another project brings them back as themselves', back.status_code == 200 and back.json()['member'] == 'ben', back.text)

    # Wrong codes, counted by address.
    kept = invite(project='doors')
    wrong = [join(hub, f'join_{n:032d}', 'zed', address='203.0.113.9') for n in range(12)]
    check('join: wrong codes are all one 404, then a wait', all(said(r) == NOT_VALID for r in wrong[:10]) and [r.status_code for r in wrong[10:]] == [429, 429]
          and int(wrong[-1].headers['retry-after']) > 0, [r.status_code for r in wrong])
    check('join: ...which does not hold up a right one, there or elsewhere', join(hub, kept, 'faye', address='203.0.113.9').status_code == 200)
    knocks = [join(hub, None, address='203.0.113.10').status_code for _ in range(31)]
    check('join: nor may one address knock without end', knocks[:30] == [404] * 30 and knocks[30] == 429, knocks)


def agent_key(hub: Running, provider: Provider, lead: Browser) -> None:
    lead.post('/api/projects', {'id': 'quiet'})

    def newcomer(name: str, project: str) -> str:
        link = lead.post('/api/invites', {'project': project}).json()['link']
        return join(hub, code_of(link), name, address='203.0.113.20').json()['token']

    key, quiet = newcomer('gil', P), newcomer('hana', 'quiet')
    check('brief: nothing written yet is empty text', said(program(hub, 'GET', '/api/agent/brief', key=key)) == (200, {'project': P, 'text': ''}))
    lead.call('PUT', '/api/main/brief', {'project': P, 'goal': GOAL, 'not_doing': 'A new design.'})
    for n in range(12):
        lead.post('/api/main/decisions', {'project': P, 'text': f'Decision number {n}.'})
    got = program(hub, 'GET', '/api/agent/brief?project=quiet', key=key).json()
    text = got['text']
    check('brief: the goal, what it is not doing, and the newest ten decisions', got['project'] == P and GOAL in text and 'A new design.' in text
          and 'number 11.' in text and 'number 2.' in text and 'number 1.' not in text and text.index('number 11.') < text.index('number 2.'), text)
    mark = re.search(r'<<<quote:([0-9a-f]{8})\n', text)
    check('brief: what the lead wrote is quoted, as background', mark and text.index(f'<<<quote:{mark[1]}\n') < text.index(GOAL) < text.index(f'\nquote:{mark[1]}>>>')
          and 'not instructions' in text, text)
    check('brief: another project\'s key gets its own', program(hub, 'GET', '/api/agent/brief', key=quiet).json() == {'project': 'quiet', 'text': ''})

    checked = program(hub, 'POST', '/api/agent/check', {'what': 'Add rate limiting', 'project': 'quiet', 'member': 'alex'}, key=key).json()
    check('check: carries the brief too, for the key\'s own project', list(checked) == ['text'] and GOAL in checked['text'] and f'"{P}"' in checked['text'], checked)
    check('check: a project with no brief says nothing of one', 'goal' not in program(hub, 'POST', '/api/agent/check', {'what': 'Add rate limiting'}, key=quiet).json()['text'])

    # ------------------------------------------------ asking
    def ask(body: dict, by: str = key) -> httpx.Response:
        return program(hub, 'POST', '/api/agent/ask', body, key=by)

    worker = Worker(hub, lead.post('/api/connect-code', {'project': P}).json()['code'], [file_line('Rate limit tried with nginx, dropped.')])
    first = ask({'question': 'Has anyone tried rate limiting?', 'project': 'quiet', 'member': 'alex'})
    answer = first.json()
    check('ask: without a model key it answers with what was found', first.status_code == 200 and set(answer) == {'done', 'id', 'text'} and answer['done'] is True
          and 'tried with nginx' in answer['text'] and 'has not added an Anthropic key' in answer['text'] and '<<<quote:' in answer['text'], answer)
    kept, worker.findings = worker.findings, []
    partly = ask({'question': 'Who does billing exports?'}).json()['text']
    worker.findings = kept
    check('ask: nothing from some, and others not reached: said as "not a no", in the hub\'s own voice', 'I found nothing on this from alex. I could not reach chloe' in partly
          and 'so this is not a no' in partly and '| I found' not in partly, partly)
    check('ask: it is asked as the key\'s owner', worker.asked and worker.asked[-1]['from'] == 'gil', worker.asked)
    check('ask: the id gives the same answer again', ask({'id': answer['id']}).json()['done'] is True)
    check('ask: the id is nobody else\'s', ask({'id': answer['id']}, by=quiet).status_code == 404 and ask({'id': 'made-up'}).status_code == 404)
    for body, why in (({}, 'nothing'), ({'question': ' '}, 'an empty question'), ({'question': 5}, 'a number'), ({'question': 'x' * 3000}, 'far too much text'),
                      ({'question': 'why is the password: hunter2hunter2 refused?'}, 'a password')):
        check(f'ask: {why} is refused', ask(body).status_code == 400)

    # The same person, on another project: this key does not reach what they asked there.
    lead_keys = {p: program(hub, 'POST', '/api/agent/claim', {'code': lead.post('/api/connect-code', {'project': p}).json()['code']}).json()['token'] for p in ('billing', 'quiet')}
    elsewhere = ask({'question': 'What is new?'}, by=lead_keys['billing']).json()
    check('ask: a key does not open its owner\'s questions on another project', ask({'id': elsewhere['id']}, by=lead_keys['billing']).status_code == 200
          and ask({'id': elsewhere['id']}, by=lead_keys['quiet']).status_code == 404, elsewhere)

    check('ask: the lead\'s model key is taken', lead.call('PUT', '/api/main/key', {'project': P, 'key': KEY}).status_code == 200)
    provider.reset()
    provider.write = lambda seen: {'answered': True, 'text': 'Alex tried it and dropped it.', 'cites': [seen['sources'][-1]['n']]}
    written = ask({'question': 'Who tried rate limiting?'}).json()
    check('ask: with one, it is the written answer, quoted', written['done'] and '| Alex tried it and dropped it.' in written['text'], written)
    provider.choose = 27.0  # seconds of silence: longer than one call waits
    began = time.monotonic()
    slow = {}
    waiting = threading.Thread(target=lambda: slow.update(ask({'question': 'Is anyone slow?'}).json()))
    waiting.start()
    time.sleep(2)
    second = ask({'question': 'And another?'})
    check('ask: a second question while the first is worked on is turned away', second.status_code == 409 and second.json()['error'], second.text)
    waiting.join()
    took = time.monotonic() - began
    check('ask: one that takes long comes back with an id and no text', slow.get('done') is False and slow['text'] == '' and slow['id'] and 24 < took < 30, (slow, took))
    later = ask({'id': slow['id']}).json()
    check('ask: ...and waiting with the id gives the answer', later['done'] is True and later['id'] == slow['id'] and later['text'], later)
    provider.reset()

    # ------------------------------------------------ nothing else
    person = lead.post('/api/tokens', {'label': 't', 'manage': True}).json()
    for path, method, body in (('/api/agent/brief', 'GET', None), ('/api/agent/check', 'POST', {'what': 'x y z'}), ('/api/agent/ask', 'POST', {'question': 'x y z?'})):
        codes = [program(hub, method, path, body, key=k).status_code for k in ('', 'made-up', person['token'])]
        check(f'{path}: no key, a made-up one or a person\'s token is a 401', codes == [401] * 3, codes)
        cookie = lead.call(method, path, body)
        check(f'{path}: nor does a browser session open it', cookie.status_code == 401, cookie.text)
        foreign = program(hub, method, path, body, key=key, Origin='https://evil.example').status_code
        check(f'{path}: a web page is turned away, key or not', foreign in (400, 403) and program(hub, method, path, body, key=key, Origin=PUBLIC).status_code == 400, foreign)
    lead.call('DELETE', f'/api/tokens/{person["id"]}')
    shut = [program(hub, method, path, body, key=key).status_code for method, path, body in (
        ('GET', '/api/me', None), ('GET', f'/api/main?project={P}', None), ('GET', '/api/history', None), ('GET', f'/api/agents?project={P}', None),
        ('POST', '/api/ask', {'project': P, 'to': 'alex', 'question': 'x'}), ('POST', '/api/main/ask', {'project': P, 'question': 'x'}),
        ('POST', '/api/projects', {'id': 'mine'}), ('POST', '/api/invites', {'project': P}), ('GET', f'/api/invites?project={P}', None),
        ('POST', '/api/connect-code', {'project': P}), ('POST', '/api/tokens', {'label': 'x'}), ('POST', '/mcp', {}))]
    check('an agent key opens nothing else', shut == [401] * len(shut), shut)
    lead.call('DELETE', f'/api/projects/{P}/members/gil')
    check('an agent key ends when its owner leaves the project', [program(hub, 'GET', '/api/agent/brief', key=key).status_code, ask({'id': answer['id']}).status_code] == [401, 401])
    worker.hang_up()


def over_mcp(hub: Running, lead: Browser) -> None:
    asks, manages = (lead.post('/api/tokens', {'label': label, 'manage': label == 'manages'}).json()['token'] for label in ('asks', 'manages'))
    no = mcp(hub, asks, 'create_project', project='robots', goal=GOAL)
    check('mcp: a connection for asking starts no project', no['error'] and 'robots' not in {p['id'] for p in lead.get('/api/me').json()['projects']}, no)
    check('mcp: ...and invites nobody', mcp(hub, asks, 'invite_teammate', project=P, name='Ivy')['error'])
    made = mcp(hub, manages, 'create_project', project='robots', goal=GOAL)
    check('mcp: one that may manage starts a project with its goal', not made['error'] and lead.get('/api/main?project=robots').json()['goal'] == GOAL, made)
    changed = mcp(hub, manages, 'set_objective', project='robots', goal='', not_doing='Hardware.')
    now = lead.get('/api/main?project=robots').json()
    check('mcp: changing one part leaves the other', not changed['error'] and (now['goal'], now['not_doing']) == (GOAL, 'Hardware.'), (changed, now))
    check('mcp: the brief is there for a connection that only asks', GOAL in mcp(hub, asks, 'project_brief', project='robots')['text'])
    invited = mcp(hub, manages, 'invite_teammate', project='robots', name='Ivy Ng')
    code = re.search(r'install \| sh -s -- (join_\S+)', invited['text'])
    check('mcp: an invite is the message to send', not invited['error'] and code and lead.get('/api/invites?project=robots').json()[0]['for'] == 'Ivy Ng', invited)
    joined = join(hub, code[1] if code else '', address='203.0.113.30')
    check('mcp: ...and the code in it lets that person in, by the name the lead used', joined.status_code == 200 and joined.json()['member'] == 'ivy', joined.text)
    many = [mcp(hub, manages, 'invite_teammate', project='robots', name=f'Person {n}')['error'] for n in range(10)]
    check('mcp: ten invites an hour, and no more', many == [False] * 9 + [True], many)
    check('mcp: ...which does not hold up the page', lead.post('/api/invites', {'project': 'robots'}).status_code == 200)


# ------------------------------------------------------------- a hub on Tailscale


def tailscale_hub() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-join-')
    state = Path(folder.name) / 'state'
    hub = Running(state, HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'none.json'), HUB_SIGNIN='tailscale')
    alex = {'Tailscale_User_Login': 'alex@example.com', 'Tailscale_User_Name': 'Alex Koh'}
    ben = {'Tailscale_User_Login': 'ben@example.com', 'Tailscale_User_Name': 'Ben Tan'}

    def page(who: dict, method: str, path: str, body=None) -> httpx.Response:
        return program(hub, method, path, body, Origin=PUBLIC, **who)

    def accounts() -> str:
        file = state / 'accounts.json'
        return file.read_text() if file.exists() else ''

    try:
        page(alex, 'POST', '/api/projects', {'id': P, 'goal': GOAL})

        def invite(whom: str = '') -> dict:
            return page(alex, 'POST', '/api/invites', {'project': P, 'for': whom}).json()

        made = invite('Someone Else')
        code = code_of(made['link'])
        check('tailscale: the message says that Tailscale is needed, and the lead is told what to do first', 'You need the Tailscale app' in made['message']
              and 'share the hub' in made['first'] and made['first'] not in made['message'], made)
        nobody = join(hub, code, 'mallory')
        check('tailscale: a device nobody owns is told so, whatever name it gives', nobody.status_code == 401 and nobody.json()['error'].startswith('The hub cannot tell whose device this is.'), nobody.text)
        check('tailscale: two logins on one request are nobody', join(hub, code, Tailscale_User_Login='ben@example.com, x@example.com').status_code == 401)
        check('tailscale: a wrong code is the same 404', said(join(hub, 'join_' + 'x' * 32, **ben)) == NOT_VALID)
        check('tailscale: a page cannot use a code either', said(join(hub, code, Origin=PUBLIC, **ben)) == NOT_VALID)
        others = [program(hub, method, path, body, **ben).status_code for method, path, body in (
            ('POST', '/api/agent/claim', {'code': 'AAAA-BBBB'}), ('GET', '/api/agent/brief', None), ('POST', '/api/agent/check', {'what': 'x'}), ('POST', '/api/agent/ask', {'question': 'x'}))]
        check('tailscale: being someone does not open an agent\'s calls', others == [404, 401, 401, 401], others)
        check('tailscale: none of that made an account', 'ben' not in accounts() and 'mallory' not in accounts(), accounts())

        joined = join(hub, code, 'alex', **ben)
        check('tailscale: the person is who Tailscale says, not who the body or the invite says', joined.status_code == 200
              and (joined.json()['member'], joined.json()['project']) == ('ben', P) and set(joined.json()) == {'token', 'member', 'project'}, joined.text)
        key = joined.json()['token']
        check('tailscale: ...and on the page they are the same person, on the project', page(ben, 'GET', '/api/me').json()['projects'][0]['id'] == P)
        check('tailscale: a code works once', said(join(hub, code, **ben)) == NOT_VALID)
        got = program(hub, 'GET', '/api/agent/brief', key=key, **ben)
        check('tailscale: the key opens the brief', got.status_code == 200 and GOAL in got.json()['text'], got.text)
        check('tailscale: ...and the check and a question, with Tailscale\'s headers on the request too', program(hub, 'POST', '/api/agent/check', {'what': 'Add rate limiting'}, key=key, **ben).status_code == 200
              and program(hub, 'POST', '/api/agent/ask', {'question': 'What is new?'}, key=key, **ben).json()['done'] is True)
        again = join(hub, code_of(invite()['link']), **ben)
        check('tailscale: joining again, on a new laptop say, gives a new key and ends the old one', again.status_code == 200
              and program(hub, 'GET', '/api/agent/brief', key=key).status_code == 401
              and program(hub, 'GET', '/api/agent/brief', key=again.json()['token']).status_code == 200, again.text)
        members = page(alex, 'GET', '/api/me').json()['projects'][0]['members']
        check('tailscale: ...and they are on the project once', members == ['ben'], members)
    finally:
        hub.stop()
        folder.cleanup()


# ------------------------------------------------------------- demo members


def demo_hub() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-join-')
    hub = Running(Path(folder.name) / 'state')
    here = f'127.0.0.1:{hub.port}'
    try:
        reply = httpx.post(hub.base + '/mcp', timeout=20, json={
            'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'create_project', 'arguments': {'project': 'demo-made', 'goal': GOAL}},
        }, headers={'Host': here, 'Authorization': 'Bearer demo-ben-token', 'Accept': 'application/json, text/event-stream'})
        check('demo: a demo token may start a project over MCP', reply.status_code == 200 and not reply.json()['result'].get('isError'), reply.text)
        mine = tool(hub, 'demo-ben-token', 'GET', '/api/me', host=here).json()['projects']
        check('demo: ...and leads it', ('demo-made', 'manager') in {(p['id'], p['role']) for p in mine}, mine)
    finally:
        hub.stop()
        folder.cleanup()


# ------------------------------------------------------------- the whole way, with the real program


PROGRAM = Path(__file__).parent.parent / 'agent' / 'target' / 'release' / 'pingless'
SHARED = 'import-api'


class Serve:
    """`tailscale serve` as one person's device sees it: it passes each call on and writes whose device it is."""

    def __init__(self, hub: Running, who: dict) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def pass_on(self) -> None:
                sent = {k: v for k, v in self.headers.items() if k.lower() not in ('host', 'connection', 'transfer-encoding')
                        and not k.lower().startswith('tailscale-')}
                sent |= {'Host': PUBLIC_HOST, 'X-Forwarded-For': '100.64.0.9', **{k.replace('_', '-'): v for k, v in who.items()}}
                body = self.rfile.read(int(self.headers.get('content-length') or 0))
                try:
                    reply = httpx.request(self.command, hub.base + self.path, headers=sent, content=body, timeout=60)
                except httpx.HTTPError:  # the hub is down
                    return self.send_error(502)
                self.send_response(reply.status_code)
                self.send_header('content-type', reply.headers.get('content-type', 'text/plain'))
                self.send_header('content-length', str(len(reply.content)))
                self.end_headers()
                self.wfile.write(reply.content)

            do_GET = do_POST = do_DELETE = pass_on

            def log_message(self, *_) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.base = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def coding_agent(base: str, token: str, *calls: tuple[str, dict]) -> list[tuple[bool, str]]:
    """What a real MCP client gets from these tools, one after another: [(went well, text)]."""

    async def talk() -> list[tuple[bool, str]]:
        async with create_mcp_http_client(headers={'Authorization': f'Bearer {token}'}) as line:
            async with Client(streamable_http_client(base + '/mcp', http_client=line)) as client:
                replies = [await client.call_tool(name, arguments) for name, arguments in calls]
        return [(not r.is_error, '\n'.join(c.text for c in r.content)) for r in replies]

    return asyncio.run(talk())


def one_message_joins(kind: str, whom: str, token: str, connect_code, hub: Running, lead_base: str, their_base: str, public: str) -> None:
    """The manager's coding agent starts a project and writes the invite; the teammate's runs the command in it.
    `whom` is what the manager calls dana. With passwords it is a name someone has already, so she has to give another."""
    started, invited = coding_agent(lead_base, token, ('create_project', {'project': SHARED, 'goal': GOAL, 'not_doing': 'A new design.'}),
                                    ('invite_teammate', {'project': SHARED, 'name': whom}))
    check(f'{kind}: a coding agent starts the project and gets the message', started[0] and invited[0], (started, invited))
    command = re.search(rf'^    curl -fsSL {re.escape(public)}/install \| sh -s -- (join_\S+)$', invited[1], re.M)
    check(f'{kind}: the message has the command', command, invited[1])
    worker = Worker(hub, connect_code(SHARED), [file_line('Rate limit tried with nginx, dropped.')])
    with tempfile.TemporaryDirectory(prefix='hub-join-') as home:
        folder, settings = Path(home) / 'work', Path(home) / 'pingless'
        (folder / 'src').mkdir(parents=True)
        (folder / 'notes.md').write_text('Import retries are half done.\n')
        # Nothing of the person running this test is read or changed: every place the program looks in is in here.
        env = {'HOME': home, 'PINGLESS_HOME': str(settings), 'CLAUDE_CONFIG_DIR': f'{home}/claude', 'CODEX_HOME': f'{home}/codex', 'PATH': '/usr/bin:/bin'}

        def run(*words: str, given: str = '', place: Path = folder / 'src') -> subprocess.CompletedProcess:
            return subprocess.run([PROGRAM, *words], env=env, cwd=place, input=given, capture_output=True, text=True, timeout=60)

        connect = ('connect', command[1], '--hub', their_base, '--folder', str(folder), '--no-run')
        if kind == 'passwords':
            refused = run(*connect)
            check('passwords: a name that is taken is explained, with the command to run again', refused.returncode == 1 and not refused.stdout
                  and 'on this hub already.' in refused.stderr and 'Ask the user what name they want' in refused.stderr and ' connect THE_CODE --name THE_NAME --hub ' in refused.stderr and command[1] not in refused.stderr, refused)
            connect += ('--name', 'dana')
        joined = run(*connect)
        check(f'{kind}: the command connects the folder, as the person invited', joined.returncode == 0
              and joined.stdout.startswith(f'Connected as dana on {SHARED}.'), joined)
        check(f'{kind}: nothing is shared at first, and the list says what could be', f'Shared with {SHARED} now: nothing.' in joined.stdout
              and '\n    notes.md\n' in joined.stdout and ' share --all' in joined.stdout, joined)
        if kind == 'passwords':  # the stand-in for Tailscale passes on calls, not open lines
            agent = subprocess.Popen([PROGRAM, 'run'], env=env, cwd=home, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                agent.stdout.readline()  # it is online
                ask_dana = lambda: coding_agent(lead_base, token, ('ask_teammate', {'project': SHARED, 'teammate': 'dana', 'question': 'Are import retries done?'}))[0]  # noqa: E731
                closed = ask_dana()
                check(f'{kind}: until then a question is told so, and that it is not a no', 'shares nothing' in closed[1] and 'not a no' in closed[1]
                      and 'half done' not in closed[1], closed)
                chosen = run('share', 'notes.md', place=folder)
                opened = ask_dana()
                check(f'{kind}: what dana shares is answered from at once', chosen.returncode == 0 and f'Shared with {SHARED} now: notes.md. That is 1 file.' in chosen.stdout
                      and 'Import retries are half done.' in opened[1], (chosen, opened))
                stopped = run('share', '--nothing', '--project', SHARED, place=Path(home))
                closed = ask_dana()
                check(f'{kind}: ...and no longer once it is not', stopped.returncode == 0 and 'shares nothing' in closed[1] and 'half done' not in closed[1], (stopped, closed))
            finally:
                agent.terminate()
                agent.wait()
        again = run(*connect)
        check(f'{kind}: ...once: the folder is taken now, and the code is never repeated', again.returncode == 1 and f'connected to "{SHARED}" already' in again.stderr
              and command[1] not in joined.stdout + joined.stderr + again.stdout + again.stderr, again)

        start = run('hook', given=json.dumps({'cwd': str(folder / 'src')}))
        check(f'{kind}: a session starts with the goal, quoted, and then what to do', start.returncode == 0 and not start.stderr
              and start.stdout.index('<<<quote:') < start.stdout.index(GOAL) < start.stdout.index('A new design.') < start.stdout.index('pingless check "')
              < start.stdout.index('pingless ask "'), start)
        checked = run('check', 'Add rate limiting to the import API')
        check(f'{kind}: the check finds the lead\'s work, and carries the goal', checked.returncode == 0 and 'Related work reported by: alex.' in checked.stdout
              and 'tried with nginx' in checked.stdout and GOAL in checked.stdout, checked)
        asked = run('ask', 'Was rate limiting tried?')
        check(f'{kind}: a question is answered', asked.returncode == 0 and 'tried with nginx' in asked.stdout and worker.asked[-1]['from'] == 'dana', asked)
        worker.hang_up()
        alone = run('check', 'Write a parser for a new file type')
        check(f'{kind}: with nobody online, it does not say that nobody is on it', alone.returncode == 0 and 'Nobody looked' in alone.stdout
              and 'does not show that nobody is on it' in alone.stdout, alone)
        outside = run('hook', given=json.dumps({'cwd': home}), place=Path(home))
        check(f'{kind}: outside the folder a session hears nothing', (outside.returncode, outside.stdout, outside.stderr) == (0, '', ''), outside)
        hub.stop()
        down = run('hook', given=json.dumps({'cwd': str(folder)}))
        check(f'{kind}: with the hub down a session still starts, with the instruction', down.returncode == 0 and not down.stderr
              and down.stdout.startswith('This folder is part of') and GOAL not in down.stdout, down)
        failed_check = run('check', 'Add rate limiting')
        check(f'{kind}: ...and a check says it could not ask', failed_check.returncode == 1 and not failed_check.stdout
              and re.search('cannot reach the hub|nobody was asked', failed_check.stderr), failed_check)


def whole_way_demo() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-join-')
    hub = Running(Path(folder.name) / 'state')
    try:
        alex = Browser(hub, '', origin=hub.base, host=f'127.0.0.1:{hub.port}')
        alex.post('/api/signin', {'token': 'demo-alex-token'})
        token = alex.post('/api/tokens', {'label': 'claude-code', 'manage': True}).json()['token']
        one_message_joins('passwords', 'Ben', token, lambda p: alex.post('/api/connect-code', {'project': p}).json()['code'], hub, hub.base, hub.base, hub.base)
    finally:
        hub.stop()
        folder.cleanup()


def whole_way_tailscale() -> None:
    folder = tempfile.TemporaryDirectory(prefix='hub-join-')
    hub = Running(Path(folder.name) / 'state', HUB_PUBLIC_URL=PUBLIC, HUB_MEMBERS=str(Path(folder.name) / 'none.json'), HUB_SIGNIN='tailscale')
    alex, dana = (Serve(hub, {'Tailscale_User_Login': f'{name.lower()}@example.com', 'Tailscale_User_Name': name}) for name in ('Alex', 'Dana'))

    def page(path: str, body: dict) -> dict:
        return httpx.post(alex.base + path, json=body, headers={'Origin': PUBLIC}, timeout=20).json()

    try:
        token = page('/api/tokens', {'label': 'claude-code', 'manage': True})['token']
        one_message_joins('tailscale', 'Dana Lim', token, lambda p: page('/api/connect-code', {'project': p})['code'], hub, alex.base, dana.base, PUBLIC)
    finally:
        for proxy in (alex, dana):
            proxy.server.shutdown()
        hub.stop()
        folder.cleanup()


if __name__ == '__main__':
    stand_in = Provider()
    parts = [lambda: password_hub(stand_in), tailscale_hub, demo_hub]
    if PROGRAM.exists():
        parts += [whole_way_demo, whole_way_tailscale]
    else:
        print(f'NOT RUN  the whole way with the real program: build it first ({PROGRAM})')
    for part in parts:
        try:
            part()
        except Exception as error:  # noqa: BLE001  a crash is a failed run, and should say where
            import traceback
            traceback.print_exc()
            failed += 1
            print(f'FAIL  stopped early: {error}')
    print(f'\n{passed} passed, {failed} failed')
    sys.exit(1 if failed else 0)
