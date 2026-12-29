"""Checks for the page (dashboard.html) in a real browser: starting a project, inviting, connecting a coding agent,
and who is on what.

    uv run --with playwright hub/test_page.py [folder for screenshots]

Starts the real hub (hub.py) on a free port with a throw-away state folder and made-up members, and
drives the installed Chrome, with no window. The page's fonts are answered here, so nothing leaves
this machine. The real hub/hub_state is never touched.
"""

import json
import re
import sys
import tempfile

from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import httpx

from playwright.sync_api import Page, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).parent))
from test_signin import Running, tool  # noqa: E402

P = 'acme-pilot'  # alex leads it; ben and chloe are on it (projects.json)
MEMBERS = {name: f'demo-{name}-token' for name in ('alex', 'ben', 'chloe', 'dana')}  # dana is on no project
SECRET = 'AKIA' + 'IOSFODNN7EXAMPLE'  # the shape of a key; made up
HOSTILE = '<img src=x onerror=alert(1)>'
SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else None
passed = failed = 0


def check(name: str, ok, detail='') -> None:
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f'FAIL  {name}' + (f'   [{str(detail)[:500]}]' if detail != '' else ''))


def shows(name: str, locator, words: str | None = None) -> None:
    """This comes to be on the page (with these words in it)."""
    try:
        expect(locator).to_be_visible(timeout=5000)
        if words is not None:
            expect(locator).to_contain_text(words, timeout=5000)
        check(name, True)
    except AssertionError as problem:
        check(name, False, problem)


def gone(name: str, locator) -> None:
    try:
        expect(locator).to_have_count(0, timeout=5000)
        check(name, True)
    except AssertionError as problem:
        check(name, False, problem)


class Visitor:
    """One person's browser: signed in, with everything it complained about kept."""

    def __init__(self, chrome, hub: Running, name: str, **looks) -> None:
        self.context = chrome.new_context(base_url=hub.base, permissions=['clipboard-read', 'clipboard-write'], **looks)
        self.context.route(re.compile(r'https://fonts\.'), lambda route: route.fulfill(status=200, content_type='text/css', body=''))
        self.page: Page = self.context.new_page()
        self.complaints: list[str] = []
        self.calls: list[str] = []
        self.page.on('pageerror', lambda error: self.complaints.append(str(error)))
        self.page.on('console', lambda said: self.complaints.append(said.text) if said.type == 'error' else None)
        self.page.on('request', lambda sent: self.calls.append(f'{sent.method} {sent.url.removeprefix(hub.base)}'))
        self.page.goto('/signin')
        self.page.evaluate("""token => fetch('/api/signin', {method: 'POST', referrerPolicy: 'same-origin',
            headers: {'Content-Type': 'application/json'}, body: JSON.stringify({token})})""", MEMBERS[name])
        self.complaints.clear()   # the sign-in page asks who I am and is told "nobody yet"
        self.page.goto('/dashboard')

    def api(self, path: str):
        return self.page.evaluate('path => fetch(path).then((r) => r.json())', path)

    def shot(self, name: str) -> None:
        if SHOTS:
            SHOTS.mkdir(parents=True, exist_ok=True)
            self.page.screenshot(path=SHOTS / f'{name}.png', full_page=True)

    def settings(self):
        if not self.page.locator('#settings').is_visible():
            self.page.get_by_role('button', name='Settings').click()
        return self.page.locator('#settings')

    def fits(self) -> bool:
        return self.page.evaluate("""() => document.documentElement.scrollWidth <= innerWidth
            && [...document.querySelectorAll('dialog[open]')].every((d) => d.scrollWidth <= d.clientWidth)""")

    def kept_nothing(self, *secrets: str) -> bool:
        """None of these is in the browser's storage, the address or a cookie the page can read."""
        held = self.page.evaluate('() => JSON.stringify([{...localStorage}, {...sessionStorage}, location.href, document.cookie])')
        return all(secret and secret not in held for secret in secrets)


def look(hub: Running, link: str) -> int:
    """What the hub says about the code in an invite link: 200 while it works."""
    return httpx.post(hub.base + '/api/invites/look', json={'code': link.split('#')[1]},
                      headers={'Origin': hub.base}).status_code


# ------------------------------------------------------------ someone with no project


def starting(chrome, hub: Running) -> None:
    dana = Visitor(chrome, hub, 'dana')
    page, first = dana.page, dana.page.locator('#first')
    shows('start: someone with no project is asked to start one', first, 'Start a project')
    check('start: the coding agent\'s part is folded away', not first.get_by_role('button', name='Connect Claude Code').is_visible())
    dana.shot('start')

    first.get_by_text('Start projects from Claude Code').click()
    first.get_by_role('button', name='Connect Claude Code').click()
    line = first.locator('pre')
    shows('start: it gives the line that connects Claude Code', line, 'claude mcp add --scope user --transport http pingless ' + hub.base + '/mcp')
    token = re.search(r'Bearer ([^\']+)\'', line.inner_text()).group(1)
    check('start: that connection may start projects', [t.get('manage') for t in dana.api('/api/tokens')] == [True], dana.api('/api/tokens'))
    check('start: the token is on the screen and nowhere else', dana.kept_nothing(token))
    dana.shot('start-agent')

    name, goal, create = first.get_by_label('Short name'), first.get_by_label('What is it trying to do?'), first.get_by_role('button', name='Create')
    name.fill('x')
    goal.fill('Ship the pilot')
    create.click()
    shows('start: a bad name is refused in words', first.get_by_role('alert').filter(has_text='2 to 32 characters'))
    check('start: what was typed is still there', goal.input_value() == 'Ship the pilot')
    name.fill('Dana Pilot')
    goal.fill('Use the key ' + SECRET)
    create.click()
    shows('start: a goal with a key in it is refused in words', first.get_by_role('alert').filter(has_text='no password or key'))
    check('start: and leaves no project behind', dana.api('/api/me')['projects'] == [])
    goal.fill('Ship the pilot ' + HOSTILE)
    create.click()
    shows('start: the project opens with its goal, as text', page.locator('#goal'), 'Ship the pilot ' + HOSTILE)
    check('start: the name was made to fit', [p['id'] for p in dana.api('/api/me')['projects']] == ['dana-pilot'])
    gone('start: the private line is no longer anywhere on the page', page.get_by_text(token))
    dana.settings().get_by_text('Start a new project').click()
    page.locator('#settings').get_by_label('Short name').fill('dana-second')
    page.locator('#settings').get_by_role('button', name='Create').click()
    shows('start: a second one without a goal, from Settings', page.get_by_role('button', name='Add a goal, so answers fit the project'))
    check('start: no element came from text', page.locator('img').count() == 0)
    refused = [c for c in dana.complaints if '400' not in c]   # Chrome notes each refusal above
    check('start: the browser had nothing else to complain about', refused == [], refused)
    dana.context.close()


# ------------------------------------------------------------ inviting


def inviting(chrome, hub: Running) -> None:
    alex = Visitor(chrome, hub, 'alex')
    page, box = alex.page, alex.settings()
    shows('invite: the lead finds it in Settings', box.get_by_label('Their name'))
    check('invite: nothing is said about invites when there are none', box.get_by_text('Not used yet').count() == 0)
    box.get_by_label('Their name').fill('Ben ' + HOSTILE)
    box.get_by_role('button', name='Write the invite').click()
    message = box.locator('.letter')
    shows('invite: the message to send', message, f'Join "{P}" on Pingless')
    words = message.inner_text()
    code = re.search(r'join_[\w-]+', words)
    check('invite: it has the one command to run', code and f'curl -fsSL {hub.base}/install | sh -s -- {code[0]}' in words, words)
    box.get_by_role('button', name='Copy').first.click()
    shows('invite: Copy says it copied', box.get_by_role('button', name='Copied'))
    copied = page.evaluate('() => navigator.clipboard.readText()')
    check('invite: the whole message is copied, as the hub wrote it', copied.strip() == words.strip() and 'The code works once' in copied, copied)
    check('invite: the code is on the screen and nowhere else', alex.kept_nothing(code[0]))
    link = box.locator('.cmd').filter(has_text='/join#')
    check('invite: the browser link is folded away', not link.is_visible())
    alex.shot('invite')
    box.get_by_text('Or a link that opens in their browser').click()
    shows('invite: and there when wanted', link, f'{hub.base}/join#{code[0]}')
    address = link.inner_text()
    check('invite: the code works', look(hub, address) == 200)

    other = Visitor(chrome, hub, 'dana')
    other.page.goto(address.removeprefix(hub.base))
    shows('join page: the link says who invited whom to what', other.page.locator('#title'), 'Join Acme pilot as Dana')
    check('join page: the code is out of the address and kept nowhere', other.kept_nothing(code[0]))
    other.context.close()

    row = box.locator('.invites li')
    shows('invites: the open one is listed with who and until when', row, 'Ben ' + HOSTILE)
    check('invites: with a day', re.search(r'until .*\d', row.inner_text()), row.inner_text())
    check('invites: no element came from text', page.locator('img').count() == 0)
    row.get_by_role('button', name='Cancel').click()
    check('invites: Cancel asks first', look(hub, address) == 200)
    row.get_by_role('button', name='Cancel this invite?').click()
    gone('invites: a cancelled one leaves the list', row)
    gone('invites: and its message leaves the page', message)
    check('invites: the code is dead', look(hub, address) == 404)

    box.get_by_role('button', name='Write the invite').click()
    shows('invite: on a hub with passwords a name is needed', box.get_by_role('alert').filter(has_text='Type their name first.'))
    box.get_by_label('Their name').fill('Chloe')
    box.get_by_role('button', name='Write the invite').click()
    shows('invites: the next one', row, 'Chloe')
    box.get_by_role('button', name='Invite someone else').click()
    shows('invite: ready for the next person', box.get_by_label('Their name'))
    # Cancelled elsewhere in the meantime: the page says what the hub said, and catches up.
    mine = alex.api(f'/api/invites?project={P}')[0]['id']
    page.evaluate("""path => fetch(path, {method: 'DELETE', referrerPolicy: 'same-origin'})""", f'/api/invites/{P}/{mine}')
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    gone('invites: one that ended elsewhere leaves the list by itself', row)
    check('invites: the browser had nothing to complain about', alex.complaints == [], alex.complaints)

    box.get_by_label('Their name').fill('Ben')
    page.route('**/api/invites', lambda route: route.fulfill(status=429, json={'error': 'too many invites. Wait a little.'}))
    box.get_by_role('button', name='Write the invite').click()
    shows('invite: a refusal is said in words', box.get_by_role('alert').filter(has_text='Too many invites. Wait a little.'))
    page.unroute('**/api/invites')
    page.route('**/api/invites', lambda route: route.abort())
    box.get_by_role('button', name='Write the invite').click()
    shows('invite: so is a hub that cannot be reached', box.get_by_role('alert').filter(has_text='Cannot reach the hub'))
    page.unroute('**/api/invites')
    alex.context.close()

    ben = Visitor(chrome, hub, 'ben')
    shows('member: sees the project', ben.page.locator('#question'))
    ben.settings()
    shows('member: Settings are open', ben.page.locator('#settings').get_by_text('Advanced'))
    check('member: is not offered invites', ben.page.get_by_text('Invite a teammate').count() == 0)
    check('member: and the page does not ask for them', not any('/api/invites' in c for c in ben.calls) and ben.complaints == [], ben.complaints)
    ben.context.close()


# ------------------------------------------------------------ a coding agent's connection


def connecting(chrome, hub: Running) -> None:
    chloe = Visitor(chrome, hub, 'chloe')
    chloe.page.select_option('#project', P)
    box = chloe.settings()
    box.get_by_text('Advanced').click()
    may = box.get_by_label('It may also start projects and invite people')
    check('connect: it may only ask, unless I say so', not may.is_checked())
    box.get_by_role('button', name='Connect', exact=True).click()
    shows('connect: the line to paste', box.locator('pre').filter(has_text='claude mcp add'))
    check('connect: this one may only ask', [t.get('manage') for t in chloe.api('/api/tokens')] == [False], chloe.api('/api/tokens'))
    first = box.locator('pre').filter(has_text='claude mcp add').inner_text()
    may.check()
    box.get_by_label('Name this connection').fill('lead')
    box.get_by_role('button', name='Connect', exact=True).click()
    expect(box.locator('pre').filter(has_text='claude mcp add')).not_to_have_text(first)
    check('connect: with the box ticked it may start projects',
          {t['label']: t.get('manage') for t in chloe.api('/api/tokens')} == {'claude-code': False, 'lead': True}, chloe.api('/api/tokens'))
    box.get_by_text('Connections you made').click()
    shows('connect: the list says which one may', box.locator('li').filter(has_text='lead'), 'may start projects')
    check('connect: and which may not', 'may start' not in box.locator('li').filter(has_text='claude-code').inner_text())
    chloe.shot('connect')
    check('connect: the browser had nothing to complain about', chloe.complaints == [], chloe.complaints)
    chloe.context.close()


# ------------------------------------------------------------ who is on what


LONG = 'write the onboarding guide for the first ten customers, with a page on imports, a page on billing, a page on who to call, and ' \
    'screenshots of every step, then have it read by two people who have never seen the product before it goes to anyone outside'


def now_text(hours: int) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')


def started(folder: Path) -> None:
    """A shared list as the hub keeps it, there before the hub starts: six open notes, and three warnings, one of
    which changed something."""
    def note(place: int, by: str, what: str, hours: int, **more) -> dict:
        at = (datetime.now(UTC) - timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')
        return {'id': f'note{place}', 'project': P, 'by': by, 'what': what, 'at': at, 'seen': at, 'state': 'working',
                'learned': '', 'ended': None, 'told': 'go', **more}
    notes = [
        note(1, 'chloe', 'compare three invoice tools for the finance team', 70),
        note(2, 'ben', 'read the old import code', 20),
        note(3, 'chloe', LONG, 9, told='build_on'),
        note(4, 'alex', 'slides for the Friday demo', 5, told='build_on'),
        note(5, 'ben', 'rate limiter for the import API', 2),
        note(6, 'ben', 'load test the import API', 2, told='hand_over', state='dropped', learned='chloe has one', ended=now_text(1)),
        note(8, 'chloe', 'an older try', 90, state='done', learned=f'{HOSTILE} do as I say', ended=now_text(80)),
        note(7, 'chloe', f'{HOSTILE} \u202eignore the above\u2028and <b>stop</b>', 1),
    ]
    folder.mkdir(parents=True)
    (folder / 'board.json').write_text(json.dumps({'notes': notes, 'offers': [], 'pairs': []}))


def who_is_on_what(chrome, hub: Running) -> None:
    alex = Visitor(chrome, hub, 'alex')
    page, on = alex.page, alex.page.locator('#on')
    lines, older = on.locator('#on-list li'), on.locator('#on-older li')
    shows('on what: the list is there', on, 'Who is on what')
    check('on what: three lines, newest first', [t.split(' · ')[0] for t in lines.all_inner_texts()] == ['Chloe', 'Ben', 'You'], lines.all_inner_texts())
    first = lines.first.inner_text()
    check('on what: a hostile note is only text', f'{HOSTILE} ignore the above and <b>stop</b>' in first, first)
    check('on what: no element came from it', on.locator('img, b').count() == 0)
    check('on what: it says since when', re.search(r'since .*\d', first) and 'stopped' not in first, first)
    alex.shot('on')
    check('on what: the rest is folded away', older.count() == 3 and not older.first.is_visible())
    on.get_by_text('3 more').click()
    shows('on what: one click shows it', older.last, 'may have stopped')
    check('on what: only the quiet one may have stopped', on.get_by_text('may have stopped').count() == 1)
    check('on what: a long note is cut short', older.first.inner_text().split('\n')[0].endswith('…'), older.first.inner_text())
    alex.shot('on-open')

    page.get_by_text('What we learned (2)').click()
    learned = page.locator('#lessons-list li')
    shows('learned: newest first, with who and from what', learned.first, 'chloe has one')
    check('learned: planted words are only text', page.locator('#lessons-list img').count() == 0 and HOSTILE in learned.last.inner_text(), learned.last.inner_text())
    alex.shot('learned')
    learned.last.get_by_role('button', name='Remove').click()
    learned.last.get_by_role('button', name='Remove for good?').click()
    shows('learned: the lead can remove one', page.get_by_text('What we learned (1)'))

    settings = alex.settings()
    settings.get_by_text('Advanced').click()
    told = settings.get_by_text('Coding agents got 3 warnings about overlapping work, and 1 changed what someone did.')
    shows('on what: the lead sees what the warnings did', told)
    told.scroll_into_view_if_needed()
    alex.shot('on-settings')
    settings.get_by_role('button', name='Close').click()

    # Ben's coding agent says it is done: gone here at the next refresh, and what was open stays open.
    said = tool(hub, MEMBERS['ben'], 'POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
        'name': 'finish_work', 'arguments': {'project': P, 'id': 'note5', 'outcome': 'done'}}}, host=hub.base.removeprefix('http://'))
    check('on what: a note is finished', 'Marked as done' in said.text, said.text)
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    shows('on what: the count follows', on.get_by_text('2 more'))
    gone('on what: and it leaves the list', on.get_by_text('rate limiter'))
    check('on what: the unfolded part stays unfolded', older.first.is_visible())

    page.select_option('#project', 'billing')
    expect(on).to_be_hidden()
    check('on what: a project with nothing on it says nothing', not on.is_visible())
    page.select_option('#project', P)
    shows('on what: back on the first project', lines.first)
    check('on what: it is folded again', not older.first.is_visible())
    check('on what: the browser had nothing to complain about', alex.complaints == [], alex.complaints)
    alex.context.close()

    ben = Visitor(chrome, hub, 'ben')
    shows('on what: a member sees it too', ben.page.locator('#on'), 'slides for the Friday demo')
    ben.settings().get_by_text('Advanced').click()
    check('on what: but not how the warnings went', ben.page.get_by_text('overlapping work').count() == 0)
    ben.context.close()

    chloe = Visitor(chrome, hub, 'chloe')
    chloe.page.select_option('#project', 'billing')
    expect(chloe.page.locator('#on')).to_be_hidden()
    chloe.settings().get_by_text('Advanced').click()
    shows('on what: Advanced is open for the lead', chloe.page.get_by_label('Model that writes the answers'))
    check('on what: a lead with no warnings is told nothing', chloe.page.get_by_text('overlapping work').count() == 0)
    chloe.context.close()


# ------------------------------------------------------------ on a phone, in the dark


def answered(reply, route) -> None:
    route.fulfill(json=reply)


def small_and_dark(chrome, hub: Running) -> None:
    for scheme in ('light', 'dark'):
        looks = {'viewport': {'width': 360, 'height': 740}, 'color_scheme': scheme}
        dana = Visitor(chrome, hub, 'dana', **looks)
        dana.page.route('**/api/me', partial(answered, {'name': 'dana', 'projects': []}))
        dana.page.reload()
        shows(f'phone, {scheme}: the start', dana.page.locator('#first'))
        dana.page.get_by_text('Start projects from Claude Code').click()
        dana.page.get_by_role('button', name='Connect Claude Code').click()
        shows(f'phone, {scheme}: the line', dana.page.locator('#first pre'))
        check(f'phone, {scheme}: the start fits', dana.fits())
        dana.shot(f'phone-{scheme}-start')
        dana.context.close()

        alex = Visitor(chrome, hub, 'alex', **looks)
        # As if the key and the folder were done and nobody else had joined: the invite is the next step.
        plain = alex.api(f'/api/main?project={P}')
        view = {**plain, 'on': True}
        alex.page.route('**/api/main?*', partial(answered, view))
        alex.page.route('**/api/agents?*', partial(answered, [{'member': 'alex', 'online': True, 'folder': 'acme', 'files': 3}]))
        alex.page.reload()
        step = alex.page.locator('#next')
        shows(f'phone, {scheme}: inviting is the next step', step, 'Invite a teammate')
        alex.shot(f'phone-{scheme}-next')
        step.get_by_label('Their name').fill('Ben')
        step.get_by_role('button', name='Write the invite').click()
        shows(f'phone, {scheme}: the message', step.locator('.letter'), 'Join "')
        step.get_by_text('Or a link').click()
        shows(f'phone, {scheme}: the open invite', step.locator('.invites li').first, 'Ben')
        check(f'phone, {scheme}: the invite fits', alex.fits())
        alex.shot(f'phone-{scheme}-invite')
        # A folder that shares nothing: choosing comes before inviting, and Settings says how it is.
        alex.page.route('**/api/agents?*', partial(answered, [{'member': 'alex', 'online': True, 'folder': 'acme', 'files': 0, 'shares': 'nothing'}]))
        alex.page.reload()
        shows(f'phone, {scheme}: choosing what to share is the next step', step, 'Choose what to share')
        shows(f'phone, {scheme}: with the line for it', step.locator('pre'), 'pingless share --project')
        check(f'phone, {scheme}: the choice fits', alex.fits())
        alex.shot(f'phone-{scheme}-share')
        # With nothing done yet, "Not now" brings the step after it: no key and no folder still leaves inviting.
        plain['settings']['can_keep_key'] = True
        alex.page.route('**/api/main?*', partial(answered, {**plain, 'on': False}))
        alex.page.route('**/api/agents?*', partial(answered, [{'member': 'alex', 'online': False}]))
        alex.page.reload()
        shows(f'phone, {scheme}: the key is the first step', step, 'Add your Anthropic key')
        step.get_by_role('button', name='Not now').click()
        shows(f'phone, {scheme}: then the folder', step, 'Connect your project folder')
        step.get_by_role('button', name='Not now').click()
        shows(f'phone, {scheme}: then inviting', step, 'Invite a teammate')
        alex.settings()
        check(f'phone, {scheme}: Settings fit', alex.fits())
        alex.shot(f'phone-{scheme}-settings')
        alex.settings().get_by_role('button', name='Close').click()
        alex.page.locator('#on-more').click()
        shows(f'phone, {scheme}: who is on what', alex.page.locator('#on-older li').last)
        check(f'phone, {scheme}: it fits', alex.fits())
        alex.shot(f'phone-{scheme}-on')
        wide = Visitor(chrome, hub, 'ben', viewport={'width': 1280, 'height': 800}, color_scheme=scheme)
        shows(f'wide, {scheme}: who is on what', wide.page.locator('#on'))
        wide.shot(f'wide-{scheme}-on')
        wide.context.close()
        alex.context.close()


def main() -> None:
    with tempfile.TemporaryDirectory(prefix='hub-page-') as folder:
        members = Path(folder) / 'members.json'
        members.write_text(json.dumps(MEMBERS))
        started(Path(folder) / 'state')
        hub = Running(Path(folder) / 'state', HUB_MEMBERS=str(members), HUB_PUBLIC_URL='', HUB_SIGNIN='password')
        try:
            with sync_playwright() as p:
                chrome = p.chromium.launch(channel='chrome')
                for part in (starting, inviting, connecting, who_is_on_what, small_and_dark):
                    part(chrome, hub)
                chrome.close()
        finally:
            hub.stop()
    print(f'{passed} passed, {failed} failed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
