"""Checks for hub/board.py: who started what, in which order, and what was learned.

    uv run hub/test_board.py
"""

import sys
import tempfile

from datetime import UTC, datetime, timedelta
from pathlib import Path

import board

from board import Board, NotKept


ACME, BILLING = 'acme-pilot', 'billing'
results: list[bool] = []


def check(name: str, ok, detail: object = '') -> None:
    results.append(bool(ok))
    print(f'{"ok  " if ok else "FAIL"}  {name}' + ('' if ok else f'\n      {detail}'))


def refused(work) -> str:
    try:
        work()
    except NotKept as why:
        return str(why)
    return ''


def aged(b: Board, note_id: str, **ago) -> None:
    """Make a note look as if its last sign of life was that long ago."""
    then = (datetime.now(UTC) - timedelta(**ago)).strftime('%Y-%m-%dT%H:%M:%SZ')
    next(n for n in b._notes if n['id'] == note_id)['seen'] = then


def order(folder: Path) -> None:
    b = Board(folder)
    a = b.start('alex', ACME, 'Add a rate limiter to the import API')
    c = b.start('ben', ACME, 'Rate limiting for the import API')
    check('two at the same moment: the second always sees the first', [n['by'] for n in b.before(c)] == ['alex'], b.before(c))
    check('...and the first is not told that the second was there before it', b.before(a) == [], b.before(a))
    check('everyone\'s are listed, newest first', [n['by'] for n in b.open(ACME)] == ['ben', 'alex'])
    again = b.start('alex', ACME, 'add a rate limiter to the import API!')
    check('saying the same work again keeps the first place', again['id'] == a['id'] and len(b.mine('alex', ACME)) == 1, again)
    weeks = [b.start('dana', ACME, f'Write the report for week {n}')['id'] for n in (3, 4)]
    check('a number apart is other work', weeks[0] != weeks[1] and len(b.mine('dana', ACME)) == 2)
    b.forget('dana', ACME)
    other = b.start('chloe', BILLING, 'Rate limiting for the import API')
    check('another project sees none of it', b.before(other) == [] and [n['by'] for n in b.open(BILLING)] == ['chloe'])
    check('it is all there after a restart, in the same order', [n['id'] for n in Board(folder)._notes] == [a['id'], c['id'], other['id']])


def endings(folder: Path) -> None:
    b = Board(folder)
    a = b.start('alex', ACME, 'Redis token bucket for rate limiting the export API')
    check('only its owner can close a note', b.finish('ben', ACME, a['id'], 'done') is None and len(b.mine('alex', ACME)) == 1)
    check('...on its own project', b.finish('alex', BILLING, a['id'], 'done') is None)
    check('...as done or dropped, and nothing else', b.finish('alex', ACME, a['id'], 'working') is None)
    secret = refused(lambda: b.finish('alex', ACME, a['id'], 'done', 'db_password: tangerine4821'))
    check('a lesson with a secret in it is refused, without repeating it', secret and 'tangerine' not in secret, secret)
    check('...and the note is still open', len(b.mine('alex', ACME)) == 1)
    b.finish('alex', ACME, a['id'], 'dropped', 'Staging has no Redis, so the limiter let everything through')
    later = b.start('ben', ACME, 'Rate limiting on the export API')
    found = b.ended(ACME, later['what'])
    check('finished work is no longer in the way, and its lesson is found',
          b.before(later) == [] and [(n['state'], n['learned'][:20]) for n in found] == [('dropped', 'Staging has no Redis')], found)
    check('...not for unrelated work', b.ended(ACME, 'Translate the welcome letter into French') == [])
    check('...and not on another project', b.ended(BILLING, later['what']) == [])
    for n in range(4):
        b.finish('mallory', ACME, b.start('mallory', ACME, f'Redis token bucket rate limiting export API {n}')['id'], 'done', 'never works')
    crowd = [n['by'] for n in b.ended(ACME, 'Redis token bucket rate limiting on the export API')]
    check('nobody can crowd out another\'s lesson', sorted(crowd) == ['alex', 'mallory', 'mallory'], crowd)
    check('a lesson can be taken back by its owner, and by whoever may remove any', not b.unlearn(ACME, a['id'], 'ben') and not b.unlearn(BILLING, a['id'])
          and all(b.unlearn(ACME, n['id'], 'mallory') for n in b.lessons(ACME) if n['by'] == 'mallory') and [n['by'] for n in b.lessons(ACME)] == ['alex'])
    check('...but not an open note', not b.unlearn(ACME, b.start('dana', ACME, 'Anything')['id']))
    check('a note cannot be closed twice', b.finish('alex', ACME, a['id'], 'done') is None)
    b.forget('ben', ACME)
    b.forget('alex', ACME)
    check('someone who left is not working on anything; the lesson stays', b.mine('ben', ACME) == [] and len(b.ended(ACME, later['what'])) == 1)


def ageing(folder: Path) -> None:
    b = Board(folder)
    old = b.start('alex', ACME, 'Write the kick-off agenda')
    aged(b, old['id'], hours=25)
    mine = b.start('ben', ACME, 'Agenda for the kick-off')
    check('a day without a sign of life: quiet, and still shown', [n['quiet'] for n in b.before(mine)] == [True])
    b.sign('alex', ACME)
    check('a sign of life brings it back', [n['quiet'] for n in b.before(mine)] == [False])
    aged(b, old['id'], days=8)
    check('a week: not shown at all', b.before(mine) == [])
    back = b.start('alex', ACME, 'Write the kick-off agenda')
    check('a forgotten note that comes back is behind whoever started since', back['id'] == old['id'] and [n['by'] for n in b.before(back)] == ['ben']
          and b.before(mine) == [], b.before(back))
    aged(b, old['id'], hours=25)
    newer = b.start('alex', ACME, 'Book the meeting room')
    aged(b, newer['id'], hours=1)
    b.sign('alex', ACME)
    check('an old note does not come alive because its owner does something else',
          [n['quiet'] for n in b.mine('alex', ACME)] == [True, False], b.mine('alex', ACME))


def moved(b: Board, part: str, key: str, **ago) -> None:
    """Move a time of every offer, note or pair back."""
    for one in getattr(b, part):
        if one.get(key):
            one[key] = (datetime.now(UTC) - timedelta(**ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


def offers(folder: Path) -> None:
    b = Board(folder)
    first = b.start('ben', ACME, 'Rate limiter for the import API')
    mine = b.start('alex', ACME, 'Slow down callers who send too many requests')
    b.told(mine['id'], 'hand_over', first['id'])
    check('someone on the same work a moment ago is not news yet: they may be about to leave it', b.news('ben', ACME)['also'] == [])
    check('only its owner can offer a note, and not to themselves',
          b.offer('chloe', ACME, mine['id'], 'ben') is None and b.offer('alex', ACME, mine['id'], 'alex') is None)
    left = b.offer('alex', ACME, mine['id'], 'ben')
    check('leaving it closes the note', b.mine('alex', ACME) == [] and left['what'] == mine['what'])
    check('...which is not a lesson, nor finished work', b.ended(ACME, mine['what']) == [])
    check('...and counts as a warning that changed something', b.tally(ACME) == {'warned': 1, 'changed': 1}, b.tally(ACME))
    check('left to someone who is on it already: they hear, with nothing to answer', len(b.news('ben', ACME)['left']) == 1
          and b.news('ben', ACME, again=True)['offers'] == [] and b.answer('ben', ACME, left['id'], True) is None and len(b.mine('ben', ACME)) == 1)
    moved(b, '_offers', 'told_to', hours=25)
    check('...for a day of session starts, and no longer', b.news('ben', ACME, again=True)['left'] == [])

    offer = b.offer('alex', ACME, b.start('alex', ACME, 'Order the badges')['id'], 'ben')
    check('nobody else hears of an offer', b.news('chloe', ACME)['offers'] == [])
    heard = [len(b.news('ben', ACME)['offers']) for _ in range(2)]
    check('its receiver hears once', heard == [1, 0], heard)
    check('...and again when a new session starts', len(Board(folder).news('ben', ACME, again=True)['offers']) == 1)
    check('only its receiver can answer, on its project', b.answer('chloe', ACME, offer['id'], True) is None and b.answer('ben', BILLING, offer['id'], True) is None)
    taken = b.answer('ben', ACME, offer['id'], True)
    check('taken, it is the receiver\'s, and they get its id', b.mine('ben', ACME)[-1]['what'] == 'Order the badges'
          and b.mine('ben', ACME)[-1]['id'] == taken['note'] and b.answer('ben', ACME, offer['id'], False) is None, taken)
    back = [[o['state'] for o in b.news('alex', ACME)['answers']] for _ in range(2)]
    check('the answer comes back, once', back == [['taken'], []], back)
    check('...and at a session start, in case nobody read it', len(b.news('alex', ACME, again=True)['answers']) == 1)

    b.offer('alex', ACME, b.start('alex', ACME, 'Rent the projector')['id'], 'ben')
    moved(b, '_offers', 'at', days=8)
    late = [[o['what'] for o in b.news('alex', ACME)['unanswered']] for _ in range(2)]
    check('an offer nobody answered ends, and whoever made it hears that nobody has the work', late == [['Rent the projector'], []]
          and b.news('ben', ACME, again=True)['offers'] == [], late)

    again = b.start('alex', ACME, 'Throttle the import endpoint')
    b.told(again['id'], 'hand_over', first['id'])
    next(n for n in b._notes if n['id'] == again['id'])['at'] = (datetime.now(UTC) - timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
    check('half an hour is not a decision: they may be at lunch', b.news('ben', ACME)['also'] == [])
    next(n for n in b._notes if n['id'] == again['id'])['at'] = (datetime.now(UTC) - timedelta(minutes=61)).strftime('%Y-%m-%dT%H:%M:%SZ')
    went = [[n['by'] for n in b.news('ben', ACME)['also']] for _ in range(2)]
    b.told(again['id'], 'hand_over', first['id'])
    went.append([n['by'] for n in b.news('ben', ACME)['also']])
    check('someone who still has the same work is news for whoever was first, once, however often they check', went == [['alex'], [], []], went)
    for n in range(30):
        back_and_forth = b.offer('dana', ACME, b.start('dana', ACME, 'Hot potato')['id'], 'eve')
        b.answer('eve', ACME, back_and_forth['id'], n % 2 == 0)
    check('answered offers do not pile up', len([o for o in b._offers if o['by'] == 'dana']) <= board.MAX_ANSWERED + 1)
    b.forget('dana', ACME)
    b.forget('eve', ACME)
    for n in range(board.MAX_OFFERS):
        b.offer('chloe', ACME, b.start('chloe', ACME, f'Piece {"abcdefghijk"[n] * 4} of the work')['id'], 'ben')
    check('nobody can be buried in offers', refused(lambda: b.offer('chloe', ACME, b.start('chloe', ACME, 'One piece more')['id'], 'ben')))
    some = b.news('ben', ACME, again=True)
    check('a few offers at a time, and how many more', (len(some['offers']), some['more']) == (3, 7), some)
    b.forget('ben', ACME)
    check('someone who leaves has no offers left, and whoever made them hears that nobody has the work',
          b.news('ben', ACME, again=True)['offers'] == [] and {o['state'] for o in b.news('chloe', ACME)['answers']} == {'declined'})
    while b.news('chloe', ACME)['answers']:
        pass
    moved(b, '_offers', 'told_by', days=2)
    b.sign('alex', ACME)
    b._save()
    check('what is over and said is not kept', b._offers == [], b._offers)


def listening(folder: Path) -> None:
    b = Board(folder)

    def warned(n: int, end: str) -> None:
        note = b.start('alex', ACME, f'Piece {"abcdefghijklmnopqrstuvwxyz"[n] * 5} of the work')
        b.told(note['id'], 'build_on')
        b.finish('alex', ACME, note['id'], end)

    seen = []
    for n in range(4):
        warned(n, 'done')
        seen.append(b.ignores('alex', ACME))
    check('warnings that are ignored raise the bar, but not after one or two', seen == [False, False, False, True], seen)
    check('...for that person only: nobody can switch off another\'s warnings', not b.ignores('ben', ACME))
    check('...on that project only', not b.ignores('alex', BILLING))
    for n in range(4, 8):
        warned(n, 'dropped')
    check('...until they change things again', not b.ignores('alex', ACME))
    b.told(b.start('ben', ACME, 'Something else')['id'], 'alongside')
    check('a mention is not a warning', b.tally(ACME)['warned'] == 8, b.tally(ACME))


def ceilings(folder: Path) -> None:
    b = Board(folder)
    kept = b.start('ben', ACME, 'Something of mine')
    subjects = ['apples', 'bridges', 'candles', 'dragons', 'engines', 'forests', 'gardens', 'harbours', 'islands', 'jungles', 'kettles']
    for subject in subjects:
        b.start('alex', ACME, f'Painting {subject} on the north wall')
    check('one person\'s notes push out only their own oldest',
          len(b.mine('alex', ACME)) == board.MAX_OPEN and 'kettles' in b.mine('alex', ACME)[-1]['what'] and b.mine('ben', ACME)[0]['id'] == kept['id'],
          [n['what'] for n in b.mine('alex', ACME)])
    for who in ('dana', 'eve'):
        for subject in subjects[: board.MAX_OPEN]:
            b.start(who, ACME, f'Painting {subject} on the south wall')
    same = b.before(b.start('chloe', ACME, 'Something of mine'))
    check('nobody can bury the note that was first under many others', len(same) == board.MAX_SHOWN and same[-1]['id'] == kept['id'], [n['what'] for n in same])
    check('a lesson that is too long is refused, not cut', refused(lambda: b.finish('ben', ACME, kept['id'], 'done', 'word ' * 80)))
    for bad in ('', '   ', None, 7, ['x']):
        check(f'nothing to write down: {bad!r}', refused(lambda bad=bad: b.start('alex', ACME, bad)))
    check('a secret is not written down', refused(lambda: b.start('alex', ACME, 'Use api_key = sk_live_51Hq8vK2eZvKYlo2C in the importer')))
    check('...nor is it in the file', 'sk_live' not in (folder / 'board.json').read_text())
    odd = b.start('chloe', ACME, 'Line one\nline two \u202ereversed\x1b[31m red')
    check('what is kept is one plain line', '\n' not in odd['what'] and '\x1b' not in odd['what'] and '\u202e' not in odd['what'], ascii(odd['what']))


def main() -> None:
    for part in (order, endings, ageing, offers, listening, ceilings):
        with tempfile.TemporaryDirectory() as folder:
            part(Path(folder))
    print(f'{sum(results)} passed, {len(results) - sum(results)} failed')
    sys.exit(not all(results))


if __name__ == '__main__':
    main()
