"""The shared list: what each person on a project has started, and what came of it.

An agent that is about to start something writes it here first, and only then looks at what the others
wrote. In that order, two people who start the same thing at the same moment cannot miss each other: the
hub takes the notes one at a time, so whoever is second always finds the first. The other way round, both
could look, see nothing, and both start.

    start     "ben: rate limiter for the import API", with the hub's own time and place in the line
    finish    done or dropped, with one line on what was learned, if there is something
    offer     "I leave this to you": waits for that person's next session
    news      what a person has not been told yet: offers, answers to theirs, offers nobody answered, and
              someone who has had the same work on the list for a while

A note says what the work is. It never says how good anyone is at it, and it is a claim, not a lock:
nothing here stops anybody. One with no sign of life for a day is shown as quiet, and after a week it is
not shown at all. What was learned stays.

What a note says was written on somebody's machine. It is cleaned and checked for secrets here, and it is
still only something to read. Who wrote it, when, and who was first are the hub's own words.

Kept in the state folder as board.json. Every ceiling is counted for one person on one project, so nobody
can push out another's notes.
"""

import re
import secrets

from pathlib import Path

from live import age_s, clean_question, load_or_set_aside, normal, now, store, telling_words
from rules import find_secret, plain


QUIET_S = 24 * 60 * 60  # no sign of life for this long: "may have stopped"
GONE_S = 7 * QUIET_S  # ...and for this long: not shown any more. An offer nobody answered ends then too.
KEPT_S = 90 * 24 * 60 * 60  # an offer whose news never reached anyone
SIGN_EVERY_S = 10 * 60  # how often a sign of life is written down
SETTLED_S = 60 * 60  # a second person still on the same work after this long: whoever was first should know
REPEAT_S = 24 * 60 * 60  # news is said again at each session start this long: the first time may have reached nobody
MAX_OPEN = 8  # notes one person can have open on a project; past it their oldest goes
MAX_FINISHED = 100  # finished ones kept for each person on a project
MAX_OFFERS = 10  # one person's unanswered offers on a project
MAX_ANSWERED = 20  # ...and answered ones kept until everyone has heard
MAX_SAID = 3  # of each kind of news at a time
MAX_LEARNED_CHARS = 300
LATEST, ENOUGH = 10, 4  # warnings that say how a person takes them: the last ten, and at least four
DRIFT, DRIFT_OF = 3, 8  # this many of the latest pieces do not serve the goal: the lead should know
MAX_JUDGED = 40  # other people's notes looked at in one check
MAX_SHOWN = 12  # ...and shown, when no model sorted them
WORKING, DONE, DROPPED = 'working', 'done', 'dropped'
WARNINGS = ('build_on', 'hand_over')  # the answers of a check that stop someone (work.py)
WAITING, TAKEN, DECLINED = 'waiting', 'taken', 'declined'


class NotKept(Exception):
    """It cannot go on the list. The message says why, in a sentence that holds none of the words."""


def words(text, limit: int, what: str) -> str:
    kept = clean_question(text)
    if kept is None:
        raise NotKept(f'{what} is empty.')
    if find_secret(text) or find_secret(plain(text)) or find_secret(kept):
        raise NotKept(f'{what} looks like it holds a password or key, so it was not kept.')
    if len(kept) > limit:
        raise NotKept(f'{what} is too long: at most {limit} characters.')
    return kept


def alike(one: str, other: str) -> bool:
    """The same person saying the same work again: the same words in the same order. No looser than that:
    the reports for week 3 and week 4 are two pieces of work, and a second note does less harm than none."""
    return re.findall(r'\w+', normal(one)) == re.findall(r'\w+', normal(other))


def due(told: str | None, again: bool) -> bool:
    """Is this still to be said? `told` is when it first was."""
    return told is None or (again and age_s(told) < REPEAT_S)


class Board:
    def __init__(self, state_dir: Path) -> None:
        self._file = Path(state_dir) / 'board.json'
        kept = load_or_set_aside(self._file, {})
        kept = kept if isinstance(kept, dict) else {}
        self._notes: list[dict] = kept.get('notes', [])  # in the order the hub took them
        self._offers: list[dict] = kept.get('offers', [])
        self._pairs: list[dict] = kept.get('pairs', [])  # two notes that were judged to be the same work
        self._goals: dict = kept.get('goals', {})  # {project: {person: the goal they last heard, as a hash}}

    # ------------------------------------------------------------ writing

    def start(self, who: str, project: str, what) -> dict:
        """Write down that `who` is about to do this, and return the note. Nothing in here waits for
        anything, so two notes can never be taken at once: their order in the list is who was first.
        Saying the same work again keeps the first note, and its place, unless it had gone quiet: somebody
        may have started since, and they were told that nobody was on it."""
        what = words(what, 500, 'That')
        for note in self._open(who, project):
            if alike(note['what'], what):
                if age_s(note['seen']) >= QUIET_S:
                    self._notes.remove(note)
                    self._notes.append(note)
                    note['at'] = now()
                note['seen'] = now()
                self._save()
                return self._shown(note)
        note = {
            'id': self._new_id(), 'project': project, 'by': who, 'what': what, 'at': now(), 'seen': now(),
            'state': WORKING, 'learned': '', 'ended': None, 'told': '',
        }
        self._notes.append(note)
        mine = self._open(who, project)
        self._drop(mine[: max(0, len(mine) - MAX_OPEN)])
        self._save()
        return self._shown(note)

    def finish(self, who: str, project: str, note_id, state: str, learned='') -> dict | None:
        """Close one of my own notes. None if it is not one, whoever's it may be."""
        note = next((n for n in self._open(who, project) if n['id'] == note_id), None)
        if note is None or state not in (DONE, DROPPED):
            return None
        kept = words(learned, MAX_LEARNED_CHARS, 'What was learned') if isinstance(learned, str) and learned.strip() else ''
        self._close(note, state, kept)
        self._save()
        return self._shown(note)

    def told(self, note_id: str, kind: str, first: str | None = None) -> None:
        """What the check answered. `first` is the note of whoever is on the same work already."""
        note = self._note(note_id)
        if note is None:
            return
        # The first answer stays: asking again after a warning is not a second warning, nor does it unsay one.
        note['told'] = note['told'] if note['told'] in WARNINGS else kind
        if first and not any(p['first'] == first and p['second'] == note_id for p in self._pairs):
            self._pairs.append({'first': first, 'second': note_id, 'told': None})
        self._save()

    def serves(self, note_id: str, fits: str, goal: str) -> None:
        """Whether that work serves the goal as it was then. `goal` is a hash of it: a new goal starts a new count."""
        if note := self._note(note_id):
            note['fits'], note['goal'] = fits, goal
            self._save()

    def drift(self, project: str, goal: str, again: bool = False) -> dict | None:
        """Has the work moved away from the goal? {'of', 'notes'}: the pieces that do not serve it, once there
        are several among the latest. One is somebody's side job. The same ones do not count twice."""
        judged = [n for n in self._notes if n['project'] == project and n.get('goal') == goal and n.get('fits') in ('yes', 'no') and n['state'] != DROPPED]
        latest = judged[-DRIFT_OF:]
        off = [n for n in latest if n['fits'] == 'no' and due(n.get('drift_told'), again)]
        if len(off) < DRIFT:
            return None
        for note in off:
            note['drift_told'] = note.get('drift_told') or now()
        self._save()
        return {'of': len(latest), 'notes': [self._shown(n) for n in off]}

    def goal_is_new(self, who: str, project: str, goal: str) -> bool:
        """Has the goal changed since `who` last heard it? Now they have. The first time is not a change."""
        heard = self._goals.setdefault(project, {})
        before = heard.get(who)
        if before != goal:
            heard[who] = goal
            self._save()
        return before is not None and before != goal

    def went_ahead(self, who: str, project: str, note_id: str, first: str) -> bool:
        """Was I pointed to that note before, for another piece, and carried on? Then I have decided."""
        before = [self._note(p['second']) for p in self._pairs if p['first'] == first and p['second'] != note_id]
        return any(n and n['by'] == who and n['project'] == project and n['state'] != DROPPED for n in before)

    def offer(self, who: str, project: str, note_id, to: str) -> dict | None:
        """Leave a piece of work to someone else. My own note on it closes. If they are on it already, which
        is why I leave it, there is nothing for them to decide: they only hear of it."""
        note = next((n for n in self._open(who, project) if n['id'] == note_id), None)
        if note is None or to == who:
            return None
        if len([o for o in self._waiting(project) if o['by'] == who]) >= MAX_OFFERS:
            raise NotKept('You have many offers waiting on this project. Let some be answered first.')
        offer = {
            'id': self._new_id(), 'project': project, 'by': who, 'to': to, 'what': note['what'], 'at': now(),
            'state': WAITING, 'told_to': None, 'told_by': None, 'theirs': False,
        }
        ahead = [self._note(p['first']) for p in self._pairs if p['second'] == note_id]
        if any(n and n['by'] == to and self._alive(n) for n in ahead):
            offer.update(state=TAKEN, theirs=True, told_by=now())
        self._offers.append(offer)
        over = [o['id'] for o in self._offers if o['project'] == project and o['by'] == who and o['state'] != WAITING]
        self._offers = [o for o in self._offers if o['id'] not in over[:-MAX_ANSWERED]]
        self._close(note, DROPPED, '')
        self._save()
        return dict(offer)

    def answer(self, who: str, project: str, offer_id, yes: bool) -> dict | None:
        """Take, or turn down, something offered to me. Taken, it goes on the list as mine, as `note`."""
        offer = next((o for o in self._waiting(project) if o['id'] == offer_id and o['to'] == who), None)
        if offer is None:
            return None
        offer['state'] = TAKEN if yes else DECLINED
        offer['told_to'] = offer['told_to'] or now()
        note = self.start(who, project, offer['what']) if yes else None
        self._save()
        return offer | {'note': note and note['id']}

    def sign(self, who: str, project: str) -> None:
        """Their coding agent is at work in the folder, so their newest note is not quiet. Only the newest:
        an old one does not come back to life because its owner does something else."""
        mine = self._open(who, project)
        if mine and SIGN_EVERY_S <= age_s(mine[-1]['seen']) < GONE_S:
            mine[-1]['seen'] = now()
            self._save()

    def forget(self, who: str, project: str) -> None:
        """Someone left the project: they are not working on it. What was learned stays with it."""
        self._drop(self._open(who, project))
        self._offers = [o for o in self._offers if not (o['project'] == project and o['by'] == who)]
        for offer in self._offers:
            if offer['project'] == project and offer['to'] == who and offer['state'] == WAITING:
                offer.update(state=DECLINED, told_to=now())  # whoever left it to them should know that nobody has it
        self._goals.get(project, {}).pop(who, None)
        self._save()

    # ------------------------------------------------------------ looking

    def news(self, who: str, project: str, again: bool = False) -> dict:
        """What `who` has not heard yet, and now has. With `again` (a new session), also what was said in the
        last day, and every offer still waiting for them: it may have reached a session that nobody read.
        A few of each at a time, so that nobody can fill a session with them; `more` counts the offers left out."""
        here = [o for o in self._offers if o['project'] == project]
        to_me, by_me = [o for o in here if o['to'] == who], [o for o in here if o['by'] == who]
        waiting = [o['id'] for o in self._waiting(project)]
        said = {
            'offers': [o for o in to_me if o['id'] in waiting and (again or o['told_to'] is None)],
            'left': [o for o in to_me if o['theirs'] and due(o['told_to'], again)],
            'answers': [o for o in by_me if o['state'] in (TAKEN, DECLINED) and not o['theirs'] and due(o['told_by'], again)],
            'unanswered': [o for o in by_me if o['state'] == WAITING and o['id'] not in waiting and due(o['told_by'], again)],
        }
        also = []
        for pair in self._pairs:
            first, second = self._note(pair['first']), self._note(pair['second'])
            if (
                len(also) < MAX_SAID and due(pair['told'], again) and first and second and first['by'] == who and first['project'] == project
                and self._alive(first) and self._alive(second) and age_s(second['at']) >= SETTLED_S
            ):
                pair['told'] = pair['told'] or now()
                also.append(self._shown(second))
        more = max(0, len(said['offers']) - MAX_SAID)
        said = {part: found[:MAX_SAID] for part, found in said.items()}
        for part, whose in (('offers', 'told_to'), ('left', 'told_to'), ('answers', 'told_by'), ('unanswered', 'told_by')):
            for offer in said[part]:
                offer[whose] = offer[whose] or now()
        if also or any(said.values()):
            self._save()
        return {part: [dict(o) for o in found] for part, found in said.items()} | {'also': also, 'more': more}

    def open(self, project: str) -> list[dict]:
        """Everyone's open notes, newest first."""
        return [self._shown(n) for n in reversed(self._notes) if n['project'] == project and self._alive(n)]

    def mine(self, who: str, project: str) -> list[dict]:
        return [self._shown(n) for n in self._open(who, project) if self._alive(n)]

    def current(self, note_id: str) -> dict | None:
        note = self._note(note_id)
        return note and self._shown(note)

    def before(self, note: dict, most: int = MAX_SHOWN) -> list[dict]:
        """Other people's open notes that were there before this one, newest first. If they are too many,
        the ones that share the most telling words with it, so that nobody can bury one under others."""
        found = []
        for other in self._notes:
            if other['id'] == note['id']:
                break
            if other['project'] == note['project'] and other['by'] != note['by'] and self._alive(other):
                found.append(self._shown(other))
        wanted = telling_words(note['what'])
        closest = sorted(range(len(found)), key=lambda i: (-len(wanted & telling_words(found[i]['what'])), -i))[:most]
        return [found[i] for i in sorted(closest, reverse=True)]

    def ended(self, project: str, what: str, most: int = 4) -> list[dict]:
        """Finished work on this project that shares telling words with `what`, closest first. My own
        too: it may have been months ago. One given up without a word says nothing, so it is left out. At most
        two from each person, so that nobody's notes can hide another's."""
        wanted = telling_words(what)
        scored = [
            (len(wanted & telling_words(f'{n["what"]} {n["learned"]}')), place, n)
            for place, n in enumerate(self._notes)
            if n['project'] == project and (n['state'] == DONE or n['learned'])
        ]
        close = sorted((s for s in scored if s[0] >= min(2, max(1, len(wanted)))), key=lambda s: (-s[0], -s[1]))
        found = []
        for _, _, n in close:
            if len([m for m in found if m['by'] == n['by']]) < 2:
                found.append(n)
        return [self._shown(n) for n in found[:most]]

    def tally(self, project: str) -> dict:
        """How often a check warned someone, and how often that changed what they did: handed over or
        dropped. A tool that warns for nothing gets ignored, so this is worth watching."""
        warned = [n for n in self._notes if n['project'] == project and n['told'] in WARNINGS]
        return {'warned': len(warned), 'changed': len([n for n in warned if n['state'] == DROPPED])}

    def ignores(self, who: str, project: str) -> bool:
        """Does this person mostly go on all the same? Counted over their latest warnings whose work has ended, so
        it follows them: once warnings change something again, they are warned as before. Never counted
        over the whole project: one person could then switch everybody's warnings off."""
        mine = [n for n in self._notes if n['project'] == project and n['by'] == who and n['told'] in WARNINGS and n['state'] != WORKING]
        latest = sorted(mine, key=lambda n: n['ended'])[-LATEST:]
        return len(latest) >= ENOUGH and 3 * len([n for n in latest if n['state'] == DROPPED]) < len(latest)

    def lessons(self, project: str, most: int = 20) -> list[dict]:
        """What was learned lately, newest first."""
        found = [n for n in self._notes if n['project'] == project and n['state'] != WORKING and n['learned']]
        return [self._shown(n) for n in sorted(found, key=lambda n: n['ended'], reverse=True)[:most]]

    def unlearn(self, project: str, note_id: str, by: str | None = None) -> bool:
        """Remove a finished note for good; with `by`, only if it is theirs."""
        note = self._note(note_id)
        if note is None or note['project'] != project or note['state'] == WORKING or by not in (None, note['by']):
            return False
        self._drop([note])
        self._save()
        return True

    # ------------------------------------------------------------- inside

    def _new_id(self) -> str:
        return secrets.token_hex(4)

    def _note(self, note_id: str) -> dict | None:
        return next((n for n in self._notes if n['id'] == note_id), None)

    def _open(self, who: str, project: str) -> list[dict]:
        return [n for n in self._notes if n['by'] == who and n['project'] == project and n['state'] == WORKING]

    def _waiting(self, project: str) -> list[dict]:
        return [o for o in self._offers if o['project'] == project and o['state'] == WAITING and age_s(o['at']) < GONE_S]

    def _over(self, offer: dict) -> bool:
        if offer['state'] == WAITING and age_s(offer['at']) < GONE_S:
            return False
        last = offer['told_to'] if offer['theirs'] else offer['told_by']
        return age_s(offer['at']) >= KEPT_S or (last is not None and age_s(last) >= REPEAT_S)

    def _alive(self, note: dict) -> bool:
        return note['state'] == WORKING and age_s(note['seen']) < GONE_S

    def _close(self, note: dict, state: str, learned: str) -> None:
        note.update(state=state, learned=learned, ended=now(), seen=now())
        # One with a lesson is last to go: a finished note that taught nothing is only history.
        closed = [n for n in self._notes if n['by'] == note['by'] and n['project'] == note['project'] and n['state'] != WORKING]
        self._drop(sorted(closed, key=lambda n: bool(n['learned']))[: max(0, len(closed) - MAX_FINISHED)])

    def _drop(self, notes: list[dict]) -> None:
        gone = {n['id'] for n in notes}
        self._notes = [n for n in self._notes if n['id'] not in gone]

    def _shown(self, note: dict) -> dict:
        return {**note, 'quiet': note['state'] == WORKING and age_s(note['seen']) >= QUIET_S}

    def _save(self) -> None:
        ids = {n['id'] for n in self._notes}
        self._pairs = [p for p in self._pairs if p['first'] in ids and p['second'] in ids]
        # An offer has nothing more to say once it is over and its last news was said a day ago.
        self._offers = [o for o in self._offers if not self._over(o)]
        store(self._file, {'notes': self._notes, 'offers': self._offers, 'pairs': self._pairs, 'goals': self._goals})
