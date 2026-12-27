"""What the main agent runs on: the lead's model key, and a count of what it has cost today.

The key
-------
A project's lead gives the hub a model key so that the main agent can work when nobody's machine
is on. It is kept encrypted (Fernet, from `cryptography`) in <state>/main/keys.json. What opens it
is a master key in a file OUTSIDE the state folder, which the hub is told about in one of two ways:

    HUB_MASTER_KEY_FILE=/path/to/file      made on first use, readable by this user only
    systemd: LoadCredential=master-key:... the file systemd hands the service (made by hand)

With neither, the hub keeps no keys and says so. What this protects against: a copy of the state
folder, a backup, a file read by mistake. What it cannot: someone who runs code as the hub, or is
root on the machine; they can read both. So the lead should give a key of its own with a spending
limit set at the provider.

A lead has one key, used for every project they lead, kept under "@" and their name. That name is
inside what is encrypted and is checked on the way out, so a key copied from one person's entry to
another's does not open there. The key is never sent back to anyone: the
page gets its last four characters and who added it.

The count
---------
Providers limit spending by the month; the daily limit is counted here. Before each model call the
most it could cost is set aside, and afterwards that is replaced by what it did cost. A call that
ends in doubt (a timeout, a restart half-way) stays counted in full. If the file cannot be read, no
model is called: not knowing what was spent is treated as having spent it all.

Money is counted in millionths of a dollar, so a price in dollars per million tokens is also the
price of one token.
"""

import json
import os

from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from live import load_or_set_aside, now, store


def master_key(state_dir: Path, environ=os.environ) -> MultiFernet | None:
    """What opens the stored keys, or None if this hub has not been set up to keep any.

    The file holds one key a line: the first one locks, all of them open, so a master key can be
    replaced by putting a new line on top."""
    named = environ.get('HUB_MASTER_KEY_FILE')
    if named:
        path = Path(named).expanduser().resolve()
        if path.is_relative_to(Path(state_dir).resolve()):
            raise SystemExit(
                'HUB_MASTER_KEY_FILE is inside the state folder. Keep it somewhere else: '
                'a copy of the state folder would carry the keys and what opens them.'
            )
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # O_EXCL and the mode in one step: never there for a moment with other permissions.
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as fresh:
                fresh.write(Fernet.generate_key() + b'\n')
    elif folder := environ.get('CREDENTIALS_DIRECTORY'):
        path = Path(folder) / 'master-key'
        if not path.exists():
            return None
    else:
        return None
    try:
        return MultiFernet([Fernet(line) for line in path.read_bytes().split()])
    except (OSError, ValueError):
        # Not the file's contents, not even in part: only where it is.
        raise SystemExit(f'The master key in {path} cannot be read or is not a valid key.') from None


class Vault:
    """The leads' model keys. `get` is for the one place that calls the provider."""

    def __init__(self, state_dir: Path, master: MultiFernet | None) -> None:
        self._file, self._master = Path(state_dir) / 'keys.json', master
        self._kept: dict[str, dict] = load_or_set_aside(self._file, {})

    @property
    def can_keep(self) -> bool:
        return self._master is not None

    def entries(self) -> list[tuple[str, str, str]]:
        """What there is, without the keys: [(kept under, when, by whom)]."""
        return [(name, kept['at'], kept['by']) for name, kept in self._kept.items()]

    def put(self, name: str, key: str, by: str, at: str = '') -> None:
        box = self._master.encrypt(json.dumps({'project': name, 'key': key}).encode()).decode()
        self._kept[name] = {'box': box, 'last4': key[-4:], 'by': by, 'at': at or now()}
        self._save()

    def drop(self, name: str) -> None:
        if self._kept.pop(name, None):
            self._save()

    def get(self, name: str) -> str | None:
        kept = self._kept.get(name)
        if kept is None or self._master is None:
            return None
        try:
            inside = json.loads(self._master.decrypt(kept['box'].encode()))
        except (InvalidToken, ValueError):
            return None  # the master key changed, or the file was edited: the same as no key
        return inside['key'] if inside.get('project') == name else None

    def about(self, name: str) -> dict:
        """What the lead's page may show."""
        kept = self._kept.get(name)
        if kept is None or self.get(name) is None:
            return {'set': False}
        return {'set': True, 'last4': kept['last4'], 'by': kept['by'], 'at': kept['at']}

    def _save(self) -> None:
        store(self._file, self._kept)
        self._file.chmod(0o600)


def today() -> str:
    return datetime.now(UTC).strftime('%Y-%m-%d')


def count(value) -> int:
    if type(value) is not int or value < 0:  # a negative amount would be spending room nobody gave
        raise ValueError('not a count')
    return value


class Ledger:
    """Today's model spending for each project, and how many questions each person has asked it."""

    def __init__(self, state_dir: Path) -> None:
        self._file = Path(state_dir) / 'spend.json'
        self.broken = False
        self._days: dict[str, dict] = {}
        try:
            if self._file.exists():
                kept = json.loads(self._file.read_text())
                self._days = {
                    project: {
                        'day': str(d['day']), 'micro': count(d['micro']),
                        'by': {str(k): count(v) for k, v in d.get('by', {}).items()},
                        'asks': {str(k): count(v) for k, v in d['asks'].items()},
                    }
                    for project, d in kept.items()
                }
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            self.broken = True
            print(f'main agent: {self._file} cannot be read, so no model is called until it is repaired or removed', flush=True)

    def _today(self, project: str) -> dict:
        day = self._days.get(project)
        if day is None or day['day'] != today():
            day = self._days[project] = {'day': today(), 'micro': 0, 'by': {}, 'asks': {}}
        return day

    def spent(self, project: str) -> int:
        return self._today(project)['micro']

    def used_by(self, project: str, who: str) -> int:
        return self._today(project)['by'].get(who, 0)

    def reserve(self, project: str, who: str, most: int, cap: int) -> str | None:
        """Set aside the most a call could cost. The day it is counted on, or None if it does not fit.
        No await between the look and the count, so calls made together cannot both take the last of it."""
        day = self._today(project)
        if self.broken or day['micro'] + most > cap:
            return None
        day['micro'] += most
        day['by'][who] = day['by'].get(who, 0) + most
        store(self._file, self._days)
        return day['day']

    def settle(self, project: str, who: str, on: str, reserved: int, cost: int) -> None:
        """Replace what was set aside with what the call cost."""
        day = self._today(project)
        if day['day'] == on:  # past midnight, yesterday's count no longer matters
            day['micro'] = max(0, day['micro'] - reserved + cost)
            day['by'][who] = max(0, day['by'].get(who, 0) - reserved + cost)
            store(self._file, self._days)

    def asked(self, project: str, who: str, limit: int) -> bool:
        """Count one question from this person today. False once they are at the limit."""
        asks = self._today(project)['asks']
        if self.broken:
            return True  # the money is guarded above; a question that calls no model costs nothing
        if asks.get(who, 0) >= limit:
            return False
        asks[who] = asks.get(who, 0) + 1
        store(self._file, self._days)
        return True
