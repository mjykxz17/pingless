"""What a project's lead can do: start a project, say what it is for, and invite people.

The hub's page (hub.py) and the tools of a coding agent (mcp_door.py) both come through here, so the
two cannot differ. Who may use which way in is settled there; who leads a project is settled here and
below (accounts.py, main_agent.py). A problem is main_agent.Refused: an HTTP status and a sentence.

An invite is one message, which the lead sends to the person themselves. It goes to a coding agent on
that person's machine, so nothing that anyone typed is in it: only the project's name, which has one
plain shape, this hub's address and the code. Who it is meant for stays with the lead.
"""

from accounts import DAY_S, INVITE_TTL_S, Accounts
from live import Budget, seconds
from main_agent import MainAgent, Refused, clean_brief


MAX_DECISIONS_SHOWN = 10  # in the brief that every new session reads
# A coding agent can be talked into things by what it reads. This is the most invites it can make for
# one person in an hour.
INVITES_BY_TOKEN = (10, 60 * 60)

WHY_NOT = {
    'taken': (409, 'A project with that name exists already. Pick another name.'),
    'limit': (409, 'You lead as many projects as one person can.'),
    'name': (400, 'A project name is 2 to 32 characters: lower-case letters, digits, "_", "." or "-".'),
}

MESSAGE = """\
Join "{project}" on Pingless. It lets our coding agents ask each other who is doing what, so we do not do the same work \
twice or have to ping each other. Paste this whole message into your coding agent, with your project folder open.{tailscale}

Connect this folder to my team's Pingless hub. If you are in my home folder, stop and ask me which project folder to \
use. Otherwise tell me which folder this is, and run this there:

    curl -fsSL {url}/install | sh -s -- {code}

What it does: installs one small program (~/.local/bin/pingless) that starts when I log in. It reads this folder only \
and never changes it. Nothing in it is shared at first: the program lists what teammates could ask about. Show me that \
list, ask me whether to share all of it, only some of it or nothing for now, and then run the command it gives for what I \
chose. Do not choose for me. Once something is shared, when a teammate asks about the work here, the lines that match go to our hub, and may go to \
Anthropic to write the answer. It leaves out what looks like a password or key. It also adds two steps to my \
Claude Code and Codex settings, at the start of a session and before each message, so they check with the team before new \
work and tell me what teammates left for me. It never reads my messages. Claude Code may run `pingless check`, `ask`, `done` \
and `drop` without asking me. One sentence on what I am working on, and one on what was learned if I add it, go on a list my \
team can see, and may go to Anthropic to be compared with other work. What was learned stays there if I leave. If my Mac asks to let pingless read the folder, I will click Allow.
To stop and disconnect: ~/.local/bin/pingless remove {project}
The code works once, for one person, for {days} days from when it was made."""
NEEDS_TAILSCALE = (
    '\nYou need the Tailscale app (tailscale.com/download), signed in. If the command cannot find the hub, Tailscale is '
    'off or the hub is not shared with you yet: ask me.'
)
# Only the lead can do this, so it is not in the message.
SHARE_FIRST = 'First make sure they can reach the hub: they are on your tailnet, or you share the hub\'s machine with them in Tailscale.'


class Leads:
    def __init__(self, accounts: Accounts, main_agent: MainAgent, url: str, tailscale: bool = False) -> None:
        self.accounts, self.main_agent, self.url, self.tailscale = accounts, main_agent, url, tailscale
        self._by_token = Budget(*INVITES_BY_TOKEN)

    def create(self, me: str, project, goal='', not_doing='') -> dict:
        """Start a project, which I then lead. The brief is checked first: a goal that is refused
        leaves no project behind."""
        goal, not_doing = clean_brief(goal, not_doing)
        project = '-'.join(project.lower().split()) if isinstance(project, str) else ''  # "Acme Pilot" is acme-pilot
        made = self.accounts.create_project(me, project)
        if not made['ok']:
            raise Refused(*WHY_NOT[made['error']])
        if goal or not_doing:
            self.main_agent.set_brief(me, made['id'], goal, not_doing)
        return {'id': made['id']}

    def set_objective(self, me: str, project, goal=None, not_doing=None) -> None:
        """Change the goal, what the project is not doing, or both. None leaves that part as it was."""
        if goal is None and not_doing is None:
            raise Refused(400, 'Say what to change: the goal, or what the project is not doing.')
        now = self.main_agent.overview(me, project)
        self.main_agent.set_brief(
            me, project, now['goal'] if goal is None else goal, now['not_doing'] if not_doing is None else not_doing,
        )

    def invite(self, me: str, project, whom='', by_token: bool = False) -> dict:
        """A code for one person, and the message that carries it. `first` is what the lead has to do before
        it works, if anything. `by_token`: a coding agent asked for it."""
        if by_token and (wait := self._by_token.wait(me)):
            raise Refused(429, f'That is a lot of invites in one hour. Try again in {-(-seconds(wait) // 60)} minutes.')
        made = self.accounts.invite(me, project, whom)
        if made is None:
            raise Refused(404, 'Only the lead of that project can invite people to it.')
        if by_token:
            self._by_token.spend(me)
        return {
            'id': made['id'], 'for': made['for'], 'expires': made['expires'], 'expires_in': int(INVITE_TTL_S),
            # The code rides after the "#": a browser never sends that part to any server, so the code
            # is in no log on the way, and the join page takes it out of the address bar at once.
            'link': f'{self.url}/join#{made["code"]}',
            'first': SHARE_FIRST if self.tailscale else '',
            'message': MESSAGE.format(
                project=project, url=self.url, code=made['code'], days=INVITE_TTL_S // DAY_S,
                tailscale=NEEDS_TAILSCALE if self.tailscale else '',
            ),
        }

    def brief(self, me: str, project) -> dict:
        """What the lead wrote, for anyone on the project: the newest decisions first."""
        seen = self.main_agent.overview(me, project)
        return {
            **{k: seen[k] for k in ('project', 'lead', 'goal', 'not_doing')},
            'decisions': [{'text': d['text'], 'on': d['on']} for d in seen['decisions'][:MAX_DECISIONS_SHOWN]],
        }
