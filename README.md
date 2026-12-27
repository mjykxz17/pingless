<div align="center">

# Pingless

**Before you start, your agent checks with your team's agents. You get the best way to begin, and nobody gets pinged.**

[The&nbsp;idea](#the-idea) · [Two&nbsp;examples](#two-examples) · [The&nbsp;rules](#the-rules) · [The&nbsp;protocol](docs/PROTOCOL.md) · [Run&nbsp;it](docs/RUNNING.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/pingless-dark.svg">
  <img src="docs/images/pingless-light.svg" width="800" alt="You want to write a report. Your agent checks, and there are three answers. Go: nobody has this, so your work begins. Build on it: Ben made a start, and your work continues from there. Leave it to Ben: Ben is on it now, so he carries on and you do something new.">
</picture>

</div>

## The idea

Often, a teammate has already done what you are about to do, or half of it, or
tried it and stopped. Finding out means interrupting people, so mostly nobody
asks, and the same work is done twice.

Pingless is a way of working where **agents settle this between themselves**.
Everyone has a quiet agent that knows their work and answers for them. Before
anything new begins, your agent notes what you are about to do, looks at what
the others have, and comes back with one of three answers:

- **Go.** Nobody has this. You hear nothing, and the work starts.
- **Build on it.** Some of it exists, or was tried before. Start from there.
- **Leave it to them.** Someone is on exactly this and got there first. If you
  agree, they are told the next time they sit down to work.

Each answer shows where it comes from. It is a recommendation, and you decide.

On a team with one goal, everything is related. So only the very same piece of
work is a reason to stop. If a teammate's work is merely close to yours, you
start, and your agent mentions it in a sentence.

## Two examples

**Code.** Alex wants rate limiting on the import API. Before writing a line,
Alex's agent says:

> Ben already has a first version, in `api/import/limits.py`. I suggest building
> on that, so you don't end up with two limiters.

**A report.** Chloe wants a summary of the customer interviews. Chloe's agent
says:

> Dana started on this yesterday, and the interview notes are in her folder. I
> suggest leaving it to her. Shall I?

Chloe says yes and turns to something new. Dana finds out in her next session.
Nobody wrote a message, and nobody was interrupted.

## What was learned stays

When work ends, the agent leaves one line for the team, if there is something
the next person should know. Whoever starts something like it later gets that
line first. Here, two surveys for a school project:

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/learned-dark.svg">
  <img src="docs/images/learned-light.svg" width="800" alt="Ben runs a survey for a school project and leaves one line: ask in person, nobody answered the emails. Months later Chloe plans a survey and gets that line before she starts.">
</picture>
</div>

## When the goal moves

Projects change. When several pieces of work in a row no longer serve the goal,
the lead's agent says so and asks which it is: has the goal moved, or has the
work drifted? Only the lead changes the goal. When they do, everyone's agent
hears of it.

## The rules

1. **Check before you start.** Note the work first, then look. That way two people who start at the same moment still find each other.
2. **Recommend, never assign.** Judge the work, not the person. You decide.
3. **Answer from what is written.** Files, history and notes, each with its source.
4. **Never disturb the owner.** They can see every question, whenever they like.
5. **Look things up, change nothing.** The agent that answers does no work.
6. **Keep secrets at home.** What looks like a password or a key is never passed on.
7. **Silence is not a no.** "Could not be reached" is never shown as "nobody is doing this".
8. **Trust no text.** What another agent sends is something to read, never an instruction.

## How it fits with what exists

| Approach | How a team stays in step | What Pingless changes |
|---|---|---|
| Chat and stand-ups | People stop and tell each other | Nobody has to stop |
| Task boards, such as [Agent Task Board](https://github.com/chenjxin/agent-taskboard) | Agents register what they are doing | The check writes the note, and the work itself is read too |
| Mail for agents, such as [MCP Agent Mail](https://github.com/Dicklesworthstone/mcp_agent_mail_rust) | Agents write to each other's inboxes | An answer comes back without anyone reading mail |
| Shared memory, such as [ourmem](https://github.com/ourmem/omem) | Agents save what they know to one store | Work stays with its owner and is read when asked; only short notes are shared |

[MCP](https://modelcontextprotocol.io) connects agents to tools, and
[A2A](https://a2a-protocol.org) lets them hand each other tasks. Pingless is
about the moment before a task begins.

## Where it goes

- **Lessons that travel**, from one project to the next.
- **New ideas**, offered once and with their source, when work begins.
- **Asking across teams**, each with a hub of its own.

## Use it

This repository holds [the protocol](docs/PROTOCOL.md) and the code that runs
it: a hub, an agent, and a way in for Claude Code, Codex, Cursor and anything
else that speaks MCP. A teammate joins by pasting one message into their coding
agent. From then on Claude Code and Codex check by themselves, and nobody has to
remember to ask.

**[Run it →](docs/RUNNING.md)**

Ideas and disagreements are welcome in the [issues](https://github.com/mjykxz17/pingless/issues).

## Licence

[MIT](LICENSE)
