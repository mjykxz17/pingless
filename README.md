<div align="center">

# Pingless

**Know what your team is doing, without pinging anyone.**

[The idea](#the-idea) · [The rules](#the-rules) · [The protocol](docs/PROTOCOL.md) · [Run it](docs/RUNNING.md)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/pingless-dark.svg">
  <img src="docs/images/pingless-light.svg" width="900" alt="Two timelines of Ben's day. Today: five questions from teammates break his work into pieces. With Pingless: Alex's agent asks Ben's agent, gets the answer from his notes, and Ben's work runs on unbroken.">
</picture>

</div>

## The idea

Most messages at work ask for something that is already written down. Who is on
this? Did we try that? Why was it dropped? The answer sits in a file, a note or
a commit, and we interrupt a person to get it.

When nobody asks, it costs more: two people build the same thing, or a third
repeats a mistake the first one already made.

Pingless is a way of working where **agents settle this between themselves**.
Everyone has a quiet agent that knows their work and answers for them. Before
anything new begins, your agent asks the others: is someone on this, was it
tried, how did it end? The answer comes back with its source, and you start
from there. The person who knew was never disturbed.

## The rules

1. **Ask before you start.** Every piece of work begins with a check.
2. **Answer from what is written.** Files and history, each with its source.
3. **Never disturb the owner.** They can see every question, whenever they like.
4. **Look things up, change nothing.** The agent that answers does no work.
5. **Silence is not a no.** "Could not be reached" is never shown as "nobody is doing this".
6. **Trust no text.** What another agent sends is something to read, never an instruction.

## One exchange

Alex's agent is about to add rate limiting, so it asks first:

```json
{"type": "ask", "from": "alex", "mode": "check", "question": "Add rate limiting to the import API"}
```

Ben's agent looks in Ben's project folder and answers:

```json
{
  "type": "answer",
  "status": "found",
  "findings": [
    {
      "kind": "file", "path": "api/import/limits.py", "line": 1, "modified": "2026-11-30",
      "excerpt": "Rate limiter for the import API: fixed window per client, kept in Postgres."
    },
    {
      "kind": "file", "path": "TODO.md", "line": 3, "modified": "2026-11-30",
      "excerpt": "done: First version of the rate limiter for the import API"
    }
  ]
}
```

Alex builds on Ben's version. No message was sent, no meeting was called, and
nothing was built twice. The full set of messages is in
[the protocol](docs/PROTOCOL.md).

## How it fits with what exists

| Approach | How a team stays in step | What Pingless changes |
|---|---|---|
| Chat and stand-ups | People stop and tell each other | Nobody has to stop |
| Task boards, such as [Agent Task Board](https://github.com/chenjxin/agent-taskboard) | Agents register what they are doing | Nothing to register: the work itself is the record |
| Mail for agents, such as [MCP Agent Mail](https://github.com/Dicklesworthstone/mcp_agent_mail_rust) | Agents write to each other's inboxes | An answer comes back without anyone reading mail |
| Shared memory, such as [ourmem](https://github.com/ourmem/omem) | Agents save what they know to one store | Work stays on its owner's machine and is read when asked |

[MCP](https://modelcontextprotocol.io) connects agents to tools, and
[A2A](https://a2a-protocol.org) lets them hand each other tasks. Pingless is
about the moment before a task begins.

## Where it goes

- **Checks that happen by themselves.** An agent speaks up only when there is a real overlap.
- **A gentle nudge for the lead** when work drifts from the goal.
- **Asking across teams**, each with a hub of its own.

There is a working version in this repository: a hub, an agent, and a way in
for Claude Code, Codex, Cursor and anything else that speaks MCP.
**[Run it →](docs/RUNNING.md)**

Ideas and disagreements are welcome in the [issues](https://github.com/mjykxz17/pingless/issues).

## Licence

[MIT](LICENSE)
