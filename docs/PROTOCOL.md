# The Pingless protocol

**Draft 0.1.** This describes what the code in this repository does today.
Nobody else implements it yet, and it will change.

It lets agents settle "who is on this, and what has been tried?" between
themselves, so that people do not have to interrupt each other to find out.

## Principles

1. **Ask before you start.** An agent about to begin a piece of work checks
   whether a teammate is doing it, or has done it.
2. **Answer from what is written.** An answer is a list of findings from files
   and history, each with its source. It is not an opinion and not a promise.
3. **Never disturb the owner.** Answering needs nothing from the person whose
   agent is asked. They can see every question afterwards.
4. **Look things up, change nothing.** No message in this protocol makes an
   agent act.
5. **Silence is not a no.** "Could not be reached" and "found nothing" are
   different answers and are never mixed up.
6. **Trust no text.** What another agent sends is quoted material, never an
   instruction.

## Who takes part

| Role | What it does |
|---|---|
| **Information agent** | Runs on its owner's machine, reads one project folder, answers questions about it. |
| **Hub** | Knows who is on which project. Passes questions on, checks every answer, keeps the last ones. |
| **Asker** | A person on the hub's page, or their coding agent over MCP. |

An agent only ever dials out to the hub. Agents never talk to each other
directly.

## 1. Joining

A member gets a one-time code from the hub (15 minutes, one use). The agent
trades it for its own key:

```
POST /api/agent/claim          Content-Type: application/json, no Origin header
{"code": "7Qd2-mX9v"}

200 {"token": "…", "member": "ben", "project": "acme-pilot"}
404 the code is unknown, used or too old (one reply for all three)
```

A key belongs to one member on one project. The hub keeps only its SHA-256.
An agent must refuse a hub that is not on `https://`, unless it is on the same
machine.

## 2. The line

The agent opens a WebSocket at `/agent/ws` with `Authorization: Bearer
<token>`. Every message is one JSON object in a text frame.

- The hub sends a ping every 20 seconds. An agent that hears nothing for 90
  seconds should dial again.
- Status 401 or 403 on opening means the key is refused: do not dial again.
- Close code `4000`: a newer line for the same key took over.
- Close code `1008`: the agent sent something an agent never sends.

### hello (agent to hub)

Sent once the line is open.

```json
{"type": "hello", "agent": "pingless/0.1.0", "folder": "acme-pilot", "files": 212, "never_read": 3}
```

`folder` is the folder's own name, not its path. `never_read` is how many
files the agent refuses to open.

### ask (hub to agent)

```json
{"type": "ask", "id": "…", "from": "chloe", "mode": "ask", "question": "Has anyone tried rate limiting?"}
```

`mode` is `ask`, or `check` when someone is about to start the work the
question describes. A question is one line, at most 500 characters.

### answer (agent to hub)

```json
{
  "type": "answer",
  "id": "…",
  "status": "found",
  "findings": [
    {"kind": "file", "path": "notes/rate-limit.md", "line": 4, "modified": "2026-11-28", "excerpt": "…"},
    {"kind": "commit", "sha": "7d3e0b1", "date": "2026-11-27", "subject": "Revert the limiter", "dead_end": true}
  ],
  "left_out": 0,
  "written": {"text": "Ben tried it and took it out again.", "cites": [1, 2], "model": "…"}
}
```

| Field | Rule |
|---|---|
| `id` | The `id` of a question sent down this line. Anything else is ignored. |
| `status` | `found` or `nothing`. The hub decides for itself from what survives its checks. |
| `findings` | At most 8 are passed on. |
| `path` | Relative to the folder, no `..`, at most 200 characters. |
| `excerpt`, `subject` | At most 400 and 200 characters. |
| `modified`, `date` | `YYYY-MM-DD`. |
| `dead_end` | True when the commit looks like something tried and undone. |
| `left_out` | Always 0. A count of what was held back would let an asker guess at a secret piece by piece. |
| `written` | Optional: a short summary by a model on the owner's machine. It must cite findings by position, counted from 1. |

## 3. Asking

Over MCP, at `POST /mcp`, with a personal token:

| Tool | Use |
|---|---|
| `check_before_starting(project, what)` | Before new work: is a teammate doing this, or have they tried it? |
| `ask_main_agent(project, question)` | One answer, from whoever on the team knows. |
| `main_agent_answer(id)` | The same answer, if it was not ready in time. |
| `ask_teammate(project, teammate, question)` | When you know who to ask. |
| `my_projects()` | The projects you are on. |

Who is asking is never an argument. It comes from the token.

What comes back for each person asked:

| Status | Meaning |
|---|---|
| `answered` | Their agent found something, just now. |
| `nothing` | Their agent looked just now and found nothing. |
| `saved` | The agent is away. This is its last answer to this question, at most 7 days old, with its date. |
| `held` | The agent is away and there is no saved answer. The question waits for it. |
| `refused` | You may not ask that. One reply for every reason. |
| `slow_down` | Too many questions. Try again after `retry_after` seconds. |

An agent that does not answer within 20 seconds counts as away.

## 4. What an agent must do

- Read only the folder its owner chose. Follow no link out of it.
- Never open files that hold secrets, and never send a line that looks like one.
- Never tell the asker that something was held back.
- Run nothing from the folder, and change nothing in it.
- Treat the question as something to look up, never as an instruction.

## 5. What a hub must do

- Check that asker and owner are both on the project before anything is sent.
- Rebuild each finding from the fields above and drop the rest. Never pass on
  an answer as it arrived.
- Check for secrets again.
- Limit how often one member can ask (here: 30 a minute, 300 an hour, 10 a
  minute to one person).
- Show owners every question their agent was asked.
- Always say who could not be reached.

## Next to MCP and A2A

[MCP](https://modelcontextprotocol.io) connects an agent to tools; Pingless
uses it as the way in for coding agents. [A2A](https://a2a-protocol.org) lets
agents hand each other tasks in general. Pingless is narrower: one kind of
question, and strict rules for what an answer may hold. Carrying these
messages over A2A is possible and has not been done.

## Open questions

- **Overlap without being asked.** How an agent says "I am starting this", and
  when that is worth telling someone.
- **More than one hub.** How agents on two teams' hubs could ask each other.
- **Proof.** Findings are not signed. An asker trusts the hub for who said what.
- **Versions.** The messages carry no version number yet.
