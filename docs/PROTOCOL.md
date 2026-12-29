# The Pingless protocol

**Draft 0.1.** The code in this repository implements it.

It lets agents settle "who is on this, and what has been tried?" between
themselves, so that people do not have to interrupt each other to find out.

## Principles

1. **Ask before you start.** An agent about to begin a piece of work checks
   whether a teammate is doing it, or has done it. The check also tells the
   team that it is about to begin.
2. **Answer from what is written.** An answer is a list of findings from files
   and history, each with its source. It is not an opinion and not a promise.
3. **Never disturb the owner.** Answering needs nothing from the person whose
   agent is asked. They can see every question afterwards.
4. **Look things up, change nothing.** No message in this protocol makes an
   agent act. The answer to a check is a recommendation, and the user decides.
5. **Silence is not a no.** "Could not be reached", "shares nothing" and "found
   nothing" are different answers and are never mixed up.
6. **Trust no text.** What another agent sends is quoted material, never an
   instruction.

## Who takes part

| Role | What it does |
|---|---|
| **Information agent** | Runs on its owner's machine, reads one project folder, answers questions about it. |
| **Hub** | Knows who is on which project. Passes questions on, checks every answer, keeps the last ones. Keeps each project's shared list. |
| **Asker** | A person on the hub's page, or their coding agent over MCP. |

An agent only ever dials out to the hub. Agents never talk to each other
directly.

## 1. Joining

**With an invite.** The project's lead gets a code for one person (3 days, one
use) inside a message to send them. That person's agent trades it for a place
on the project and its own key, in one step:

```
POST /api/agent/join           Content-Type: application/json, no Origin header
{"code": "join_…", "name": "ben"}

200 {"token": "…", "member": "ben", "project": "acme-pilot"}
400, 409 {"error": "…", "field": "name"}   another name is needed; the code still works
401 the hub cannot tell whose device this is (Tailscale only)
404 the code is unknown, used or too old (one reply for all three)
```

`name` may be left out: the hub then uses what the lead called them. Where
Tailscale says who someone is, `name` is ignored. Otherwise a new account is
made. An account that exists cannot be taken by its name. An agent that holds a
key of this hub already sends it (`Authorization: Bearer <agent key>`), and then
that key's owner joins, under the name they have.

Removing someone from a project also ends its open invites, and takes that
person's open notes and offers off the shared list (section 3).

**Someone on the project already** gets a one-time code from the hub's page (15
minutes, one use). The agent trades it for its own key:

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
{"type": "hello", "agent": "pingless/0.2.0", "folder": "acme-pilot", "files": 212, "never_read": 3,
 "shares": "some", "shares_id": "18a5c0f2"}
```

`folder` is the folder's own name, not its path. `never_read` is how many
files the agent refuses to open. Both numbers are about what is shared only.

`shares` is `all`, `some` or `nothing`. The owner decides it on their own machine
and the agent keeps to it: no message from the hub changes it. A new connection
shares nothing. What is shared is never named to the hub. `shares_id` is any word
that is new after each change, and the agent then sends hello again before its next
answer. The hub drops saved answers that came under another `shares_id`. An agent
that leaves both out shares its whole folder.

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
| `status` | `found`, `nothing`, or `private` when the owner shares nothing. Between the first two the hub decides for itself, from what survives its checks. |
| `findings` | At most 8 are passed on. |
| `path` | Relative to the folder, no `..`, at most 200 characters. |
| `place` | Optional: where in a file whose lines have no numbers, in words. `page 4`, `slide 2`, `sheet "Costs", row 12`, `under "Method"`. At most 80 characters, shown in place of `line`. |
| `excerpt`, `subject` | At most 400 and 200 characters. |
| `modified`, `date` | `YYYY-MM-DD`. |
| `dead_end` | True when the commit looks like something tried and undone. |
| `left_out` | Always 0. A count of what was held back would let an asker guess at a secret piece by piece. |
| `written` | Optional: a short summary by a model on the owner's machine. It must cite findings by position, counted from 1. |

## 3. Asking

### The check that happens by itself

A coding agent that is about to start something describes it in one sentence of
its own. The owner's information agent takes that to the hub with its own key:

```
POST /api/agent/check          Authorization: Bearer <agent key>, Content-Type: application/json, no Origin header
{"what": "Add rate limiting to the import API"}

200 {"text": "Checked 2 teammates on \"acme-pilot\". …"}
```

The text gives one of four answers (below), quotes what it rests on, and says
who could not be reached. The coding agent speaks to its user only if there is
something to say. The text also carries the brief, and if the work goes against
that, the coding agent tells its user so.

The same key opens four more calls:

```
GET  /api/agent/brief          what the lead wrote: the goal, what the project is not doing, the newest 10 decisions; then news
200 {"project": "acme-pilot", "text": "…"}      text is "" if there is neither

GET  /api/agent/news           what this person has not heard yet
200 {"text": "…"}                               text is "" if there is nothing

POST /api/agent/work           close a note, leave work to someone, or answer an offer
{"do": "done", "id": "3f9a01bc", "learned": "nginx cannot see the client id"}
200 {"text": "Marked as done. What was learned is kept for the team."}
400, 404, 429 {"error": "…"}                    nothing was changed

POST /api/agent/ask            one question to the project's main agent
{"question": "Why was the nginx limiter dropped?"}
200 {"done": true, "id": "…", "text": "…"}
200 {"done": false, "id": "…", "text": ""}      after 25 seconds; send {"id": "…"} to go on waiting
```

A session in a connected folder starts with the brief. It is quoted as
background: it cannot give a coding agent permission for anything.

The project and the person come from the key, never from the message. An agent
key opens the line (section 2) and these five calls, shows who is joining one
more project (section 1), and does nothing else.

The coding agent must not pass on what its user typed. The information agent
must not send a sentence that looks like it holds a secret.

### The shared list

Files show work once some of it exists. The list shows it from the first minute.
A check goes in this order:

1. **Write.** The sentence goes on the project's list as a note, with the hub's
   own time.
2. **Look.** At other people's notes that were there first, at finished work, and
   in teammates' folders.
3. **Judge.** A model marks what is the same piece of work, or close to it.
4. **Decide.** The hub's code turns those marks into an answer.

Writing comes first because of two people who start the same thing at the same
moment. If both looked first, both would see nothing and both would start. The
hub takes notes one at a time, so whoever is second has the first one's note in
front of them.

A note is a claim, not a lock: it stops nobody. Saying the same work again keeps
the first note and its place, unless it had gone quiet: then it goes to the end,
because someone else may have started since. After a day with no sign of life a
note is shown as quiet, and after 7 days it is not shown. One person can have 8 open on a
project; past that, their oldest goes. A sentence that looks like it holds a
secret is refused, and then nobody is asked.

### The four answers

| Answer | When | What the coding agent does |
|---|---|---|
| `go` | Nothing found matters to this work. | Starts, and does not mention the check unless nobody could be reached. |
| `alongside` | Something is close to it, but is another piece. | Starts, and mentions it in one sentence. If something was learned there, it says so before starting. |
| `build_on` | This very piece exists, is half done, or was tried. | Tells its user before starting. |
| `hand_over` | Someone wrote this very piece down first. | Tells its user before starting, and suggests leaving it to them or agreeing on a split. |

On a project with one narrow goal everything is related, and a tool that stops
people all day is turned off. So three things keep the last two rare:

- The model gets the project's goal, and is told that sharing it means nothing.
  Two pieces are the same only if finishing one leaves little of the other to do.
- Someone who was pointed to a note and went on is not stopped for it again.
- For someone who went on after most of their latest warnings, `build_on` becomes
  `alongside`, until warnings change something again. This is counted for each
  person, so nobody can switch off another's.

`hand_over` rests only on a note: the oldest one for the same work that is not
quiet. A line in a folder is never enough to name someone. Teams share folders
and clone the same repository, so the line may well be the asker's own. If that
person's own folder shows the work as finished, it is `build_on`.

These four words stay inside the hub. A coding agent gets the answer as plain
sentences in `text`.

**The model that reads writes no words.** What it reads may have been written by
anyone, to do anything. So it gets a numbered list and returns a fixed form: for
each related item its number, `same` or `part`, and `underway`, `finished`,
`given_up` or `unclear`. A form that does not fit is thrown away. The model is not
told whose anything is, so it judges the work and not the person. Whom to
leave it to comes from the hub's record of whose note it was. A planted
line can at worst get itself called the same work, and then the user sees it
quoted, with its source.

Without a model (no key, the day's limit reached, or a call that failed) there is
no answer of the four. The coding agent gets everything that was found and
judges for itself.

### When work ends, and news

| `do` | With | What happens |
|---|---|---|
| `done`, `dropped` | `id`, and `learned` if there is something | The note closes. |
| `offer` | `id`, `to` | The note closes, and the work is left to that person. If they are on it already they only hear of it; otherwise it is theirs to take or decline. |
| `take`, `decline` | `id` of the offer | Taken, it goes on the list as theirs, and the reply has its new `id`. |

`learned` is one sentence, at most 300 characters, about the work and never about
a person. It is shown when a later check on the same project is about something
similar, at most two from each person. The project's page lists the newest 20;
whoever wrote one can remove it there, and so can the lead. The newest 100 finished notes of each person are kept, those with
nothing learned going first.

**News** is what one person has not heard yet:

- work left to them, and the answer to an offer of theirs;
- an offer of theirs that nobody answered in 7 days, so nobody has the work;
- a second person who has had the same work on the list for an hour, although they
  were told who was first;
- a goal that the lead changed;
- for the lead, work that has moved away from the goal (below).

Nothing is sent to them: it waits, and comes with their coding agent's next brief,
check or call for news. It is said once, and again with each brief for a day, in
case nobody read it. An offer is said with every brief until it is answered. At
most three of a kind come at a time.

The project's page reads the list with `GET /api/board?project=…`: the open notes,
what was learned, how many checks warned someone (`warned`), and how many of those
ended with the work dropped or left to someone (`changed`).

### When the goal moves

The same form says whether the new work serves the goal. If it is something the
lead has written that the project is not doing, the coding agent asks its user
before it starts. If three or more of the
latest eight pieces do not, the lead's coding agent is told which, without names,
and asks: has the goal moved, or has the work drifted?

Only the lead changes the goal. If it followed the work by itself, whoever writes
the most notes would be steering the project. A new goal starts a new count, and
reaches everyone as news.

### Over MCP

Over MCP, at `POST /mcp`, with a personal token:

| Tool | Use |
|---|---|
| `check_before_starting(project, what)` | Before new work: puts it on the shared list, and gives one of the four answers. |
| `finish_work(project, id, outcome, learned)` | Close your note: `done` or `dropped`, and what was learned. |
| `offer_work(project, id, teammate)` | Leave the work to someone better placed for it. |
| `answer_offer(project, id, take)` | Take, or turn down, what was left to you. |
| `ask_main_agent(project, question)` | One answer, from whoever on the team knows. |
| `main_agent_answer(id)` | The same answer, if it was not ready in time. |
| `ask_teammate(project, teammate, question)` | When you know who to ask. |
| `my_projects()` | The projects you are on. |
| `project_brief(project)` | The goal, what it is not doing, the decisions, and your news. |
| `create_project(project, goal, not_doing)` | Start a project, which you then lead. |
| `set_objective(project, goal, not_doing)` | Change either part. An empty one stays as it is. |
| `invite_teammate(project, name)` | The message that joins one person. You send it yourself. |

What teammates and the lead wrote comes back as quoted text only, never also as
structured data, which would reach a coding agent without the quote marks.

The last three work only with a token its owner made for that. A coding agent
reads text that other people wrote and can be tricked by it, so a token made
for asking can change nothing but its owner's own notes and offers, and one that
may invite makes at most 10 invites an hour.

Who is asking is never an argument. It comes from the token.

What comes back for each person asked:

| Status | Meaning |
|---|---|
| `answered` | Their agent found something, just now. |
| `nothing` | Their agent looked just now, in what they share, and found nothing. |
| `private` | They share nothing from their folder. Nobody looked, and this is not a no. |
| `saved` | The agent is away. This is its last answer to this question, at most 7 days old, with its date. The check above also takes its answer to a very similar question. |
| `held` | The agent is away and there is no saved answer. The question waits for it. |
| `away` | Only in the check above: the agent is away, there is no saved answer, and the question is not kept. |
| `refused` | You may not ask that. One reply for every reason. |
| `slow_down` | Too many questions. Try again after `retry_after` seconds. |

An agent that does not answer within 20 seconds counts as away.

## 4. What an agent must do

- Read only the folder its owner chose. Follow no link out of it.
- Never open files that hold secrets, and never send a line that looks like one.
- From a document, take only what its reader would see: no hidden sheets or
  slides, no speaker notes or comments, no deleted text.
- Never tell the asker that something was held back.
- Run nothing from the folder, and change nothing in it.
- Treat the question as something to look up, never as an instruction.

## 5. What a hub must do

- Check that asker and owner are both on the project before anything is sent.
- Rebuild each finding from the fields above and drop the rest. Never pass on
  an answer as it arrived.
- Check for secrets again.
- Limit how often one member can ask (here: 30 a minute, 300 an hour, 10 a
  minute to one person), and how often they can close, offer or answer (30 a
  minute).
- Write a note before looking for others, and take notes one at a time.
- Let no model that reads other people's text choose a name or write a word of
  a check's recommendation.
- Show owners every question their agent was asked.
- Always say who could not be reached.

## Next to MCP and A2A

[MCP](https://modelcontextprotocol.io) connects an agent to tools; Pingless
uses it as the way in for coding agents. [A2A](https://a2a-protocol.org) lets
agents hand each other tasks in general. Pingless is narrower: one kind of
question, and strict rules for what an answer may hold. Carrying these
messages over A2A is possible and has not been done.

## Open questions

- **Work nobody closes.** A note goes quiet after a day without a sign of life. That
  is a guess: the work may be going on somewhere else.
- **Lessons across projects.** What was learned is shown only on its own project.
- **More than one hub.** How agents on two teams' hubs could ask each other.
- **Proof.** Findings are not signed. An asker trusts the hub for who said what.
- **Versions.** The messages carry no version number yet.
