# Running Pingless

A working version of [the idea](../README.md): a hub in Python, an agent in
Rust, and a way in for any coding agent that speaks MCP.

You need [uv](https://docs.astral.sh/uv/) and [Rust](https://rustup.rs). The
one-line set-up for teammates works on a Mac.

## Try it on your own machine

The people, folders and tokens here are made up.

```sh
uv run hub/hub.py                          # terminal 1: the hub
open http://127.0.0.1:9000/dashboard       # sign in with the demo token demo-chloe-token

# terminal 2: get a one-time code as Ben, then start his agent on his folder
(cd agent && cargo build --release)
curl -s -X POST http://127.0.0.1:9000/api/connect-code \
  -H 'Authorization: Bearer demo-ben-token' -H 'Content-Type: application/json' \
  -d '{"project":"acme-pilot"}'
agent/target/release/pingless connect <code> --folder samples/ben
```

Now ask, as Chloe, "Has anyone tried rate limiting?" Without a model key you
get the lines and commits that were found. With one, you get a written answer
(see [The main agent](#the-main-agent)).

To see what an agent would say with no hub at all:

```sh
agent/target/release/pingless try "rate limiting" --folder samples/ben
```

### Give it to your coding agent

Any agent that speaks MCP can use it. In Claude Code, for example:

```sh
claude mcp add --transport http pingless http://127.0.0.1:9000/mcp \
  --header "Authorization: Bearer demo-chloe-token"
```

It gets `check_before_starting`, `ask_main_agent`, `ask_teammate` and
`my_projects`. On a real hub the token comes from Settings, under Advanced.

## Run it for a team

The hub listens on its own machine only. Put an HTTPS proxy on that machine in
front of it, and turn the demo people off:

```sh
sh agent/build-mac.sh      # once, on a Mac: the program the hub hands to teammates

HUB_MEMBERS=/none HUB_PUBLIC_URL=https://hub.example.com \
HUB_STATE=/var/lib/pingless HUB_MASTER_KEY_FILE=/etc/pingless/master.key \
  uv run hub/hub.py
```

The first person opens the link in `<state>/setup-link.txt`, starts a project
and makes invite links. A teammate then does three things: open the link,
press **Join**, press **Connect my folder** and paste the one line it shows:

```sh
curl -fsSL https://hub.example.com/install | sh -s <code>
```

That installs `~/.local/bin/pingless`, checks it against the hub's checksum,
connects the folder and keeps the agent running, also after a restart.
`~/.local/bin/pingless remove <project>` undoes it.

**No passwords, over Tailscale.** With `HUB_SIGNIN=tailscale` and `tailscale
serve` as the proxy, people are known by their Tailscale account and only
devices on your tailnet can reach the hub. Any program on a person's device
then counts as that person.

| Setting | What it is |
|---|---|
| `HUB_PUBLIC_URL` | The `https://` address people use. |
| `HUB_SIGNIN` | `password` (default) or `tailscale`. |
| `HUB_MEMBERS` | Demo members file. Point it at nothing on a real hub. |
| `HUB_STATE` | The folder where the hub keeps its data. |
| `HUB_MASTER_KEY_FILE` | The key that opens stored model keys. Made on first use; keep it outside the state folder. |
| `HUB_PORT`, `HUB_HOST` | Port (9000) and address (this machine only). |

## The main agent

Each project has one, on the hub, so it is there when laptops are closed. For
each question it makes at most two model calls: one to choose whose agents to
ask, one to write a short answer from what came back.

- **It runs on the project lead's own Anthropic key**, set once for every
  project they lead. Use a key made for this only, with a spending limit.
  Without a key, people get the findings as they came.
- **What goes to Anthropic:** the question, the asker's earlier questions in
  that thread, the project's goal and decisions, teammates' names, and the
  lines their agents sent back. Tell your team first.
- **A daily limit**, $2 a project unless the lead changes it. The most a call
  could cost is set aside before it is made, and one member can use at most
  half.
- **The lead steers it** with the goal, what the project is not doing, and
  decisions, all written by hand.

## What keeps it safe

- **An agent reads one folder and changes nothing.** Files such as `.env`, keys and
  anything under `secrets/` are never opened. Lines that look like a password
  or key are never quoted. The hub checks again on arrival.
- **Same project only.** "No such project", "not on it" and "no such person"
  get one identical reply.
- **A line in someone's file cannot steer it.** Who is asked is settled before
  any such line is read, and the step that reads them has no tools and is the
  last one. A planted instruction can make one answer wrong, beside its
  sources. It cannot make anyone's agent do anything.
- **"Nobody could be reached" is never shown as "nobody is doing this".** The
  hub writes that line, not the model.
- **Owners see every question** their agent was asked.
- **Keys and passwords:** passwords are kept as slow hashes (scrypt); sessions,
  tokens and agent keys as SHA-256; model keys encrypted.

**Before you connect a folder, look through it.** The agent knows the usual
shapes of keys and passwords. It cannot tell that a sentence is confidential,
so an access code written into ordinary notes can be quoted. A written answer
can also be wrong: the sources are there to be read.

## In this repository

| Path | What it is |
|---|---|
| `docs/PROTOCOL.md` | The messages between agents and the hub, and the rules both keep. |
| `agent/` | The agent (Rust). `filter.rs` is what it never reads or sends, `search.rs` how it finds answers, `link.rs` its line to the hub. |
| `hub/hub.py` | The hub (Python): who is calling, and every route. |
| `hub/live.py` | Passing questions on, checking answers, saved answers, limits. |
| `hub/main_agent.py`, `vault.py` | The main agent; its keys and spending. |
| `hub/mcp_door.py` | The way in for coding agents. |
| `hub/accounts.py`, `projects.py` | People, sign-in, invites; who is on which project. |
| `hub/*.html`, `install.sh` | The pages, and what a teammate pastes. |
| `samples/` | Made-up project folders for Alex, Ben and Chloe. |

Tests use made-up keys and a stand-in for the model provider, and can run side by side:

```sh
for t in accounts live main_agent mcp_door signin; do uv run hub/test_$t.py; done
(cd agent && cargo test)
```
