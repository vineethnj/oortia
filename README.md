# OORTIA

An open-source AI cloud engineer. You, or any AI agent you use, can call it.

It does two jobs:

1. **It checks your cloud.** It looks for security holes, missing backups, wasted money and things about to break. It explains each problem in plain words, with proof and a fix.
2. **It guards your cloud.** Before Claude Code, Codex, GitHub Copilot, Google Antigravity or Cursor runs a command, OORTIA reviews it. Reading is free. Changes need a person. A short list, such as deleting backups, is always refused.

OORTIA never changes your cloud. It cannot deploy or fix things yet.

| Where you host | What this version checks |
|---|---|
| Google Cloud, AWS, Azure, DigitalOcean, Hetzner, Hostinger, OVHcloud | Your account: firewalls, backups, databases, disks, domains and more. Also your Linux servers |
| **Any other company,** or your own machine | Your Linux servers, over SSH |
| GitHub | Your repository and its automated builds |

A missing company can be added with [one small file](https://github.com/vineethnj/oortia/blob/main/docs/add-a-cloud.md).

## Try it in a minute

The demo checks a made-up company. It needs no cloud account and no login. With [uv](https://docs.astral.sh/uv/) you can run it without installing anything:

```
uvx oortia demo
```

To install it, you need Python 3.11 or newer:

```
pip install oortia
oortia demo
```

## Check your cloud account

Name the company: `google`, `azure`, `digitalocean`, `hetzner`, `hostinger` or `ovh`.

```
oortia connect google
oortia check google
```

`connect` uses the login already on your computer, shows which account it found, and asks you to confirm it. With more than one project, add its ID to both commands: `oortia connect google <project ID>`, then `oortia check google:<project ID>`. For AWS, [see below](https://github.com/vineethnj/oortia#check-your-own-aws-account).

Use a login that can only read. This explains how to make one:

```
oortia policy google
```

Hostinger is the exception: it has no read-only keys. Every key can do what you can do, so give yours an end date and delete it afterwards.

## Check your own server

This works for any Linux server that you can already sign in to with an SSH key:

```
oortia connect server <user>@<address>
oortia check server:<user>@<address>
```

If you sign in with a key file, such as a `.pem` from Amazon, add `--key <file>` to `connect`. A name from your SSH settings works too. `connect` shows which server it found, and you confirm it. OORTIA uses your own SSH program and key. It never asks for a password, and it refuses a server whose identity your computer does not know.

Add `--sudo` to `connect` if your login may use sudo without a password. OORTIA then reads more, such as the firewall. Without it, those things are listed as "not checked".

An SSH login can normally do anything, so the limit is in OORTIA: it sends one fixed script that only reads. For a stronger limit, `oortia policy server` shows how to make a login that can run that script and nothing else. The server enforces it, even if the key is stolen.

## Check your own AWS account

```
oortia connect aws
oortia check
```

`connect` uses the AWS login already on your computer. It shows which account it found, and you confirm it. Nothing is read before that. For a named login, add `--profile <name>`.

The safest way is a separate login that can only read. This prints the exact permissions to give it:

```
oortia policy read
```

For a GitHub repository:

```
oortia connect github <owner>/<repo>
oortia check github:<owner>/<repo>
```

Other useful commands: `oortia show <id>` for one problem in full, `oortia dismiss <id> --reason "..."` to hide one you accept, and `oortia checks` for everything it looks at.

## Add it to your AI agent

Your agent gets five tools, all of them read-only, and the guard reviews its commands. No tool lets an agent approve anything, connect an account, or run a command. Choose **one** of these two ways.

**As a plugin,** for Claude Code, Codex, GitHub Copilot and VS Code. You need [uv](https://docs.astral.sh/uv/getting-started/installation/). Install it first: without it, neither the guard nor the tools can start. Then use the lines for your program.

```
claude plugin marketplace add vineethnj/oortia
claude plugin install oortia@oortia
```

```
codex plugin marketplace add vineethnj/oortia
```

```
copilot plugin marketplace add vineethnj/oortia
copilot plugin install oortia@oortia
```

In Codex, then open `/plugins` and install OORTIA. In VS Code, run **Chat: Install Plugin From Source** and enter `https://github.com/vineethnj/oortia`. The first start fetches what the tools need, so give it a minute.

**With the installed program,** for Claude Code, Codex, Cursor, Google Antigravity and Kiro:

```
oortia install claude-code
oortia install codex
oortia install cursor
oortia install antigravity
oortia install kiro
```

Each one shows what it will change and asks first. Add `--dry-run` to only look. Antigravity and Kiro need OORTIA 0.4.0 or newer.

**Another program?** Devin, Hermes and others can use the same plugin, but only the tools and not the guard. [How to connect each one](https://github.com/vineethnj/oortia/blob/main/docs/agents.md).

**Your own agent?** With LangChain, Google ADK or n8n, or in plain Python: [how to add the tools and the guard](https://github.com/vineethnj/oortia/blob/main/docs/own-agents.md).

**In Codex the guard is off until you trust it.** Open `/hooks` and trust the OORTIA hook, again after each update. The plugin's guard needs Codex 0.131 or newer. Older versions show the tools but skip the guard without a word.

To see that the guard works, ask your agent to run `hcloud server delete test`. That server does not exist, and OORTIA should step in before the command runs.

## Update it

**Close your AI agents first.** On Windows, an update stops halfway while an agent still uses OORTIA, and the guard then does not work. If that happened, close the agents and run the same line again.

| How you added OORTIA | Run this |
|---|---|
| Installed program | `pip install --upgrade oortia` |
| Plugin in Claude Code | `claude plugin marketplace update oortia`, then `claude plugin update oortia@oortia` |
| Plugin in Codex | `codex plugin marketplace upgrade oortia` |
| Plugin in GitHub Copilot | `copilot plugin update oortia@oortia` |
| Docker | [Three short steps](https://github.com/vineethnj/oortia/blob/main/docs/docker.md#look-after-it) |

Then start your agent again. In Codex, also trust the hook again, as above.

Have at least version 0.3.1. In older versions, VS Code's "Local" mode ignored the guard, and it did not read commands that an agent sent through another MCP server.

## Share it with a team

With Docker, one OORTIA checks your clouds day and night, and your team's agents use it at one address. Each person gets a key. [How to set it up](https://github.com/vineethnj/oortia/blob/main/docs/docker.md).

## What you can trust

| Promise | How it is kept |
|---|---|
| It cannot change your cloud | Only a fixed list of read calls, and one fixed reading script for servers, can leave the program. Addresses that would show a password or key are not on the list. |
| It never guesses that something is fine | What it could not check is listed as "not checked", with the reason and what to do about it. |
| Every problem comes with proof | Each one has evidence, how bad it is, how certain it is, and a fix. |
| Secrets stay out of AI chats | Known kinds of secrets are removed before text reaches an agent. |
| It sends nothing home | There is no OORTIA server and no tracking. See [DATA.md](https://github.com/vineethnj/oortia/blob/main/DATA.md). |

## How well it works

These numbers come from tests in this folder, on 30 December 2026.

| Test | Result |
|---|---|
| 11 faults planted on a real Ubuntu 24.04 server, read over SSH | 11 found. Two of them only after a mistake in OORTIA was fixed |
| The same check on Rocky Linux 9 and Alpine 3.25, without planted faults | It worked on both, and nothing was invented |
| 23 faults planted in a simulated AWS account, beside healthy look-alikes | 23 found, 0 missed, 0 invented |
| 93 problems planted in six pretend accounts: Google Cloud, Azure, DigitalOcean, Hetzner, Hostinger and OVHcloud | 93 found, and nothing invented in six healthy accounts |
| 245 other cases for these six, made by another AI that tried to break the checks | 188 right on the first try. The mistakes are now fixed, or listed in the report as not checked |
| One small, real Google Cloud project, compared with Google's own answers | 3 problems reported, all real. It missed two kinds at first, and finds them now |

The plugin and the Docker version were tried on one Windows computer, with a pretend AI and no real cloud:

| Test | Result |
|---|---|
| The plugin in Claude Code 2.1.226 and Codex 0.180, also with a slow first start | The tools answered, and the guard stopped every delete. In Codex, only after it was trusted |
| The plugin in Codex 0.125 | The tools answered. The guard did not run: that version is too old for it |
| The plugin in GitHub Copilot 1.0.129, in the terminal | The tools answered, and the guard stopped every delete. Without uv, it stops everything and says why |
| The plugin in VS Code 1.151.1, with Copilot and with the older "Local" mode | The tools answered. The guard asked on the screen before a delete, and refused to delete backups. "Local" ignored the guard at first, which is fixed in 0.3.1 |
| The installed program in Google Antigravity 1.6.7, in the terminal | The tools answered, and the guard stopped every delete, also with Antigravity's own questions switched off. Without OORTIA's program, it stops every command and says why |
| LangChain 1.7.1 and Google ADK 2.17.1, with the code from our guide | The tools answered, and the guard stopped every delete |
| n8n 2.50.23, as a step and as a tool of its AI agent | The tools answered, and a wrong key was refused. There is no guard for n8n |
| The Docker version, with Claude Code and Codex using its address | A wrong key was refused, checks ran on the timer, and keys and reports survived a restart |

The guard was tested with commands written by another AI that had not seen how it works:

| First try, before any fix | Risky commands stopped | False alarms on harmless ones |
|---|---|---|
| Big clouds, such as AWS, Google Cloud and Azure | 65 of 70 | 0 of 70 |
| Smaller companies and commands sent to servers | 50 of 60 | 4 of 70 |

All of these misses are fixed now, but other gaps will exist.

What has not been tested: the guard in Kiro and Cursor, and the plugin in [the other programs](https://github.com/vineethnj/oortia/blob/main/docs/agents.md) that read the same format. The Linux servers ran on the author's own computer and were not rented from a hosting company. **One small Google Cloud project is the only real cloud account so far.** AWS, Azure, DigitalOcean, Hetzner, Hostinger and OVHcloud were tested on pretend accounts only. These follow each company's official description, but a real account can still surprise OORTIA. GitHub runs all tests on Linux, Mac and Windows, and they pass there. Checks of real accounts and servers have only been started from a Windows computer so far.

## What it cannot do

- **The guard does not catch everything.** It reviews commands and tool calls, and a determined agent can hide what it does. The real wall is a limit inside your cloud. `oortia policy agent-limit` and `oortia policy never` print two you can add. [More about the guard](https://github.com/vineethnj/oortia/blob/main/docs/guard.md).
- **It covers part of each cloud**, not all of it. [The full list](https://github.com/vineethnj/oortia/blob/main/docs/checks.md). Each check ends with what it did not look at.
- **It does not look inside Windows servers.**
- **It can be wrong.** Read the proof before you act on a finding.

## Remove it

The plugin: `claude plugin uninstall oortia@oortia`, `copilot plugin uninstall oortia@oortia`, or `/plugins` in Codex. Your reports stay in the folder `.oortia` in your home folder until you delete it.

The program: run these in this order. If you skip the first, agents may keep calling a guard that is gone.

```
oortia uninstall
pip uninstall oortia
```

## Work on it

```
uv run pytest -n 4
uv run ruff check .
uv run python tests/official.py
docker build -t oortia . && python tests/container.py oortia
```

The third compares OORTIA with the cloud companies' official descriptions, over the internet. The last one tests the Docker version.

Found a security problem? See [SECURITY.md](https://github.com/vineethnj/oortia/blob/main/SECURITY.md). Licence: [Apache 2.0](https://github.com/vineethnj/oortia/blob/main/LICENSE).

<!-- mcp-name: io.github.vineethnj/oortia -->
