# The guard

The guard reviews each command and tool call before an agent runs it. It gives one of four answers.

| Answer | Meaning | Example |
|---|---|---|
| not a cloud action | It stays out of the way | `npm test` |
| allowed | It only reads | `aws ec2 describe-instances` |
| needs a person | It changes something, reveals a secret, or cannot be understood | `terraform apply` |
| blocked | No agent may do it, even with approval | deleting backups, stopping the audit record, giving full control |

Try one yourself. This only reviews the command and never runs it:

```
oortia guard "terraform destroy"
```

## What happens in each agent

| Agent | Needs a person | Blocked |
|---|---|---|
| Claude Code | It asks you, and you decide | Refused |
| Codex | Refused. You run it yourself, because Codex ignores "ask" | Refused |
| Cursor | Refused. You run it yourself | Refused |
| Google Antigravity | Refused. You run it yourself | Refused |
| Kiro | Refused. You run it yourself | Refused |
| GitHub Copilot, VS Code | It asks you, and you decide. Where nobody can answer, such as Copilot's cloud agent or autopilot, it is refused | Refused |

"Allowed" never skips Claude Code's or Codex's own questions. For Cursor this is not confirmed. If the guard itself fails on something that looks like a cloud command, it stops the command.

Claude Code 2.1.295 and newer also stop the command when the guard cannot start at all, and so do the newest versions of Codex. Older versions let it through in that case.

When the guard cannot start, for example because `uv` or OORTIA is missing, GitHub Copilot stops **every** action and says why. Google Antigravity does the same for every command and every tool of an MCP server, and so does Kiro on Linux and Mac. **On Windows, Kiro lets the command through when the guard cannot start at all.** If the guard takes longer than 60 seconds, Copilot and Antigravity let the command through, and Kiro may do so too.

Antigravity can also ask you, but OORTIA does not use that: when its questions are switched off, Antigravity 1.6.7 ran the command without asking. So the guard refuses instead.

In VS Code 1.151.1 the question was seen on the screen, and "Skip" stopped the command. In Copilot in the terminal, the guard was only tried without a person to ask.

Versions before 0.3.1 did not stop anything in VS Code's older "Local" mode: the guard ran, but VS Code did not understand its answer.

The guard for Kiro follows Kiro's own guide, but nobody has tried it in the real program yet. In [other programs](agents.md) there is no guard, only the tools. If you build an agent yourself, [you can add the guard to it](own-agents.md).

In Codex the guard is off until you open `/hooks` and trust it. If OORTIA came as a plugin, Codex must be 0.131 or newer, because older versions ignore a plugin's guard.

## Clouds and servers it knows

- **Its own rules:** AWS, Google Cloud, Azure, Kubernetes, Terraform, Docker, GitHub, Hostinger and other common tools.
- **General rules:** the command-line tools and web addresses of many other companies, such as OVH, Hetzner, DigitalOcean, Scaleway and Vultr. The guard looks at the verb: `list` reads, `delete` needs a person.
- **Servers:** any command sent over SSH needs a person, unless the guard knows that it only reads. `ssh shop uptime` is allowed. `ssh shop "systemctl restart nginx"` is not.
- **Tools of other MCP servers:** their names, and the inputs that hold a command or a program.
- **A tool it has never heard of** gets a question when its words look like a change to a cloud, such as `newcloud servers destroy 12`.

## What it can see through

`sudo`, `bash -c`, `$(...)`, variables, aliases, pipes into a shell, here-documents, `docker run`, `npx`, `xargs`, `find -exec`, `ssh`, Python and Node code on the command line, small script files, `npm run` tasks and simple Makefiles.

## What it cannot see

- What a compiled program, or a tool it does not know, does inside.
- Scripts that call other scripts several levels deep, or build a command piece by piece.
- Files changed with an agent's own editing tool, including the agent's settings.
- Anything an agent does outside its shell and tools.

## The real wall

The guard runs on your computer, so it can be walked around. A limit inside AWS cannot be, because AWS enforces it. These commands print policies for you to add. OORTIA never adds them itself.

- `oortia policy agent-limit` lets agents that come through AWS's own MCP server read settings and nothing else.
- `oortia policy never` refuses the "blocked" list in AWS. Attach it to the separate login you give to an agent.

Try both on a test account first.

For a server, `oortia policy server` shows how to make a login that can only be read. Never give an agent a login that can use sudo without a password.
