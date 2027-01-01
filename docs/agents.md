# Connect your AI agent

OORTIA has two parts, and not every program can use both:

- **The tools.** Your agent can check your cloud, read the findings, and ask whether an action is safe.
- **The guard.** It steps in *before* a command runs, even if the agent did not ask. **Without the guard, OORTIA can only advise.** Then limit your agent inside your cloud: `oortia policy agent-limit` prints a limit you can add.

For every program here you first need [uv](https://docs.astral.sh/uv/getting-started/installation/), unless you install OORTIA itself. Then see [what each program does with a stopped command](guard.md#what-happens-in-each-agent).

## Tested by us

| Program | Tools | Guard | How to add it |
|---|---|---|---|
| Claude Code | Yes | Yes | [Plugin or installed program](../README.md#add-it-to-your-ai-agent) |
| Codex | Yes | Yes, after you trust it | [Plugin or installed program](../README.md#add-it-to-your-ai-agent) |
| GitHub Copilot in the terminal | Yes | Yes | [Plugin](../README.md#add-it-to-your-ai-agent) |
| VS Code with Copilot | Yes | Yes | Run **Chat: Install Plugin From Source** and enter `https://github.com/vineethnj/oortia` |
| Google Antigravity in the terminal | Yes | Yes | `oortia install antigravity`, with the installed program |
| LangChain, Google ADK | Yes | Yes, with a few lines of code | [For agents you build yourself](own-agents.md) |
| n8n | Yes | No | [With a web address](own-agents.md#n8n) |

Below the chat box, VS Code lets you choose who answers. OORTIA's plugin works for **Copilot** and the older **Local**. **Claude** and **Codex** in that list use their own plugins, so add OORTIA to those programs as well.

## Should work, not tested by us

These programs say that they read the same shared plugin format, [Agent Plugins](https://agent-plugins.org). The commands come from their own guides. Please [tell us](https://github.com/vineethnj/oortia/issues) what you see.

| Program | Tools | Guard | How to add it |
|---|---|---|---|
| Cursor | Yes | Yes | `oortia install cursor`, with the installed program |
| The Antigravity app and editor | Yes | Yes | `oortia install antigravity`, with the installed program. They read the same settings as Antigravity in the terminal |
| Kiro in the terminal, version 3 or newer | Yes | Yes | `oortia install kiro`, with the installed program |
| Kiro's editor | Yes | Yes, see below | `oortia install kiro`, with the installed program |
| Devin in the terminal | Yes | No | `devin plugins install vineethnj/oortia` |
| Hermes Agent | Yes | No | `hermes plugins install vineethnj/oortia --no-enable`, then `hermes plugins enable oortia` |
| OpenHands, OpenClaw | Yes | No | Add this repository as a plugin, as their guides describe |
| NanoClaw, Command Code | Yes | No | Download this repository and add the folder |

**Kiro's editor:** look for "oortia-guard" under **Agent Hooks**. If it is not there, copy the file `.kiro/hooks/oortia.json` from your home folder into the folder `.kiro/hooks` of your project. Keep that copy on your own computer, because it holds a path that only works there.

**The shared plugin in Antigravity and Kiro** brings only the tools, not the guard. In Antigravity, where we tested it: `agy plugin install https://github.com/vineethnj/oortia`. In Kiro's Powers panel: **Add Custom Power**, then **Import power from a repository URL**. To add the guard to it: `oortia install antigravity --no-server` or `oortia install kiro --no-server`.

To take either one away again: `oortia uninstall antigravity` or `oortia uninstall kiro`. Do this before you remove OORTIA itself.

## Any other agent

Do you write its code yourself? See [agents you build yourself](own-agents.md). Otherwise:

- **It can start a local MCP server:** install OORTIA and give the agent the command `oortia mcp`. You get the tools, not the guard.
- **It can only use a web address,** such as ChatGPT or Perplexity Computer in the browser: there is no public OORTIA address yet. You can run [your own with Docker](docker.md).
- **It can only run commands:** tell it to run `oortia guard "<command>"` before each cloud command, and `oortia check <name>` for a check.
