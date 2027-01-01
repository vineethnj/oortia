# Use OORTIA in an agent you build yourself

There are two parts, and you can use one or both:

- **The tools.** Your agent can check a cloud, read the findings, and ask whether an action is safe. This works with every toolkit that speaks MCP.
- **The guard.** Your program asks OORTIA before *each* tool call, also when the agent did not think of it. It takes a few lines of Python. No AI is involved, and nothing leaves your computer.

The examples for LangChain, Google ADK and n8n on this page were run with a pretend AI, and no real cloud. See [what was tested](#what-was-tested).

First install OORTIA next to your agent, and connect a cloud:

```
pip install git+https://github.com/vineethnj/oortia
oortia connect google
```

## LangChain

You need `pip install "langchain[mcp]"`, version 1.4 or newer. The older `langchain-mcp-adapters` does not fit beside OORTIA: both need a different version of the same package.

```python
import asyncio
import sys

from langchain.agents import create_agent
from langchain.agents.middleware import wrap_tool_call
from langchain.mcp import MCPAdapter
from langchain.messages import ToolMessage
from oortia.guard import review

MODEL = "your model"
MY_TOOLS = []  # your own tools

OORTIA = {"mcpServers": {"oortia": {"command": sys.executable, "args": ["-m", "oortia", "mcp"]}}}


@wrap_tool_call
async def guard(request, handler):
    call = request.tool_call
    answer = review(call["name"], call["args"])
    if answer.stop:
        return ToolMessage(answer.message, tool_call_id=call["id"], status="error")
    return await handler(request)


async def ask(question):
    async with MCPAdapter(OORTIA) as adapter:
        tools = [*await adapter.list_tools(), *MY_TOOLS]
        agent = create_agent(MODEL, tools, middleware=[guard])
        return await agent.ainvoke({"messages": [("user", question)]})


if __name__ == "__main__":
    print(asyncio.run(ask("What is wrong in my cloud?"))["messages"][-1].text)
```

LangChain calls this part of itself "beta", so names can still change.

## Google ADK

You need `pip install "google-adk[mcp]"`.

```python
import sys

from google.adk.agents import LlmAgent
from google.adk.tools.mcp_tool import McpToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from mcp import StdioServerParameters
from oortia.guard import review

MODEL = "your model"
MY_TOOLS = []  # your own tools

oortia = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(command=sys.executable, args=["-m", "oortia", "mcp"]),
        timeout=120,  # the standard is 5 seconds, which is too short for a check
    )
)


def guard(tool, args, tool_context):
    answer = review(tool.name, args)
    if answer.stop:
        return {"error": answer.message}


root_agent = LlmAgent(
    name="my_agent",
    model=MODEL,
    instruction="Help with the user's cloud. Check it with OORTIA before you give advice.",
    tools=[oortia, *MY_TOOLS],
    before_tool_callback=guard,
)
```

## If OORTIA does not find your cloud login

LangChain and ADK do not hand your environment variables to OORTIA. Logins that are stored in files, such as those of `gcloud` and `aws`, work without them. If yours is in a variable, pass on that one by adding `env` beside `args`. In ADK:

```python
env={"HCLOUD_TOKEN": os.environ["HCLOUD_TOKEN"]}
```

In LangChain, write `"env": {...}` with the same content.

## n8n

n8n can only use a web address, so start OORTIA as one. On the computer where your clouds are connected:

```
oortia key n8n
oortia serve
```

The first line shows a key once. Keep it out of AI chats. The second line must stay open. For a computer that is always on, use [the Docker version](docker.md).

In n8n, open your **AI Agent** and add the tool **MCP Client Tool**. To use OORTIA without an AI, add the step **MCP Client**. Both need the same settings:

| Setting | Value |
|---|---|
| Endpoint | `http://127.0.0.1:8080/mcp`, or `http://host.docker.internal:8080/mcp` if n8n runs in Docker Desktop on the same computer |
| Server Transport | HTTP Streamable |
| Authentication | Bearer Auth, with the key from above |

n8n in the cloud cannot reach your computer. It needs [your own address with HTTPS](docker.md#5-share-the-address).

**There is no guard for n8n.** An agent there can ask `review_action` whether something is safe, but nothing makes it ask. Put n8n's own approval step in front of every tool that changes something, and [limit its cloud login](../README.md#what-it-cannot-do).

## Any other toolkit

- **Tools:** start `oortia mcp` as a local MCP server, or use the address from `oortia serve`.
- **Guard, in Python:** call `review` before you run a tool.
- **Guard, in any other language:** run `oortia guard "<command>"`. It prints the answer, and ends with the number 0 if the command may run.

```python
from oortia.guard import review

answer = review("run_shell", {"command": "terraform destroy"})
print(answer.stop)      # True
print(answer.decision)  # needs a person
print(answer.message)   # the reason, in words for your agent or for a person
```

## How the guard decides

`review` looks at the name of the tool. It also reads inputs whose names say that they hold a command or a program, such as `command`, `cmd`, `shell`, `script` or `code`. So use clear names: a tool `delete_server` is stopped, and a tool `do_it` with the input `text` is not understood.

- `allowed` and `not a cloud action`: `stop` is false.
- `needs a person`: `stop` is true. Show the message to a person, and let them run it or approve it. Never let the agent answer for them.
- `blocked`: `stop` is true. This is for things like deleting backups. Do not offer a way to approve it.

The guard does not catch everything. [What it can miss](guard.md).

## What was tested

On one Windows computer, with a pretend AI and no real cloud:

| Program | Tools | Guard |
|---|---|---|
| LangChain 1.7.1 | Yes | Yes |
| Google ADK 2.17.1 | Yes | Yes |
| n8n 2.50.23, in Docker | Yes | There is none |
