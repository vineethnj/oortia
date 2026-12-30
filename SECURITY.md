# Security

## Report a problem

Please report it in private. On the GitHub page, open **Security**, then **Report a vulnerability**. Do not open a public issue.

Most useful to us:

- a way to make OORTIA change something in a cloud
- a secret that reaches a report, the record or an AI agent
- text in a cloud name, file or workflow that makes an agent do something
- a common cloud command that the guard lets through

## What the design protects

| Risk | Protection |
|---|---|
| A bug or an agent makes OORTIA change something | A fixed list of read calls, checked at two points before anything is sent. A read-only login makes AWS enforce it too. |
| Some companies answer a plain question with a password or key | Not "only reading" but "only these exact addresses". Those that show secrets are not on the list, and redirects to other addresses are refused. |
| An SSH login can do more than read | One fixed script is sent. No name, setting or AI text is put into it. `oortia policy server` makes the server enforce it too. |
| A server pretends to be another one | OORTIA refuses a server whose identity your computer does not know, and an address that is not the one you confirmed. |
| An agent approves its own action | No approve tool exists. Approval happens in the agent's own question to you, or in your terminal. |
| An agent switches the guard off | Commands that edit the guard's settings or record need a person. |
| Hidden instructions in names, files or server answers | Text from outside is cleaned, shortened and marked as data. |
| A stranger finds the address of a team's OORTIA | Every request needs a key. Keys are long, random and stored only as fingerprints. Without one, the address says "ok" and nothing else. |
| Somebody in a team, or their agent, misuses the shared address | It offers the same five read-only tools. Connecting a cloud and making keys work only in a terminal on the server. |
| Someone edits the record | Each entry is chained to the one before, so `oortia log --verify` shows changes. |

## What it does not protect

- A server that was broken into can lie about itself. OORTIA reports what the server says.
- An agent that edits its own settings with a file tool, not a command, can switch the guard off.
- Someone with full access to your computer can rebuild the whole record so that it looks unchanged.
- The guard does not read commands over 60,000 characters, or ones that grow without end. It asks a person instead.
- The guard does not see what a compiled program or an unknown tool does inside.
- OORTIA has no HTTPS of its own. If other computers use a shared OORTIA, put HTTPS or a private network in front of it.
- Everybody with a key to a shared OORTIA sees everything that is connected to it.
- OORTIA has not been reviewed by an outside security expert.
