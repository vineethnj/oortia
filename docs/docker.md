# OORTIA for a team, with Docker

You start OORTIA once, on a computer that is always on. It checks your clouds every day, and your team's AI agents all use one address.

- Agents get the same five tools as on a normal computer. All of them only read.
- Only the person at the server can connect a cloud. The team cannot, and no agent can.
- Everybody with a key sees the reports of everything that is connected.
- It does not send alerts yet. An agent sees the newest check when it asks.
- **The guard is not part of this.** It has to run on each person's own computer: [add it there](../README.md#add-it-to-your-ai-agent).

## 1. Build it

There is no ready-made image yet. This builds one from the code on GitHub, and takes a few minutes:

```
docker build -t oortia https://github.com/vineethnj/oortia.git
```

## 2. Make a key for each person

```
docker run -it --rm -v oortia:/data oortia key anna
```

The key is shown once. OORTIA stores only its fingerprint, so save the key in a password manager. Without a key, OORTIA does not start.

## 3. Give it a login that can only read

The container cannot see the logins on your computer. Put the ones you need in a file named `oortia.env`, one `NAME=value` on each line. Keep that file private, and never paste it into an AI chat.

| Cloud | What to put in the file |
|---|---|
| Google Cloud | `GOOGLE_APPLICATION_CREDENTIALS=/keys/google.json`, and add `-v /your/folder:/keys:ro` in step 4. The file is the key of a service account. On a server at Google you need neither: OORTIA uses that server's own service account |
| AWS | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_DEFAULT_REGION`. On a server at Amazon, use a role for the server instead |
| Azure | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` and `AZURE_SUBSCRIPTION_ID` |
| DigitalOcean | `DIGITALOCEAN_ACCESS_TOKEN` |
| Hetzner | `HCLOUD_TOKEN` |
| Hostinger | `HOSTINGER_API_TOKEN` |
| OVHcloud | `OVH_ENDPOINT`, `OVH_APPLICATION_KEY`, `OVH_APPLICATION_SECRET` and `OVH_CONSUMER_KEY` |
| GitHub | `GH_TOKEN` |
| Linux servers | Nothing in the file. Add `-v /your/ssh/folder:/home/oortia/.ssh:ro` in step 4. The folder needs the key and `known_hosts` |

Files that you share this way must be readable for user number 1000, because OORTIA does not run as root. To see which rights each login needs, run for example `docker run --rm oortia policy google`.

## 4. Start it

```
docker run -d --name oortia --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file oortia.env -v oortia:/data -p 127.0.0.1:8080:8080 oortia
```

Then connect each cloud. OORTIA shows which account it found, and you confirm it:

```
docker exec -it oortia oortia connect google <project ID>
docker exec -it oortia oortia check
```

It checks everything that is connected every 24 hours. For another time, end the `docker run` line with `serve --every 12h`.

## 5. Share the address

`127.0.0.1` means that only this computer can reach it. **Do not simply open the port to the internet.** The key travels with every request, so other people could read it on the way. Choose one:

- a private network, such as Tailscale or WireGuard
- a program that adds HTTPS, such as Caddy, in front of `127.0.0.1:8080`

Each person then adds the address to their agent, with their own key:

```
claude mcp add --transport http oortia https://oortia.example.com/mcp --header "Authorization: Bearer <key>"
```

For Codex, put the key in a setting named `OORTIA_KEY` first:

```
codex mcp add oortia --url https://oortia.example.com/mcp --bearer-token-env-var OORTIA_KEY
```

`https://oortia.example.com/health` answers `ok` without a key and says nothing else, so a monitor can watch it.

## Look after it

| To do this | Run this |
|---|---|
| See who has a key, and when it was last used | `docker exec oortia oortia key` |
| Take a key away. It stops at once | `docker exec oortia oortia key anna --remove` |
| Update | Repeat step 1, then `docker rm -f oortia`, then step 4. Keys and reports stay |
| Delete everything, with keys and reports | `docker rm -f oortia`, then `docker volume rm oortia` |

OORTIA keeps the newest 60 checks of each account.
