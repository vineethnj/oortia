# What happens to your data

**OORTIA has no server.** Nothing is sent to the people who make it. There is no tracking and no account to create.

## What it reads

- **AWS:** settings, such as whether a database has backups. It never opens files in your buckets, rows in your databases, log contents or stored secrets. It does read the settings of Lambda functions, because secrets are often left there by mistake. It reports the name of the setting and never its value.
- **Google Cloud, Azure, DigitalOcean, Hetzner, Hostinger and OVHcloud:** lists and settings of servers, firewalls, disks, addresses, databases, file storage, certificates and domains. At Google also who has which role, how old keys are, the settings of Cloud Run, and whether the project can be billed. At Hostinger also when each service must be paid. It never opens your files, data, mail or logs. DigitalOcean can put database passwords in its list of databases. OORTIA throws them away at once.
- **Servers:** settings and names, such as the Linux version, open ports, SSH settings, waiting updates, accounts, failed services, disk space and when certificates end. It never opens your websites, databases, log contents, private keys or passwords. With `--sudo` it asks Linux which accounts have an empty password, and gets only their names.
- **Open ports from outside:** when a database on your server listens to the whole network, your computer tries once to connect to that port and hangs up at once.
- **GitHub:** the list of files, workflow files, branch rules, recent runs and security alerts.
- **Commands your agent wants to run,** if you install the guard.

## Where it goes

- Requests go straight from your computer to the cloud company, GitHub and your servers, with the login you already have. OORTIA does not store passwords or keys. On a server without the `gcloud` or `az` program, it swaps the login you gave it for a short one, only at Google's (`oauth2.googleapis.com`) or Microsoft's (`login.microsoftonline.com`) own address. Hetzner and Hostinger do not say whose key it is, so OORTIA keeps a short fingerprint to notice a different key. It cannot be turned back into the key. For a server it can remember where your key file is, and only `ssh` opens it.
- Reports, dismissed problems and a record of guard decisions are kept in one file on your computer: `~/.oortia/oortia.db`. The record holds only commands that touch a cloud. Known kinds of secrets are removed first.
- **If an AI agent calls OORTIA, the answer goes to that agent's AI company.** It includes names of your resources and what is wrong with them. If you do not want that, use the command line yourself and do not install the server.

- **If you share it with a team** through [Docker](docs/docker.md), everybody with a key can read the reports of everything that is connected. Of each key, only a fingerprint and the day of its last use are stored.
- **The plugin** gets its code from GitHub, and its libraries from the public Python package index, on the first start.

## What it leaves on a server

OORTIA makes no files of its own there. Linux writes its usual log lines: that someone signed in, that sudo was used, and on Red Hat systems that `dnf` ran.

## Delete it

`oortia uninstall` removes OORTIA from your agents and deletes the stored file. For the plugin and for Docker, see [the README](README.md#remove-it) and [the Docker page](docs/docker.md#look-after-it). If you made a special login on a server, remove it there.
