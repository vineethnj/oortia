# Everything OORTIA checks

85 checks. `oortia checks` prints the same list.

## Security

| Where | What it looks for |
|---|---|
| AWS | Two-step login on the root account |
| AWS | Access keys on the root account |
| AWS | Two-step login for people who use the AWS website |
| AWS | Old or unused access keys |
| AWS | Permanent keys with full control |
| AWS | S3 buckets open to the internet |
| AWS | Database and login ports open to the internet |
| AWS | Databases with a public address |
| AWS | Databases stored without encryption |
| AWS | A record of every action in the account |
| AWS | Servers that give out their login too easily |
| AWS | Passwords and keys written into Lambda settings |
| Every other cloud | Database and login ports open to the internet |
| Every other cloud | Servers without the company's firewall in front |
| Every other cloud | Databases that any address may connect to |
| Every other cloud | Databases that accept connections without encryption |
| Every other cloud | File storage open to the internet |
| Every other cloud | Domains that could be moved away |
| Google Cloud | Project rights given to everyone |
| Google Cloud | Programs with nearly full control of the project |
| Google Cloud | Permanent keys of service accounts |
| Google Cloud | API keys that open every service |
| Google Cloud | Servers that hold the keys to the whole project |
| Google Cloud | Apps that can get more rights than they were given |
| Google Cloud | Passwords and keys written into Cloud Run settings |
| Google Cloud | Open firewall rules that wait for your next server |
| Hostinger | Harmful files that Hostinger's scanner found |
| Hostinger | Website databases that any address may connect to |
| Hostinger | Firewall changes that are not active yet |
| Server | Databases and control ports open to other machines |
| Server | SSH logins with only a password |
| Server | Accounts without a password |
| Server | Other accounts with the same power as root |
| Server | A firewall inside the server |
| Server | Security updates that are waiting |
| GitHub | Leaked secrets that GitHub has found |
| GitHub | Files that usually hold passwords or keys |
| GitHub | Automated builds that strangers could take over |
| GitHub | Permanent cloud keys used by builds |
| GitHub | Outside build steps that can change without notice |
| GitHub | Packages with known security holes |

## Backups and recovery

| Where | What it looks for |
|---|---|
| AWS | Databases without automatic backups |
| AWS | Databases that one command can delete |
| AWS | DynamoDB tables without continuous backup |
| AWS | Server disks without a recent copy |
| AWS | S3 buckets that cannot recover deleted files |
| Every other cloud | Servers without backups at the company |
| Every other cloud | Databases without backups |
| Every other cloud | Servers and databases that one wrong command can delete |
| Every other cloud | File storage where deleted files are gone |
| Hostinger | Websites without a fresh backup |
| Server | A backup job on the server |

## Reliability

| Where | What it looks for |
|---|---|
| AWS | Databases that run in one data centre |
| AWS | Load balancers sending traffic to broken servers |
| Every other cloud | Databases that run on one machine |

## Performance

| Where | What it looks for |
|---|---|
| AWS | Databases running out of space |
| Server | Disks that are nearly full |
| Server | Too little memory or processor time |
| Server | Programs stopped because memory ran out |

## Cost

| Where | What it looks for |
|---|---|
| AWS | Disks attached to nothing |
| AWS | Reserved addresses that nothing uses |
| AWS | Servers that do almost nothing |
| AWS | Stopped servers whose disks still cost money |
| Every other cloud | Disks that nothing uses |
| Every other cloud | Internet addresses that nothing uses |
| Every other cloud | Servers that are off and still cost money |
| Google Cloud | A warning before the bill gets high |

## Upkeep

| Where | What it looks for |
|---|---|
| AWS | Certificates about to run out |
| AWS | Lambda functions on versions AWS no longer patches |
| Every other cloud | Servers made from a Linux version that no longer gets updates |
| Every other cloud | Database versions that no longer get fixes |
| Every other cloud | Certificates that are about to run out |
| Every other cloud | Domains and services that stop unless someone pays |
| Server | Automatic security updates |
| Server | Updates that need a restart to work |
| Server | Linux versions that no longer get updates |
| Server | Certificates that are about to run out |

## Deployments and Git

| Where | What it looks for |
|---|---|
| AWS | Deployments that failed and were left behind |
| Google Cloud | Cloud Run services that do not start |
| GitHub | Rules that protect the main branch |
| GitHub | Builds and deployments that fail on the main branch |

## Incidents

| Where | What it looks for |
|---|---|
| AWS | Alarms that are going off now |
| Every other cloud | Things the company itself reports as broken |
| Server | Services that have stopped working |
| Server | Containers that keep crashing |

## Not covered yet

- Accounts at other companies than AWS, Google Cloud, Azure, DigitalOcean, Hetzner, Hostinger and OVHcloud. Linux servers of every company can be checked over SSH
- Everything inside those accounts. Each check ends with a list of what it did not look at
- Windows servers, and what websites and apps do inside a server
- Aurora clusters, containers (ECS, EKS), queues and networks beyond open ports
- Slow queries, application errors and log contents
- Prices of servers and databases
- Root cause analysis, fixes and deployments
