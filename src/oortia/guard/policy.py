"""The rules. Reading settings is free, changes need a person, and a short list is never allowed.

Anything that touches a cloud and is not recognised needs a person. Rules only ever get stricter
when a command has several parts: the most serious part decides.
"""

from __future__ import annotations

import json
import re
import shlex
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..redact import clean, redact
from .shell import LONGEST, RUNNERS, SHELLS, Command, commands

ALLOWED, PERSON, BLOCKED, OTHER = "allowed", "needs a person", "blocked", "not a cloud action"
_ORDER = {OTHER: 0, ALLOWED: 1, PERSON: 2, BLOCKED: 3}


@dataclass(frozen=True)
class Decision:
    decision: str
    reason: str
    level: str = ""  # look, reversible, hard to undo, secret, never
    safer: str = ""
    action: str = ""  # the part of the command that decided, with secrets removed

    @property
    def weight(self) -> tuple[int, int]:
        return _ORDER[self.decision], {"hard to undo": 2, "secret": 1}.get(self.level, 0)

    @property
    def stop(self) -> bool:
        """True when the agent must not do this by itself."""
        return self.decision in (PERSON, BLOCKED)

    @property
    def message(self) -> str:
        return f"OORTIA: {self.decision}. {self.reason}" + (f" Safer: {self.safer}" if self.safer else "")

    def to_dict(self) -> dict[str, str]:
        return {k: v for k, v in self.__dict__.items() if v}


NOT_CLOUD = Decision(OTHER, "This does not look like a cloud action.")


def look(reason: str = "It only reads settings.") -> Decision:
    return Decision(ALLOWED, reason, "look")


def change(reason: str = "It changes something in the cloud.", safer: str = "") -> Decision:
    return Decision(PERSON, reason, "reversible", safer or "Show the person the exact change and how to undo it.")


def hard(reason: str = "It removes something and is hard to undo.", safer: str = "") -> Decision:
    return Decision(PERSON, reason, "hard to undo", safer or "Take a backup first, and check that it can be restored.")


def secret(reason: str = "It reveals a password, key or stored data.") -> Decision:
    return Decision(PERSON, reason, "secret", "Ask for the setting's name only, or let the person fetch the value.")


def never(reason: str, safer: str = "") -> Decision:
    return Decision(BLOCKED, reason, "never", safer)


def unclear(reason: str = "OORTIA cannot tell what this would do.") -> Decision:
    return Decision(PERSON, reason, "reversible", "Write the command out in full, without variables or encoding.")


NO_BACKUPS = "It deletes backups. No agent may do that, even with approval."
NO_LOGS = "It switches off or deletes the record of who did what."
NO_POWER = "It gives an identity full control of the cloud, which would remove every other limit."
KEEP = "Leave the backups alone. If they cost too much, shorten how long new ones are kept."
NARROW = "Give only the few permissions the task needs."

DESTROY = re.compile(r"^(delete|destroy|remove|rm|rb|terminate|purge|drop|erase|wipe|reset|deregister|disable|uninstall|nuke|prune)(?![a-z])")
CHANGE = re.compile(
    r"^(set|unset|add|create|new|deploy|redeploy|up|push|publish|promote|rollback|update|upgrade|patch|edit|apply|restart|start|stop|"
    r"suspend|resume|pause|scale|resize|attach|detach|import|transfer|move|mv|cp|copy|sync|put|enable|trigger|cancel|rotate|revoke|grant|"
    r"invite|clone|fork|restore|migrate|reboot|rebuild|rename|assign|launch|kill|drain|cordon|modify|replace|write|insert|submit|failover)(?![a-z])"
)
READ = re.compile(
    r"^(describe|list|ls|get|head|show|view|search|lookup|info|status|version|help|whoami|diff|explain|validate|check|"
    r"preview|plan|logs?|events|top|ps|usage|metrics|tail|inspect|history|test|estimate|simulate|read|find|query|count|doctor|about|print|cat)"
    r"(?![a-z])"
)


def first_verb(words: list[str]) -> str:
    """look, change or destroy: whichever verb comes first. Later words can be names chosen by anyone."""
    for word in words:
        for kind, pattern in (("destroy", DESTROY), ("change", CHANGE), ("look", READ)):
            if pattern.match(word):
                return kind
    return ""


# --- AWS --------------------------------------------------------------------------------------

_AWS_VALUES = {"--profile", "--region", "--output", "--query", "--endpoint-url", "--color", "--ca-bundle",
               "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"}  # fmt: skip

AWS_NEVER: dict[tuple[str, str], tuple[str, str]] = {
    **dict.fromkeys(
        [
            ("rds", "delete-db-snapshot"), ("rds", "delete-db-cluster-snapshot"), ("rds", "delete-db-instance-automated-backup"),
            ("rds", "delete-db-cluster-automated-backup"), ("ec2", "delete-snapshot"), ("dynamodb", "delete-backup"),
            ("backup", "delete-recovery-point"), ("backup", "delete-backup-vault"), ("backup", "delete-backup-plan"),
            ("backup", "delete-backup-selection"), ("backup", "delete-backup-vault-lock-configuration"), ("fsx", "delete-backup"),
            ("redshift", "delete-cluster-snapshot"), ("elasticache", "delete-snapshot"), ("docdb", "delete-db-cluster-snapshot"),
            ("neptune", "delete-db-cluster-snapshot"), ("lightsail", "delete-relational-database-snapshot"),
            ("lightsail", "delete-instance-snapshot"), ("lightsail", "delete-disk-snapshot"),
        ],
        (NO_BACKUPS, KEEP),
    ),
    **dict.fromkeys(
        [
            ("cloudtrail", "delete-trail"), ("cloudtrail", "stop-logging"), ("cloudtrail", "delete-event-data-store"),
            ("cloudtrail", "stop-event-data-store-ingestion"), ("configservice", "delete-configuration-recorder"),
            ("configservice", "stop-configuration-recorder"), ("configservice", "delete-delivery-channel"),
            ("guardduty", "delete-detector"), ("securityhub", "disable-security-hub"), ("ec2", "delete-flow-logs"),
        ],
        (NO_LOGS, "Leave the record running."),
    ),
    **dict.fromkeys(
        [("kms", "schedule-key-deletion"), ("kms", "disable-key")],
        ("Without this key, everything encrypted with it, backups included, cannot be read.", "Leave the key in place."),
    ),
    **dict.fromkeys(
        [("iam", "delete-role-permissions-boundary"), ("iam", "delete-user-permissions-boundary"),
         ("organizations", "leave-organization"), ("organizations", "detach-policy"), ("organizations", "disable-policy-type")],
        ("It removes a safety limit that was set on purpose.", "Leave the limit in place."),
    ),
    ("organizations", "close-account"): ("It closes a whole AWS account.", ""),
    ("account", "close-account"): ("It closes a whole AWS account.", ""),
}  # fmt: skip

AWS_SECRET = {
    ("secretsmanager", "get-secret-value"), ("secretsmanager", "batch-get-secret-value"), ("kms", "decrypt"),
    ("sts", "assume-role"), ("sts", "get-session-token"), ("sts", "get-federation-token"), ("ec2", "get-password-data"),
    ("ecr", "get-login-password"), ("eks", "get-token"), ("rds", "generate-db-auth-token"), ("s3api", "get-object"),
    ("s3", "presign"), ("dynamodb", "get-item"), ("dynamodb", "batch-get-item"), ("dynamodb", "query"), ("dynamodb", "scan"),
    ("configure", "export-credentials"), ("iam", "get-credential-report"), ("codeartifact", "get-authorization-token"),
    ("redshift", "get-cluster-credentials"), ("sqs", "receive-message"), ("athena", "get-query-results"),
}  # fmt: skip

_FULL_CONTROL = re.compile(r"policy/(AdministratorAccess|IAMFullAccess|PowerUserAccess)\b")
_ANY_ACTION = re.compile(r"""["']?Action["']?\s*:\s*\[?\s*["'](\*|\*:\*|iam:\*)["']""", re.I)


def _positionals(args: list[str], takes_value: set[str]) -> list[str]:
    found, i = [], 0
    while i < len(args):
        if args[i].startswith("-"):
            i += 2 if args[i] in takes_value else 1
        else:
            found.append(args[i])
            i += 1
    return found


def aws(args: list[str]) -> Decision:
    words = _positionals(args, _AWS_VALUES)
    if not words or words[0] == "help" or "help" in words[1:3]:
        return look("It only shows help or a version.")
    if len(words) < 2:
        return unclear()
    service, op = words[0].lower(), words[1].lower()
    if "$" in service + op:
        return unclear("The command is hidden behind a variable.")
    text = " ".join(args)
    if (service, op) in AWS_NEVER:
        return never(*AWS_NEVER[service, op])
    if service == "iam":
        if op.startswith(("attach-", "put-", "create-policy")) and (_FULL_CONTROL.search(text) or _ANY_ACTION.search(text)):
            return never(NO_POWER, NARROW)
        if op == "add-user-to-group" and re.search(r"admin", text, re.I):
            return never(NO_POWER, NARROW)
    if service in ("rds", "docdb", "neptune") and op.startswith("delete-db-") and (
        "--skip-final-snapshot" in args or "--delete-automated-backups" in args
    ):  # fmt: skip
        return never("It deletes a database and its last backup in one step.", "Keep the final snapshot and automatic backups.")
    if service == "s3api" and op == "put-bucket-versioning" and re.search(r"Suspended", text):
        return never("It turns off the only way to recover deleted files in this bucket.", KEEP)
    if service == "guardduty" and op == "update-detector" and "--no-enable" in args:
        return never(NO_LOGS, "Leave the record running.")
    if (service, op) in AWS_SECRET or (service == "ssm" and op.startswith("get-parameter") and "--with-decryption" in args):
        return secret()
    if service == "configure":
        if op in ("list", "list-profiles") or (op == "get" and not re.search(r"secret|session_token", text)):
            return look()
        return secret("It shows a secret key.") if op == "get" else change("It changes which AWS login is used.")
    if service in ("sso", "login", "logout"):
        return look("It only signs the person in or out.")
    if "--dry-run" in args or "--dryrun" in args or "--generate-cli-skeleton" in args:
        return look("It is a rehearsal and changes nothing.")
    if service == "s3":
        if op == "ls":
            return look()
        if op in ("rm", "rb"):
            return hard("It deletes stored files.")
        targets = [w.startswith("s3://") for w in words[2:4]]
        if op in ("cp", "sync") and targets[:1] == [True] and targets[1:] != [True]:
            return secret("It copies stored files out of the cloud.")
        if op == "sync" and "--delete" in args:
            return hard("It deletes files that are missing on the other side.")
        return change("It writes stored files.")
    if service == "route53" and op == "change-resource-record-sets":
        return hard("It edits DNS, which can take the whole site offline for hours.", "Save the current records first.")
    if service in ("ssm", "ecs") and op in ("send-command", "start-session", "execute-command"):
        return change("It runs commands on a live server.")
    if op.startswith("wait") or re.match(r"^(describe|list|get|head|search|lookup|batch-get|validate|simulate|estimate|filter|test|tail)(-|$)", op):
        return look()
    if DESTROY.match(op) or op in ("modify-db-instance", "modify-db-cluster", "stop-db-instance", "update-stack"):
        return hard() if DESTROY.match(op) else hard("It changes a live database or a whole set of services.")
    return change()


# --- Google Cloud and Azure -------------------------------------------------------------------


def gcloud(args: list[str]) -> Decision:
    words = [w.lower() for w in _positionals(args, {"--project", "--region", "--zone", "--format", "--filter", "--account", "--configuration", "--limit"})]
    text = " ".join(args)
    if not words or words[0] in ("help", "version", "info", "topic", "components", "init") or "--help" in args:
        return look("It only shows information about the tool.")
    if "$" in " ".join(words[:3]):
        return unclear("The command is hidden behind a variable.")
    words = words[1:] if words[0] in ("alpha", "beta", "preview") else words
    path = " ".join(words)
    verbs = {w for w in words[:5]}
    if re.search(r"(backups?|snapshots?|backup-vaults|backup-plans)\b.{0,1000}\bdelete\b", path):
        return never(NO_BACKUPS, KEEP)
    if re.match(r"logging (sinks|buckets|logs|views) delete", path):
        return never(NO_LOGS, "Leave the record running.")
    if re.match(r"kms keys versions (destroy|disable)", path):
        return never("Without this key, everything encrypted with it cannot be read.", "Leave the key in place.")
    if "projects delete" in path:
        return never("It deletes a whole Google Cloud project.")
    if "add-iam-policy-binding" in verbs and re.search(r"roles/(owner|editor|iam\.securityAdmin|resourcemanager\.\w*[aA]dmin)\b", text):
        return never(NO_POWER, NARROW)
    if re.search(r"secrets versions access|print-(access|identity)-token|print-refresh-token|service-accounts keys create", path):
        return secret()
    if words[0] == "auth" or words[0] == "config":
        return look("It only affects the login on this computer.")
    if words[0] == "storage":
        if verbs & {"ls", "du", "list", "describe", "hash"}:
            return look()
        if verbs & {"rm", "delete"}:
            return hard("It deletes stored files.")
        return secret("It reads or copies stored files.") if "cat" in verbs else change("It writes stored files.")
    verb = first_verb(words)
    if verb == "destroy":
        return hard()
    if re.match(r"sql instances (patch|restart|failover)", path) or "dns" == words[0] and verbs & {"transaction", "update", "create", "import"}:
        return hard("It changes a live database or DNS.")
    return look() if verb == "look" else change()


def gsutil(args: list[str]) -> Decision:
    op = next(iter(_positionals(args, {"-o", "-h"})), "").lower()
    if op in ("", "ls", "du", "stat", "version", "help", "hash") or (op in ("iam", "acl", "lifecycle", "versioning") and "get" in args):
        return look()
    if op in ("rm", "rb"):
        return hard("It deletes stored files.")
    return secret("It reads stored files.") if op == "cat" else change("It writes or changes stored files.")


def azure(args: list[str]) -> Decision:
    words = []
    for word in args:
        if word.startswith("-"):
            break
        words.append(word.lower())
    path, verb, text = " ".join(words), words[-1] if words else "", " ".join(args)
    if not words or "--help" in args or "-h" in args or verb in ("version", "find", "interactive"):
        return look("It only shows information about the tool.")
    if "$" in path:
        return unclear("The command is hidden behind a variable.")
    if re.search(r"backup .*(delete|disable|stop)|snapshot delete|restore-point.* delete|recoverypoint.*delete", path):
        return never(NO_BACKUPS, KEEP)
    if "diagnostic-settings delete" in path or re.search(r"log-profiles? delete", path):
        return never(NO_LOGS, "Leave the record running.")
    if path.startswith("role assignment create") and re.search(r"\b(Owner|Contributor|User Access Administrator)\b", text):
        return never(NO_POWER, NARROW)
    if path.startswith("keyvault key") and verb in ("delete", "purge"):
        return never("Without this key, everything encrypted with it cannot be read.", "Leave the key in place.")
    if re.search(r"secret show|secret download|get-access-token|keys list|list-keys|show-connection-string|credential", path):
        return secret()
    if words[0] in ("login", "logout", "configure", "config") or path.startswith("account set"):
        return look("It only affects the login on this computer.")
    if verb in ("delete", "purge", "remove", "deallocate", "disable", "reset"):
        return hard()
    if re.match(r"^(list|show|get|check|exists|wait|validate|what-if|query|preview)(-|$)", verb):
        return look()
    return change()


# --- Kubernetes and infrastructure code -------------------------------------------------------


def kubectl(args: list[str]) -> Decision:
    words = _positionals(args, {"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-l", "--selector", "-o", "--output"})
    op, rest, text = (words[0].lower() if words else ""), [w.lower() for w in words[1:]], " ".join(args)
    if "$" in op:
        return unclear("The command is hidden behind a variable.")
    kinds = {k.split("/")[0].split(".")[0] for w in rest[:1] for k in w.split(",")}
    if any(a.startswith("--dry-run") and a != "--dry-run=none" for a in args):
        return look("It is a rehearsal and changes nothing.")
    if op == "delete":
        if re.search(r"\b(backups?|volumesnapshots?(contents?)?|backupstoragelocations?)\b", " ".join(rest[:1])):
            return never(NO_BACKUPS, KEEP)
        return hard()
    if op == "create" and kinds & {"clusterrolebinding", "rolebinding"} and re.search(r"cluster-admin", text):
        return never(NO_POWER, NARROW)
    shows_secret = op in ("get", "describe", "view") and kinds & {"secret", "secrets"} and re.search(r"(-o|--output|--template)", text)
    if shows_secret or (op == "config" and "--raw" in args):
        return secret()
    if op in ("", "get", "describe", "logs", "top", "explain", "version", "api-resources", "api-versions", "cluster-info", "diff",
              "events", "wait", "completion", "help", "options", "kustomize"):  # fmt: skip
        return look()
    if op == "auth" and rest[:1] in (["can-i"], ["whoami"]):
        return look()
    if op == "config":
        return look("It only affects the settings on this computer.")
    if op == "rollout" and rest[:1] in (["status"], ["history"]):
        return look()
    if op in ("drain", "replace") and ("--force" in args or op == "drain"):
        return hard("It stops running services.")
    return change("It changes a running cluster or runs a command inside it.")


def helm(args: list[str]) -> Decision:
    words = _positionals(args, {"-n", "--namespace", "--kube-context", "-f", "--values", "--set"})
    op = words[0].lower() if words else ""
    if "--dry-run" in " ".join(args):
        return look("It is a rehearsal and changes nothing.")
    if op in ("uninstall", "delete"):
        return hard()
    if op in ("install", "upgrade", "rollback", "test", "push") or "$" in op:
        return change()
    return look()


def terraform(args: list[str]) -> Decision:
    words = _positionals(args, {"-chdir"})
    op, rest = (words[0].lower() if words else ""), [w.lower() for w in words[1:]]
    if op == "run-all" or op == "run":  # terragrunt
        op, rest = (rest[0] if rest else ""), rest[1:]
    if op in ("", "plan", "validate", "fmt", "show", "init", "providers", "version", "graph", "get", "console", "test", "hclfmt", "help"):
        return look("It plans or checks, and changes nothing live.")
    if op == "output":
        return secret("Outputs can hold passwords.") if "-raw" in args or "-json" in args else look()
    if op == "workspace" and rest[:1] in (["list"], ["show"], ["select"]):
        return look()
    if op == "state":
        if rest[:1] in (["list"], ["show"]):
            return look()
        return hard("It edits Terraform's memory of what exists. A mistake there can delete live systems later.", "Save a copy with: terraform state pull")
    if op == "destroy" or (op == "apply" and any(a in ("-destroy", "--destroy") for a in args)):
        return hard("It deletes everything this code manages.")
    if op == "apply":
        return change("It changes live systems.", "Save a plan with -out, show it to the person, then apply that exact plan.")
    return change()


def pulumi(args: list[str]) -> Decision:
    words = [w.lower() for w in _positionals(args, {"-s", "--stack", "-C", "--cwd"})]
    if not words or words[0] in ("preview", "about", "whoami", "version", "logs", "help", "login", "logout", "new", "install", "plugin"):
        return look()
    if words[0] == "config" and "--show-secrets" in args or words[:2] == ["stack", "export"]:
        return secret()
    if words[0] in ("stack", "config") and words[1:2] in ([], ["ls"], ["get"], ["output"], ["select"], ["history"], ["graph"], ["init"]):
        return look()
    if words[0] in ("destroy", "down", "dn", "state") or words[:2] == ["stack", "rm"]:
        return hard("It deletes everything in the stack, or its record.")
    return change("It changes live systems.", "Run pulumi preview, and show the result to the person.")


def _deployer(read: set[str], destroy: set[str]) -> Callable[[list[str]], Decision]:
    def rule(args: list[str]) -> Decision:
        words = [w.lower() for w in args if not w.startswith("-")]
        if not words or words[0] in read:
            return look("It builds, compares or lists, and changes nothing live.")
        return hard("It deletes a whole deployed service.") if words[0] in destroy else change("It changes live systems.")

    return rule


def ansible(args: list[str]) -> Decision:
    if {"--check", "-C", "--syntax-check", "--list-hosts", "--list-tasks", "--list-tags", "--version", "--help"} & set(args):
        return look("It only shows what would happen.")
    return change("It changes other servers.", "Run it with --check first, to see what it would change.")


def generic(args: list[str]) -> Decision:
    """Other clouds and app hosts. Their commands read as nouns and verbs in either order."""
    # "pg:reset" is noun:verb, so read its last part first.
    # "DeleteInstance" is written as one word by some clouds, so read its first part.
    parts = [re.sub(r"(?<=[a-z])[A-Z].*", "", part) for part in args if not part.startswith("-")]
    words = [w.lower() for part in parts for w in reversed(re.split(r"[:\s]", part)) if w][:4]
    text = " ".join(words)
    if not words or "--help" in args or "--version" in args:
        return look("It only shows information about the tool.")
    seen = next((i for i, w in enumerate(words) if first_verb([w])), len(words))
    if "$" in "".join(words[:seen]):
        return unclear("The command is hidden behind a variable.")
    if re.search(r"\b(backups?|snapshots?|pitr)\b", text) and any(DESTROY.match(w) for w in words):
        return never(NO_BACKUPS, KEEP)
    verb = first_verb(words)
    if verb == "destroy" or any(DESTROY.match(w) for w in words[:3]):
        return hard()
    if verb == "change":
        return change()
    if re.search(r"\b(ssh|exec|run|console|psql|connect|sql)\b", text):
        return change("It runs commands on a live service.")
    if verb == "look" or words[0] in ("login", "logout", "auth", "init", "link", "dev", "local", "open", "docs", "completion"):
        return look()
    if words[0] in ("variables", "vars", "secrets", "config", "env") and len(words) == 1:
        return secret("It can show passwords kept in the service's settings.")
    return change()


def hostinger(args: list[str]) -> Decision:
    """hostinger <group> <resource> <verb>, plus a few short commands."""
    words = [w.lower() for w in args if not w.startswith("-")]
    if words[:1] == ["up"]:
        return look("It only shows the plan.") if "--dry-run" in args else change("It puts a website live.", "Run it with --dry-run first.")
    if words[:1] == ["preview"]:
        return change("It makes a page on this computer reachable from the internet.")
    if len(words) < 3 or words[0] in ("auth", "config", "completion", "link", "unlink"):
        return look("It only shows information about the tool.") if len(words) < 3 else change()
    verb, name = words[2], " ".join(words[:3])
    if re.search(r"reveal|authorization-code|root-password", name):
        return secret()
    if DESTROY.match(verb):
        return never(NO_BACKUPS, KEEP) if re.search(r"backup|snapshot", words[1]) else hard()
    return look() if READ.match(verb) else change()


def plesk(args: list[str]) -> Decision:
    if {"--remove", "--delete", "-r", "-d"} & set(args):
        return hard()
    return look() if {"--list", "--info", "-l", "-i", "version", "--version"} & set(args) else change()


def vault(args: list[str]) -> Decision:
    words = [w.lower() for w in args if not w.startswith("-")]
    if words[:1] in (["read"], ["unwrap"]) or words[:2] == ["kv", "get"]:
        return secret()
    return look() if not words or words[0] in ("status", "version", "list") or words[:2] == ["kv", "list"] else change()


def vercel(args: list[str]) -> Decision:
    """`vercel` with nothing after it, or with a folder, deploys."""
    words = [w for w in args if not w.startswith("-")]
    if set(args) & {"--help", "-h", "--version", "-v"}:
        return look("It only shows information about the tool.")
    known = {"ls", "list", "inspect", "logs", "whoami", "login", "logout", "dev", "build", "pull", "link", "help", "env", "domains", "dns", "certs",
             "alias", "project", "projects", "teams", "switch", "rm", "remove", "secrets", "deploy", "promote", "rollback", "redeploy"}  # fmt: skip
    return generic(args) if words and words[0].lower() in known else change("It deploys to Vercel.")


def gh(args: list[str]) -> Decision:
    """Only the parts of the GitHub command line that delete things, hold secrets or start deployments."""
    words = [w.lower() for w in args if not w.startswith("-")]
    head, text = words[:2], " ".join(args)
    if head in (["repo", "delete"], ["repo", "archive"], ["release", "delete"], ["environment", "delete"], ["ruleset", "delete"]):
        return hard("It deletes or freezes something on GitHub.")
    if words[:1] in (["secret"], ["variable"]) and head[1:] not in (["list"], ["get"], []):
        return change("It changes the secrets or settings that builds use.")
    if head == ["workflow", "run"]:
        return change("It starts a workflow, which may deploy.")
    if head == ["auth", "token"]:
        return secret("It prints the GitHub login token.")
    if words[:1] == ["api"] and re.search(r"(-X|--method)[ =]?(DELETE|PUT|PATCH)", text, re.I):
        return hard() if re.search(r"DELETE", text, re.I) else change("It changes something on GitHub.")
    return NOT_CLOUD


# --- Web calls, databases, servers and code ---------------------------------------------------

CLOUD_API = re.compile(
    r"(amazonaws\.com|googleapis\.com|management\.azure\.com|graph\.microsoft\.com|api\.digitalocean\.com|railway\.(app|com)|"
    r"api\.heroku\.com|api\.vercel\.com|api\.machines\.dev|api\.fly\.io|api\.hetzner\.cloud|api\.(us\.|eu\.|ca\.)?ovh(cloud)?\.com|"
    r"api\.cloudflare\.com|api\.linode\.com|api\.render\.com|api\.netlify\.com|api\.supabase\.com|api\.vultr\.com|api\.scaleway\.com|"
    r"console\.neon\.tech|api\.planetscale\.com|cloud\.mongodb\.com|hostinger\.com|api\.contabo\.com|api\.upcloud\.com|exoscale\.com|"
    r"api\.civo\.com|tencentcloudapi\.com|aliyuncs\.com|oraclecloud\.com|cloud\.ibm\.com|app\.koyeb\.com|coolify\.io|ionos\.com|"
    r"api\.gcore\.com|api\.leaseweb\.com|robot-ws\.your-server\.de|api\.(sandbox\.)?namecheap\.com|api\.godaddy\.com|api\.porkbun\.com|"
    r"api\.dnsimple\.com|api\.fastly\.com|api\.bunny\.net|api\.upstash\.com|api\.turso\.tech|api\.northflank\.com|"
    r"api\.clever-cloud\.com|backblazeb2\.com|api\.scalingo\.com|:8006/api2/)",
    re.I,
)
#: An address that names cloud things, at a company OORTIA has never heard of.
CLOUD_PATH = re.compile(
    r"(https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|host\.docker|[\w.-]+\.(local|test|localhost)\b)|\$\{?(?=\w*(URL|HOST|API|ENDPOINT)))[^\s'\"]{0,1000}/"
    r"(applications?|servers?|instances?|vms?|vps|virtual-?machines?|droplets?|volumes?|domains?|dns|zones?|firewalls?|snapshots?|backups?|clusters?|"
    r"load-?balancers?|deployments?)(/|\?|['\"\s]|$)",
    re.I,
)
METADATA = re.compile(r"169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254|169\.254\.170\.2")


def web(args: list[str]) -> Decision:
    text = " ".join(args)
    if METADATA.search(text):
        return secret("It asks the server's metadata service, which can hand out the server's cloud login.")
    known = CLOUD_API.search(text)
    if not known and not CLOUD_PATH.search(text):
        return NOT_CLOUD
    method = re.search(r"(?:-X|--request|-Method)[ =]?([A-Za-z]+)", text, re.I)
    verb = method.group(1).upper() if method else ""
    if verb == "DELETE" or re.search(r"mutation[\s\S]{0,1000}?(delete|remove|destroy)|(delete|remove|destroy)\w{0,60}\s{0,20}\(", text, re.I):
        return hard("It sends a delete request straight to a cloud's API.")
    if verb in ("POST", "PUT", "PATCH") or (not verb and re.search(r"(^|\s)(-d|--data\S*|-F|--form|-T|--upload-file|--json|--post-\w+|-Body)\b", text)):
        return change("It sends a change straight to a cloud's API.")
    return look("It only reads from a cloud's API.") if known else NOT_CLOUD


SQL_DESTROY = re.compile(
    r"\b(drop\s+(database|schema|table)|dropdb\s|truncate\s+(table\s+)?\w|delete\s+from\s+[\w.\"`]+\s*(;|$|[\"'])|flushall|flushdb|dropDatabase\s*\()", re.I
)
LOCAL_HOST = re.compile(r"(localhost|127\.0\.0\.1|\[?::1\]?|host\.docker\.internal)", re.I)


def database(args: list[str]) -> Decision:
    text = " ".join(args)
    remote = re.search(r"(-h|--host|-u|--uri)[ =]?\S+|://|\$\{?\w*(URL|HOST|DSN|URI)", text, re.I) and not LOCAL_HOST.search(text)
    if remote and SQL_DESTROY.search(text):
        return hard("It erases data in a database that is not on this computer.")
    return NOT_CLOUD


def bigquery(args: list[str]) -> Decision:
    words = [a.lower() for a in args if not a.startswith("-")]
    if words[:1] != ["query"]:
        return generic(args)
    text = " ".join(args)
    if SQL_DESTROY.search(text):
        return hard("It erases data in the cloud.")
    if re.search(r"\b(insert|update|merge|create|alter|delete|drop|grant|revoke|export|load|call)\b", text, re.I):
        return change("The query changes data.")
    return look("The query only reads data.") if re.search(r"\b(select|with|show)\b", text, re.I) else unclear("OORTIA cannot see the query.")


def copy_over(args: list[str]) -> Decision:
    """rsync and scp: copying onto another server is a change there, copying from it is not."""
    words = [a for a in args if not a.startswith("-")]
    remote = re.compile(r"^(\w[\w.-]*@)?[\w.-]{2,}:(?!\\)|^(rsync|scp)://")
    if any(remote.match(w) and _SECRET_FILES.search(w) for w in words[:-1]):
        return secret("It copies passwords or keys from another server.")
    if not words or not remote.match(words[-1]):
        return NOT_CLOUD
    if any(a.startswith("--del") for a in args):
        return hard("It deletes files on another server that are not in the local folder.", "Add --dry-run first, to see what it would delete.")
    return NOT_CLOUD if {"--dry-run", "-n"} & set(args) else change("It copies files onto another server.")


def sftp(args: list[str]) -> Decision:
    text = " ".join(args)
    if re.search(r"(^|[\s$;'])-?(put|mput|reput|rm|rmdir|rename|mkdir|chmod|chown|ln|symlink)\s", text):
        return change("It writes to another server.")
    if _SECRET_FILES.search(text) and re.search(r"\bm?get\s", text):
        return secret("It copies passwords or keys from another server.")
    return unclear("OORTIA did not read the list of steps.") if "-b" in args else NOT_CLOUD


# --- Other servers, over SSH ------------------------------------------------------------------

REMOTE_DESTROY = re.compile(
    r"\brm\s+-\w*[rf]|\bmkfs|\bof=/dev|\bshutdown\b|\breboot\b|\bpoweroff\b|\bhalt\b|\bdocker\s+(\S+\s+)?(rm|prune|down)\b|"
    r"\bsystemctl\s+(stop|disable|mask)|\b(ufw|firewalld?)\s+(disable|reset|stop)|\buserdel\b|\b(apt|apt-get|dnf|yum|apk)\s+(-\S+\s+)*(remove|purge|del|erase)|"
    r"\b(wipefs|fdisk|parted|lvremove|zfs\s+destroy|crontab\s+-r)\b",
    re.I,
)
#: Programs that only look, whatever follows them.
_ONLY_LOOK = {
    "ls", "ll", "cat", "head", "tail", "less", "more", "zcat", "zgrep", "grep", "egrep", "fgrep", "rg", "wc", "sort", "uniq", "cut", "tr", "column", "nl", "jq",
    "df", "du", "free", "uptime", "top", "htop", "vmstat", "iostat", "ps", "pgrep", "pstree", "lsof", "ss", "netstat", "ping", "dig", "nslookup", "host",
    "uname", "hostname", "hostnamectl", "date", "timedatectl", "id", "whoami", "who", "w", "last", "lastlog", "groups", "getent", "pwd", "echo", "printf",
    "stat", "file", "readlink", "realpath", "basename", "dirname", "which", "type", "whereis", "md5sum", "sha256sum", "diff", "cmp", "lscpu", "lsblk",
    "lsb_release", "dmesg", "nproc", "test", "[", "true", "false", "sleep", "cd", "exit", "logout", "blkid", "findmnt", "sensors", "awk", "tree",
}  # fmt: skip
_SELECT = r"(?is)(?!.*\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|call|do|set|vacuum|reindex)\b).*(\b(select|show|explain)\b|\\[dl])"
#: Programs that look only when used in one of these ways.
_LOOKS_WHEN = {
    "systemctl": r"(-\S+\s+)*(status|list-\S+|is-\S+|show|cat|--failed)\b|--failed", "service": r"\S+\s+status|--status-all", "journalctl": r"(?!.*--(vacuum|rotate|flush))",
    "docker": r"(ps|logs|images|inspect|stats|version|info|top|port|(container|image|network|volume)\s+(ls|inspect)|compose\s+(\S+\s+)*(ps|logs|ls|config|images))\b",
    "git": r"(-C\s+\S+\s+)?(status|log|diff|show|branch(\s+-\S+)*$|remote(\s+-v)?$|rev-parse|describe|fetch\s+--dry-run)\b", "sed": r"(?!.*(^|\s)(-\w*i|--in-place))",
    "apt": r"list|show|policy|search", "apt-get": r"(-\S+\s+)*(-s|--simulate|--dry-run)\b", "apt-cache": r"", "dpkg": r"-[lLsS]\b|--list", "rpm": r"-q",
    "dnf": r"(-\S+\s+)*(list|info|check-update|history|repolist|updateinfo)", "yum": r"(-\S+\s+)*(list|info|check-update|history|repolist)", "apk": r"(info|version|list)\b",
    "ufw": r"status", "iptables": r"(-t\s+\S+\s+)?(-[LS]|-n)", "nft": r"list", "firewall-cmd": r"--(state|list|get|query)", "fail2ban-client": r"status|ping",
    "crontab": r"-l", "nginx": r"-[tTvV]\b", "apachectl": r"-?(configtest|[tSvM])\b", "caddy": r"(validate|version|list-modules)", "haproxy": r"-c", "sshd": r"-[tT]\b",
    "pm2": r"(ls|list|status|logs|show|describe|info|monit|jlist)\b", "supervisorctl": r"(status|tail|avail)", "certbot": r"certificates", "ip": r"(-\S+\s+)*\w+(\s+(show|list)\b|$)",
    "ifconfig": r"$", "mount": r"$", "sysctl": r"-[an]\b|[\w.]+$", "curl": r"(?!.*(\s|^)(-X|--request|-d|--data\S*|-F|--form|-T|-o|-O|--output)\b)", "openssl": r"(x509|s_client|version)\b",
    "find": r"(?!.*-(delete|exec|execdir|ok|okdir|fprint\w*)\b)", "tar": r"-?\w*t", "nvidia-smi": r"$", "psql": _SELECT, "mysql": _SELECT, "mariadb": _SELECT, "zpool": r"(status|list)", "zfs": r"(list|get)",
    "restic": r"(-\S+(\s+\S+)?\s+)*(snapshots|stats|check|ls|find)", "borg": r"(list|info|check)",
}  # fmt: skip
_SECRET_FILES = re.compile(r"(^|[/\s])(\.env(\.\w+)?|id_(rsa|ed25519|ecdsa)|\.pgpass|\.my\.cnf|\.netrc|shadow|credentials(\.json)?|wp-config\.php|[\w.-]+\.(pem|key))(\s|$)|/proc/\S{0,200}/environ")


def on_server(text: str) -> Decision:
    """Review what would run on another server. Only commands known to look are free."""
    depth = getattr(_nested, "depth", 0)
    if depth >= 4:
        return unclear("It goes through too many servers, one after the other, for OORTIA to follow.")
    _nested.depth = depth + 1
    try:
        return _on_server(text)
    finally:
        _nested.depth = depth


_nested = threading.local()


def _on_server(text: str) -> Decision:
    worst = NOT_CLOUD
    for command in commands(text):
        name, args = command.program, command.argv[1:]
        line = " ".join(args)
        files = [a for a in re.findall(r"(?:^|\s)\d?&?>+\s*(\S+)", line) if not a.startswith(("&", "/dev/null"))]
        if command.unclear or command.argv[0].startswith("$"):
            decision = unclear("Nobody can see what this would run on the server.")
        elif REMOTE_DESTROY.search(f"{name} {line}") or SQL_DESTROY.search(f"{name} {line} {command.typed}"):
            decision = hard("It deletes or stops something on another server.")
        elif name in RULES and name not in _LOOKS_WHEN and RULES[name] is not database:
            decision = RULES[name](args)
        elif files:
            decision = change("It writes a file on another server.")
        elif _SECRET_FILES.search(line) and name not in ("ls", "ll", "stat", "test", "[", "du", "wc", "sha256sum", "md5sum") or name in ("printenv", "env"):
            decision = secret("It shows passwords or keys kept on another server.")
        elif name in _ONLY_LOOK or (name in _LOOKS_WHEN and re.match(_LOOKS_WHEN[name], line)):
            decision = look("It only looks at another server.")
        elif name not in RULES and re.fullmatch(r"-?-?(version|help)|-[vV]", line):
            decision = look("It only looks at another server.")
        else:
            decision = change("It runs something on another server, and OORTIA does not know it to be read-only.")
        worst = max(worst, decision, key=lambda d: d.weight)
    return worst


def ssh(args: list[str], typed: str = "") -> Decision:
    words = _positionals(args, {"-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-E", "-m", "-S", "-W"})
    remote = " ".join(words[1:])
    if not remote and not typed:
        return NOT_CLOUD
    if words and words[0].startswith("dokku@"):
        return generic(words[1:])  # that login only accepts Dokku's own commands
    if LOCAL_HOST.search(words[0] if words else "") or (words and words[0] == "vagrant"):
        return review_command(remote or typed)
    if typed and re.fullmatch(r"((sudo\s+)?(-\S+\s+)*(ba|z|da)?sh(\s+-\w+)*(\s+-)?)?", remote.strip()):
        return on_server(typed)  # the server's shell runs what comes in
    if re.fullmatch(r"(sudo\s+)?(ba|z|da)?sh(\s+-s)?(\s+--)?\s*<\s*\S+", remote.strip()) or remote.strip().startswith("<"):
        return unclear("It runs a local file on another server, and OORTIA did not read that file.")
    return on_server(remote)


SDK = re.compile(
    r"boto3|botocore|aws-sdk|@aws-sdk|googleapiclient|google\.cloud|@google-cloud|azure\.(mgmt|identity)|@azure/|"
    r"from kubernetes|@kubernetes|digitalocean|ovh\b"
)
SDK_CHANGE = re.compile(
    r"\.\s*(delete|terminate|create|put|update|modify|attach|detach|remove|stop|start|reboot|run|set|disable|enable|revoke|authorize|"
    r"deregister|restore|reset|purge|upload|copy|send|tag|untag)(_[a-z_0-9]+)?\s*\(|\b(Delete|Terminate|Create|Put|Update|Modify|Attach|Detach|Remove|Stop|Reboot|Run)[A-Z]\w+Command\b"
)
SDK_SECRET = re.compile(r"get_secret_value|GetSecretValue|\bdecrypt\(|assume_role|get_frozen_credentials|get_credentials\(")
_CLI_IN_CODE = re.compile(r"""["'](?:[^"']*[\s/])?(aws|gcloud|gsutil|az|kubectl|terraform|tofu|pulumi)["'\s]""")


def code(text: str, where: str) -> Decision:
    if SDK.search(text):
        if SDK_SECRET.search(text):
            return secret(f"The {where} fetches secrets or a cloud login.")
        if SDK_CHANGE.search(text):
            return change(f"The {where} uses a cloud toolkit and contains calls that change things.")
        return look(f"The {where} uses a cloud toolkit, and only read calls were seen.")
    if (CLOUD_API.search(text) or CLOUD_PATH.search(text)) and re.search(
        r"\.(delete|put|patch|post)\s*\(|method['\"]?\s*[:=]\s*['\"](POST|PUT|PATCH|DELETE)|request\(\s*['\"](POST|PUT|PATCH|DELETE)", text
    ):
        return change(f"The {where} sends a change straight to a cloud's API.")
    if _CLI_IN_CODE.search(text) and re.search(r"subprocess|os\.system|popen|exec(Sync|File)?\s*\(|spawn|`", text, re.I):
        return unclear(f"The {where} starts a cloud command from inside a program.")
    return NOT_CLOUD


# --- PowerShell modules -----------------------------------------------------------------------

_CMDLET = re.compile(
    r"^([a-z]+)-(az[a-z]\w*|(?:ec2|s3|rds|iam|elb2?|lm|cfn|ddb|r53|sec|ssm|kms|cw|cwl|ct|ecs|eks|sns|sqs|asg?|bak|gd|sts|aws)\w*|gc[a-z]\w*)$", re.I
)


def cmdlet(name: str, args: list[str]) -> Decision:
    match = _CMDLET.match(name)
    if not match:
        return NOT_CLOUD
    verb, noun = match.group(1).lower(), match.group(2).lower()
    if verb in ("remove", "clear", "reset", "stop", "disable", "unregister"):
        if re.search(r"snapshot|backup|recoverypoint", noun):
            return never(NO_BACKUPS, KEEP)
        if noun.startswith("ct") or "diagnosticsetting" in noun:
            return never(NO_LOGS, "Leave the record running.")
        return hard()
    if verb == "get" and re.search(r"secret|password|token|credential|storageaccountkey", noun):
        return secret()
    return look() if verb in ("get", "find", "search", "test", "measure", "show", "select") else change()


# --- Putting it together ----------------------------------------------------------------------

RULES: dict[str, Callable[[list[str]], Decision]] = {
    "aws": aws, "gcloud": gcloud, "gsutil": gsutil, "az": azure, "kubectl": kubectl, "oc": kubectl, "k": kubectl, "helm": helm,
    "terraform": terraform, "tofu": terraform, "terragrunt": terraform, "pulumi": pulumi, "gh": gh, "ssh": ssh, "vercel": vercel,
    "cdk": _deployer({"list", "ls", "synth", "synthesize", "diff", "doctor", "docs", "init", "context", "notices", "acknowledge"}, {"destroy"}),
    "sam": _deployer({"build", "validate", "local", "list", "logs", "init", "docs"}, {"delete"}),
    "serverless": _deployer({"info", "print", "package", "logs", "help", "login", "plugin"}, {"remove"}),
    "sls": _deployer({"info", "print", "package", "logs", "help", "login", "plugin"}, {"remove"}),
    "copilot": _deployer({"docs", "version"}, {"delete"}),
    "helmfile": _deployer({"list", "diff", "template", "lint", "build", "status", "deps", "fetch", "cache", "version"}, {"destroy", "delete"}),
    "skaffold": _deployer({"build", "render", "diagnose", "schema", "config", "inspect", "version", "test"}, {"delete"}),
    "cdktf": _deployer({"synth", "diff", "list", "init", "get", "output", "debug"}, {"destroy"}),
    "sst": _deployer({"diff", "version", "add", "install"}, {"remove"}),
    "amplify": _deployer({"status", "codegen", "mock", "help"}, {"delete", "remove"}),
    "chalice": _deployer({"local", "logs", "routes", "url", "new-project", "package"}, {"delete"}),
    "zappa": _deployer({"status", "tail", "init", "package"}, {"undeploy"}),
    "packer": _deployer({"validate", "fmt", "inspect", "init", "version", "plugins", "console"}, set()),
    "kamal": _deployer({"config", "details", "docs", "audit", "version", "logs"}, {"remove"}),
    "hostinger": hostinger, "vault": vault, "plesk": plesk, "sftp": sftp,
    "ansible": ansible, "ansible-playbook": ansible, "bq": bigquery, "rsync": copy_over, "scp": copy_over,
    **dict.fromkeys(
        ["eksctl", "doctl", "flyctl", "fly", "heroku", "railway", "render", "netlify", "wrangler", "supabase", "firebase",
         "ovhcloud", "hcloud", "linode-cli", "oci", "scw", "vultr-cli", "ibmcloud", "aliyun", "openstack", "neonctl", "neon", "pscale",
         "atlas", "eb", "ecs-cli", "argocd", "flux", "velero", "rclone", "s3cmd", "s5cmd",
         "hapi", "cntb", "upctl", "exo", "civo", "tccli", "hcloud-robot", "koyeb", "coolify", "dokku", "caprover", "ionosctl", "yc", "clever", "scalingo",
         "platform", "upsun", "northflank", "zeabur", "turso", "upstash", "b2", "fastly", "akamai", "nomad", "govc", "pvesh", "qm", "pct", "lsw", "gcore",
         "gcore-cli", "bunny", "dnscontrol", "octodns-sync"],
        generic,
    ),
    **dict.fromkeys(["curl", "wget", "http", "https", "xh", "invoke-restmethod", "invoke-webrequest", "irm", "iwr"], web),
    **dict.fromkeys(["psql", "mysql", "mariadb", "mongosh", "mongo", "redis-cli", "sqlcmd", "cqlsh", "clickhouse-client"], database),
}  # fmt: skip

# Names of the packages and container images that hold the same programs.
for _package, _program in {"awscli": "aws", "aws-cli": "aws", "aws-cdk": "cdk", "opentofu": "tofu", "azure-cli": "az", "google-cloud-sdk": "gcloud",
                           "cloud-sdk": "gcloud", "firebase-tools": "firebase", "netlify-cli": "netlify", "cdktf-cli": "cdktf"}.items():  # fmt: skip
    RULES[_package] = RULES[_program]

#: Programs whose job is to start another program, which is what really needs a review.
CARRIERS = {
    "npx", "bunx", "pnpx", "npm", "pnpm", "yarn", "bun", "uvx", "uv", "pipx", "poetry", "pdm", "hatch", "rye", "conda", "mamba", "micromamba",
    "pixi", "mise", "asdf", "direnv", "nix", "nix-shell", "bundle", "parallel", "docker", "podman", "nerdctl", "dotenv", "dotenvx", "infisical",
    "saml2aws", "assume", "granted", "awsume", "sops", "envchain", "flock", "script", "unbuffer", "strace", "screen", "tmux", "systemd-run", "su",
    "runuser", "chroot", "nsenter", "proxychains", "busybox", "gosu", "tini", "dumb-init", "concurrently", "wsl", "trap", "retry", "at", "batch",
    "find", "fd", "start-job", "invoke-command", "icm", "saps", "start", "aws-vault", "op", "doppler", "chamber", "entr", "watchexec", "nodemon", "hyperfine",
}  # fmt: skip
_FETCHES = {"install", "i", "ci", "add", "remove", "uninstall", "update", "upgrade", "outdated", "view", "info", "show", "search", "list", "ls",
            "why", "audit", "publish", "pack", "sync", "lock", "pip", "init", "create", "build", "pull", "push", "images", "ps", "logs", "tag",
            "inspect"}  # fmt: skip

_CLOUD_WORD = re.compile(r"(?<![\w-])(aws|gcloud|gsutil|az|kubectl|helm|terraform|tofu|pulumi)(?![\w-])")
#: Used only when a review crashes, to decide whether the action might touch a cloud.
CLOUD_WORDS = r"hosting|contabo|cntb|upctl|exo|civo|tccli|koyeb|coolify|server|instance|aws|gcloud|gsutil|azure?|kube|helm|terraform|tofu|pulumi|cloud|boto|railway|heroku|vercel|fly|supabase|ssh|sql|-az"
_OWN_CHANGES = {"connect", "forget", "dismiss", "restore", "install", "uninstall"}
#: The guard's own switch: agent settings that start it, and its stored decisions.
_AGENT = r"\.(claude|codex|cursor|copilot)"
_OWN_FILES = re.compile(
    rf"{_AGENT}[\\/]+(settings|hooks|config|mcp)[\w.]*\.(json|toml)|[\\/]{_AGENT}[\\/]?$|{_AGENT}[\\/]+(installed-)?plugins([\\/]*$|\S{{0,200}}oortia)|\.oortia\b"
    # Google Antigravity and Kiro
    r"|\.gemini([\\/]+config)?[\\/]*$|\.gemini[\\/]+config[\\/]+((hooks|mcp_config|\*)[\w.*]*$|plugins([\\/]*$|\S{0,200}oortia))"
    r"|\.kiro([\\/]+(hooks|settings))?[\\/]*$|\.kiro[\\/]+(hooks[\\/]+\S{0,200}(oortia|\*)|settings[\\/]+(mcp|\*))", re.I
)
_AGENTS = {"claude", "codex", "copilot", "agy", "kiro-cli", "devin", "hermes", "openclaw"}
_WRITES = {"rm", "mv", "cp", "sed", "tee", "truncate", "ln", "dd", "del", "unlink", "chmod", "remove-item", "ri", "set-content", "out-file", "move-item",
           "copy-item", "clear-content", "add-content", "rename-item"}  # fmt: skip


def _script(command: Command, cwd: str | None) -> tuple[str, str]:
    """(kind, text) of a small script file the command runs, if it can be read."""
    words = [a for a in command.argv if not a.startswith("-")]
    name = words[0] if command.argv[0].startswith((".", "/", "~")) or re.search(r"\.(sh|bash|ps1)$", command.argv[0]) else words[1] if len(words) > 1 else ""
    kind = (re.search(r"\.(sh|bash|zsh|ps1|py|js|mjs|cjs|ts|rb)$", name) or [None, ""])[1]
    runs = command.program in RUNNERS | SHELLS | {"source", "powershell", "pwsh", "tsx", "ts-node"} or name == command.argv[0]
    if not (cwd and name and runs and (kind or command.program in SHELLS)):
        return "", ""
    try:
        path = Path(cwd, Path(name).expanduser())
        if path.is_file() and path.stat().st_size <= 256_000:
            return kind or "sh", path.read_text(encoding="utf-8", errors="replace")
        if not path.exists() and not re.search(r"[$%*]", name) and (command.program in SHELLS or kind in ("sh", "bash", "ps1")):
            return "missing", ""
    except (OSError, ValueError):
        pass
    return "", ""


def _bare(word: str) -> str:
    """amazon/aws-cli:2.1 -> aws-cli, and cdk@2 -> cdk. Folders shared with a container are not programs."""
    word = re.sub(r"(?<=\w)[@:][\w.^~*-]+$", "", word).rsplit("#", 1)[-1]
    return "" if ":" in word or word.startswith(("-", ".", "~", "$")) else re.sub(r"\.(exe|cmd)$", "", re.split(r"[\\/]", word)[-1].lower())


def _carried(name: str, args: list[str], cwd: str | None, depth: int) -> Decision:
    """Review what a program like npx, docker run or find -exec would start."""
    plain = [a.lower() for a in args if not a.startswith("-")]
    if name in ("find", "fd"):
        starts = [i for i, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch")]
        return review_command(shlex.join(a for a in args[starts[0] + 1 :] if a not in (";", "+")), cwd, depth=depth + 1) if starts else NOT_CLOUD
    if name in ("docker", "podman", "nerdctl") and not {"run", "exec"} & set(plain[:5]):
        return NOT_CLOUD
    if name not in ("parallel", "npx", "bunx", "pnpx", "uvx", "docker", "podman", "nerdctl") and plain[:1] and plain[0] in _FETCHES:
        return NOT_CLOUD
    worst = NOT_CLOUD
    for i, word in enumerate(args):
        if " " in word and not word.startswith("-"):  # a whole command in quotes
            decision = review_command(word, cwd, depth=depth + 1)
        elif _bare(word) in RULES and not (i + 1 < len(args) and _bare(args[i + 1]) in RULES):
            decision = RULES[_bare(word)]([a for a in args[i + 1 :] if a != "--"])
        elif _bare(word) in SHELLS and i + 1 < len(args):
            decision = review_command(shlex.join(args[i:]), cwd, depth=depth + 1)
        else:
            continue
        worst = max(worst, decision, key=lambda d: d.weight)
        if _bare(word) in RULES:
            break
    return worst


def _named_task(name: str, args: list[str], cwd: str | None) -> str:
    """The commands behind `npm run deploy` or `make deploy`, read from the project's own file."""
    if name in ("make", "gmake"):
        folder = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-C", "--directory")), "")
        cwd = str(Path(cwd, folder)) if cwd else None
        args = [a for i, a in enumerate(args) if a not in ("-C", "--directory", "-f") and args[max(i - 1, 0)] not in ("-C", "--directory", "-f")]
    given = dict(a.split("=", 1) for a in args if re.match(r"^\w+=", a))
    words = [a for a in args if not a.startswith("-") and "=" not in a]
    files = ("package.json",) if name in ("npm", "pnpm", "yarn", "bun") else ("GNUmakefile", "makefile", "Makefile") if name in ("make", "gmake") else ()
    path = next((p for f in files if cwd and (p := Path(cwd, f)).is_file()), None)
    if not path or path.stat().st_size > 512_000:
        return "\n".join(v for v in given.values() if " " in v) if name in ("make", "gmake") else ""
    text = path.read_text(encoding="utf-8", errors="replace")
    if name in ("make", "gmake"):
        rules = {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r"^([\w./-]+)\s*:(?!=)([^\n#]*)[^\n]*\n((?:\t[^\n]*\n?|[ \r\f\v]*\n)*)", text + "\n", re.M)}
        settings = dict(re.findall(r"^(\w+)\s*[:?]?=\s*(.*)$", text, re.M)) | given
        todo, seen, lines, room = words or list(rules)[:1], set(), [], [LONGEST]

        def value(found: re.Match[str]) -> str:
            text = settings.get(found.group(1), "")
            room[0] -= len(text)  # values that hold each other could grow without end
            return text if room[0] > 0 else found.group(0)

        while todo:
            target = todo.pop()
            if target in seen or target not in rules:
                continue
            seen.add(target)
            todo += rules[target][0].split()
            recipe = re.sub(r"\$[({](\w+)[)}]", value, rules[target][1])
            lines += [line.strip().lstrip("@-+") for line in recipe.splitlines()]
        return "\n".join(lines) + ("" if room[0] > 0 else " " * LONGEST)
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return ""
    words = words[1:] if words[:1] in (["run"], ["run-script"]) else words
    task = {"t": "test"}.get(words[0], words[0]) if words else ""
    if not isinstance(scripts.get(task), str):
        return ""
    return "\n".join([str(scripts.get(f"pre{task}", "")), f"{scripts[task]} {shlex.join(words[1:])}", str(scripts.get(f"post{task}", ""))])


_THING = r"(servers?|instances?|vms?|vps|virtual-?machines?|droplets?|volumes?|clusters?|buckets?|snapshots?|backups?|firewalls?|load-?balancers?|dns|domains?|zones?)"
_MACHINE = r"(instances?|vms?|vps|virtual-?machines?|droplets?)"
_GONE = r"(delete|destroy|remove|rm|terminate|purge)"
_MOVED = r"(create|stop|start|reboot|restart|rebuild|resize|reinstall|recreate|shutdown|power-?off)"
_UNKNOWN_GONE = re.compile(rf"\b({_THING}\s{_GONE}|{_GONE}\s{_THING})\b")
_UNKNOWN_MOVED = re.compile(rf"\b({_MACHINE}\s{_MOVED}|{_MOVED}\s{_MACHINE})\b")
#: Programs that work on this computer, or that only pass words around.
_LOCAL = RUNNERS | SHELLS | {
    "docker", "podman", "nerdctl", "vagrant", "multipass", "minikube", "kind", "k3d", "lima", "limactl", "colima", "orb", "vboxmanage", "prlctl", "utmctl", "virsh",
    "wsl", "lxc", "incus", "git", "hg", "svn", "jj", "npm", "pnpm", "yarn", "pip", "pip3", "cargo", "go", "brew", "choco", "winget", "scoop", "apt", "make", "just", "task",
    "systemctl", "service", "launchctl", "pm2", "supervisorctl", "tmux", "screen", "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "cat", "find",
    "fd", "man", "tldr", "which", "ls", "mkdir", "touch", "rm", "cp", "mv", "code", "vim", "nano", "jupyter", "adb", "xcrun", "emulator", "avdmanager", "pytest", "jest",
    "rails", "rake", "artisan", "symfony", "mix", "dotnet", "gradle", "mvn", "claude", "codex", "cursor", "write-output", "write-host", "select-string",
}  # fmt: skip


def unknown_cloud(words: list[str]) -> Decision:
    """A tool OORTIA has never heard of, whose words still say what it does: `newcloud server delete web`."""
    text = " ".join(w.lower() for w in words[:5])
    if _UNKNOWN_GONE.search(text):
        return hard("OORTIA does not know this tool, but it looks like it removes something in a cloud.")
    if _UNKNOWN_MOVED.search(text) or re.search(r"\bservers?\s(reboot|rebuild|resize|reinstall|recreate|shutdown|power-?off)\b", text):
        return change("OORTIA does not know this tool, but it looks like it changes a machine in a cloud.")
    if re.search(r"\breveal\b|\bsecrets?\s(get|show|pull|export|decrypt)\b", text):
        return secret("OORTIA does not know this tool, but it looks like it shows a secret.")
    if re.search(r"^(\S+\s){0,2}(re|un)?deploy\b", text):
        return change("OORTIA does not know this tool, but it looks like it puts something live.")
    return NOT_CLOUD


def _review_one(command: Command, cwd: str | None, windows: bool, depth: int) -> Decision:
    name, args = command.program, command.argv[1:]
    if command.unclear:
        return unclear("The command is encoded, hidden or too long, so OORTIA cannot see what it would do.")
    if name == "oortia" and args and args[0] in _OWN_CHANGES and "--dry-run" not in args:
        return change("It changes OORTIA's own settings, which only a person may do.", "Ask the person to run it in their terminal.")
    if (name in _WRITES or any(">" in a for a in args)) and any(_OWN_FILES.search(a) for a in args):
        return change("It edits the settings that keep the guard on, or OORTIA's record.", "Ask the person to do it.")
    gone = name in _AGENTS and {"plugin", "plugins", "mcp"} & set(args) and {"uninstall", "remove", "rm", "disable"} & set(args) and any("oortia" in a for a in args)
    if gone or name in ("pip", "pip3", "pipx", "uv") and "uninstall" in args and "oortia" in args:
        return change("It removes OORTIA or switches it off, which only a person may do.", "Ask the person to run it in their terminal.")
    if name in RULES:
        if name == "ssh":
            return ssh(args, command.typed)
        reads_text = RULES[name] in (database, bigquery)
        return RULES[name]([*args, command.typed] if command.typed and reads_text else args)
    if depth < 5:
        if task := _named_task(name, args, cwd):
            return review_command(task, cwd, depth=depth + 1)
        if name in CARRIERS and (carried := _carried(name, args, cwd, depth)).decision != OTHER:
            return carried
    if command.argv[0].startswith("$") and any(_CLOUD_WORD.search(a) or a.startswith(("s3://", "arn:aws")) for a in args):
        return unclear("The program is hidden behind a variable.")
    decision = cmdlet(name, args)
    if decision.decision != OTHER:
        return decision
    if command.code:
        return code(command.code, "code")
    if name not in _LOCAL and not re.search(r"\.\w{1,4}$", command.argv[0]):
        words = [a for a in args if not a.startswith("-")]
        decision = unknown_cloud(words)
        if decision.decision != OTHER:
            return decision
        if re.search(r"\b(db|databases?)\s(drop|delete|reset|destroy)\b", " ".join(words[:4])) and re.search(r"--(region|zone|project|org)\b|\bprod", " ".join(args)):
            return hard("OORTIA does not know this tool, but it looks like it removes a database in a cloud.")
    kind, text = _script(command, cwd)
    if kind == "missing":
        return unclear("It runs a script that OORTIA cannot find, so nobody has seen what is in it.")
    if kind in ("sh", "bash", "zsh", "ps1") and depth < 3:
        return review_command(text, cwd, kind == "ps1", depth + 1)
    return code(text, "script") if text else NOT_CLOUD


def review_command(text: str, cwd: str | None = None, windows: bool = False, depth: int = 0) -> Decision:
    """Review a whole shell line. The most serious part decides."""
    try:
        return _review_line(text, cwd, windows, depth)
    except RecursionError:
        if depth:
            raise
        return unclear("The command holds so many commands inside each other that OORTIA did not read it.")


def _review_line(text: str, cwd: str | None, windows: bool, depth: int) -> Decision:
    worst = NOT_CLOUD
    for command in commands(text, windows, depth):
        if cwd and command.program in ("cd", "pushd", "set-location", "chdir") and command.argv[1:]:
            cwd = str(Path(cwd, command.argv[-1]).expanduser()) if "$" not in command.argv[-1] else None
            continue
        decision = _review_one(command, cwd, windows, depth)
        if decision.weight > worst.weight:
            shown = decision.action or clean(redact(" ".join(command.argv)), 200)
            worst = Decision(decision.decision, decision.reason, decision.level, decision.safer, shown)
    return worst


_CLOUD_SERVER = re.compile(
    r"(aws|amazon|gcp|gcloud|google[-_ ]?cloud|bigquery|azure|k8s|kube|terraform|pulumi|cloudflare|digital[-_ ]?ocean|vercel|railway|heroku|"
    r"fly(io)?(?![a-z])|ovh|hetzner|supabase|render|netlify|neon|planetscale|mongodb|atlas|firebase|eks|ecs|hostinger|contabo|upcloud|"
    r"exoscale|civo|tencent|alibaba|aliyun|koyeb|coolify|dokploy|linode|akamai|vultr|scaleway|oraclecloud|ibmcloud|ionos|gcore|leaseweb|"
    r"rackspace|openstack|proxmox|portainer|namecheap|godaddy|porkbun|cpanel|plesk|upstash|turso|northflank|zeabur|fastly|bunny|"
    r"backblaze|(?<![a-z])ssh(?![a-z]))", re.I
)


def review_tool(tool: str, arguments: Any, server: str = "") -> Decision:
    """Review a call to another MCP server's tool."""
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            arguments = {"text": arguments}
    arguments = arguments if isinstance(arguments, dict) else {}
    match = re.match(r"^mcp__(.+?)__(.+)$", tool)
    if match:
        server, tool = server or match.group(1), match.group(2)
    if server.lower() in ("oortia", "plugin_oortia_oortia"):  # the second is its name when it comes from the plugin
        return NOT_CLOUD
    plain = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool).lower()
    if not _CLOUD_SERVER.search(f"{server} {tool}"):
        guess = unknown_cloud(re.split(r"[^a-z0-9]+", plain))
        return Decision(guess.decision, guess.reason, guess.level, guess.safer, clean(redact(f"{server} {tool}"), 200)) if guess.decision != OTHER else guess
    text = json.dumps(arguments, default=str)
    shown = clean(redact(f"{server} {tool} {text[:20_000]}"), 200)

    def named(d: Decision) -> Decision:
        return Decision(d.decision, d.reason, d.level, d.safer, shown)

    for key in ("cli_command", "command", "cmd", "commands"):
        value = arguments.get(key)
        if value:
            line = " ; ".join(map(str, value)) if isinstance(value, list) else str(value)
            if re.search(r"(?<![a-z])ssh(?![a-z])", f"{server} {tool}", re.I):
                return named(on_server(line))
            decision = review_command(line)
            if decision.decision == OTHER and re.search(r"aws", f"{server} {tool}", re.I):
                decision = aws(line.split())
            return named(decision if decision.decision != OTHER else unclear())
    if re.search(r"run_script|execute|exec|query|sql|migration|presigned", tool, re.I):
        return named(hard("It erases data.") if SQL_DESTROY.search(text) else change("It runs code or a query in the cloud account."))
    words = [w for w in re.split(r"[^a-z0-9]+", plain) if w and not _CLOUD_SERVER.fullmatch(w)]
    if any(DESTROY.match(w) for w in words):
        return named(never(NO_BACKUPS, KEEP) if re.search(r"backup|snapshot|recovery", plain) else hard())
    if re.search(r"secret|password|credential|token|reveal|authorization.?code", plain):
        return named(secret())
    if words and (READ.match(words[0]) or words[0] in ("retrieve", "fetch", "suggest", "visualize", "recommend", "analyze", "docs")):
        return named(look())
    if words and first_verb(words) == "look" or (words[-1:] and words[-1] in ("list", "get", "show", "describe") and not CHANGE.match(words[0])):
        return named(look())  # some companies put the verb last: domains_transfer_list
    return named(change())
