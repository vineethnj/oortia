"""What OORTIA knows about a cloud, in the same words for every company.

An adapter such as hetzner.py turns one company's answers into these. The checks in checks.py only
see these, so each check works for every cloud. None always means "the company does not say", and is
reported as not checked. It never means "no".
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

from ..models import NotChecked
from ..scan import Memo, Registry
from ..server.checks import CONTROL, DATABASES, PRIVATE
from .door import Door


def reaches_all(sources: Iterable[Any], public: Iterable[str] = ()) -> bool:
    """Do these sources of a firewall rule cover the whole internet? `public` holds the addresses of the
    server behind it, because a rule for IPv6 opens nothing on a server that only has IPv4."""
    public = list(public)
    kinds = {6 if ":" in a else 4 for a in public} or {4, 6}
    for source in sources:
        text = str(source).strip().lower()
        if text in ("any", "*", "internet", "0.0.0.0", "::"):  # noqa: S104 - read, not opened
            return True
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if net.version in kinds and net.prefixlen <= (1 if net.version == 4 else 3):
            return True
    return False


def applies_to(targets: Iterable[Any], ip: str) -> bool:
    """Is a rule with these targets about the server with this inside address? Words that OORTIA does not know count as yes."""
    for target in targets:
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(str(target).strip(), strict=False):
                return True
        except ValueError:
            if str(target).strip().lower() != "internet":
                return True
    return False


def when(text: Any) -> datetime | None:
    """A date in any of the forms the companies use."""
    if not text:
        return None
    try:
        at = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else at.replace(tzinfo=UTC)


@dataclass
class Open:
    """Ports that a firewall rule opens to the whole internet."""

    first: int
    last: int
    rule: str
    wide: bool = False  # it is only open because a rule opens nearly everything


def ports(text: Any, rule: str) -> Open | None:
    """ "22", "8000-9000", "8000:9000", "any", "all", "0" or nothing at all."""
    words = str(text if text is not None else "").strip().lower().replace(":", "-")
    if words in ("", "any", "all", "0", "*", "0-65535", "1-65535"):
        return Open(1, 65535, rule)
    first, _, last = words.partition("-")
    return Open(int(first), int(last or first), rule) if first.isdigit() and (last or first).isdigit() else None


@dataclass
class Rule:
    """One line of a firewall where the order matters: the lowest number that fits decides."""

    order: int
    lets_in: bool
    ports: list[Open]
    name: str

    @property
    def width(self) -> int:
        return max((o.last - o.first for o in self.ports), default=0)


def let_in(rules: Iterable[Rule], ask: Iterable[int]) -> list[Open]:
    """The ports of `ask` that these rules open. Only give it rules about traffic from everywhere."""
    ordered = sorted(rules, key=lambda r: (r.order, r.lets_in, r.width))  # with equal numbers, "no" wins, then the narrowest
    found = []
    for port in ask:
        first = next((r for r in ordered if any(o.first <= port <= o.last for o in r.ports)), None)
        if first and first.lets_in:
            found.append(Open(port, port, first.name, first.width > 60000))
    return found


WATCHED = DATABASES | CONTROL | PRIVATE | {5985: "Windows remote management"}
#: Ports that no common program uses. When all of them are open, every port is.
ODD_PORTS = (7, 1027, 4327, 21331, 47123, 63999)


def odd_and_watched() -> list[int]:
    return sorted({22, *WATCHED, *ODD_PORTS})


def summarise(found: list[Open]) -> list[Open]:
    """Turns "all the odd ports are open" into "every port is open". Ports that someone opened by name stay in the list."""
    odd = [o for o in found if o.first in ODD_PORTS]
    if len(odd) == len(ODD_PORTS):
        return [Open(1, 65535, odd[0].rule), *(o for o in found if not o.wide and o.first not in ODD_PORTS)]
    return [o for o in found if o.first not in ODD_PORTS]


#: The last day of fixes from the makers. https://endoflife.date/postgresql and https://endoflife.date/mysql
ENGINE_ENDS = {
    "postgresql 9": "2021-11-11",
    "postgresql 10": "2022-11-10",
    "postgresql 11": "2023-11-09",
    "postgresql 12": "2024-11-21",
    "postgresql 13": "2025-11-13",
    "postgresql 14": "2026-11-12",
    "postgresql 15": "2027-11-11",
    "postgresql 16": "2028-11-09",
    "postgresql 17": "2029-11-08",
    "postgresql 18": "2030-11-14",
    "mysql 5.6": "2021-02-05",
    "mysql 5.7": "2023-10-31",
    "mysql 8.0": "2026-04-30",
    "mysql 8.4": "2032-04-30",
}


def engine_ends(engine: str) -> tuple[datetime | None, str]:
    """("PostgreSQL 12") -> (the last day, who says so)"""
    name, _, version = engine.lower().partition(" ")
    parts = version.split(".")
    ends = ENGINE_ENDS.get(f"{name} {parts[0]}") or ENGINE_ENDS.get(f"{name} {'.'.join(parts[:2])}")
    return when(ends), f"The makers of {engine.partition(' ')[0]}"


_SYSTEMS = (
    ("ubuntu", r"ubuntu\D{0,40}?(\d\d)[._-]?(04|10)(?!\d)"),
    ("debian", r"debian\D{0,20}?(\d{1,2})(?!\d)"),
    ("almalinux", r"alma\W?(?:linux)?\D{0,6}?(\d{1,2})(?!\d)"),
    ("rocky", r"rocky\W?(?:linux)?\D{0,6}?(\d{1,2})(?!\d)"),
    ("centos-stream", r"centos\W{0,3}(?:stream\D{0,3}(\d{1,2})|(\d{1,2})\W?stream)"),
    ("centos", r"centos\D{0,6}?(\d)(?!\d)"),
    ("fedora", r"fedora\D{0,6}?(\d\d)"),
    ("rhel", r"(?:rhel|red\W?hat)\D{0,20}?(\d{1,2})(?!\d)"),
    ("alpine", r"alpine\D{0,6}?(\d)\.(\d+)"),
    ("opensuse-leap", r"leap\D{0,3}(\d\d)[._-](\d)"),
    ("ol", r"oracle\W?linux\D{0,3}(\d{1,2})"),
)


def system_from(text: Any) -> str:
    """ "Ubuntu 24.04 LTS", "ubuntu-2404-lts" and "debian12_64" -> "ubuntu 24.04", "ubuntu 24.04" and "debian 12"."""
    words = re.sub(r"x86[_-]64|amd64|arm64|x64|_64\b", " ", str(text or "").lower())
    if pro := re.search(r"ubuntu\W{0,3}pro\W\D{0,10}?(\d\d)[._-]?(04|10)|\bpro[-_](\d\d)[._-]?(04|10)", words):
        return f"ubuntu-pro {'.'.join(g for g in pro.groups() if g)}"  # it gets fixes for many more years
    for id, pattern in _SYSTEMS:
        if found := re.search(pattern, words):
            return f"{id} {'.'.join(g for g in found.groups() if g)}"
    return ""


@dataclass
class Server:
    id: str
    name: str
    where: str = ""
    running: bool | None = True
    public: list[str] = field(default_factory=list)  # its addresses on the internet
    firewall: bool | None = None  # does the company's own firewall stand in front of it?
    bare: str = ""  # which address has no firewall, if not the first one
    open: list[Open] = field(default_factory=list)
    backups: bool | None = None
    backup_proof: str = ""
    protected: bool | None = None  # is it safe from one wrong delete?
    system: str = ""  # such as "ubuntu 24.04"
    dollars: float | None = None  # a month
    price: str = ""  # in the company's own money
    paid_when_off: bool = False
    trouble: str = ""
    node: bool = False  # one of a group, such as a Kubernetes node. The company replaces it by itself


@dataclass
class Disk:
    id: str
    name: str
    gb: int
    used: bool
    where: str = ""
    since: datetime | None = None
    dollars: float | None = None


@dataclass
class Address:
    id: str
    ip: str
    used: bool
    where: str = ""
    dollars: float | None = None


@dataclass
class Database:
    id: str
    name: str
    engine: str
    where: str = ""
    everyone: bool | None = None  # may any address connect?
    proof: str = ""
    plain: bool | None = None  # are connections without encryption accepted?
    backups: bool | None = None
    copies: int | None = None
    protected: bool | None = None
    ends: datetime | None = None  # the day this version stops getting fixes
    ends_says: str = ""  # who gives that day
    trouble: str = ""


@dataclass
class Bucket:
    id: str
    name: str
    everyone: bool | None = None
    proof: str = ""
    keeps_deleted: bool | None = None  # can a deleted file be brought back?
    verb: str = "read"  # what everyone can do with the files, if everyone can do something
    where: str = ""


@dataclass
class Certificate:
    id: str
    name: str
    ends: datetime | None
    renews: bool | None = None
    trouble: str = ""


@dataclass
class Rented:
    """A domain or a service that stops on a day unless someone pays."""

    id: str
    name: str
    what: str  # "domain" or "service"
    ends: datetime | None
    renews: bool | None = None
    locked: bool | None = None  # for a domain: is it safe from being moved away?
    trouble: str = ""


class Cloud:
    """One company. A subclass has a method for each kind of thing in `covers`."""

    kind: ClassVar[str]
    label: ClassVar[str]
    covers: ClassVar[tuple[str, ...]]
    blind: ClassVar[tuple[tuple[str, str, str], ...]] = ()  # (area, what, why it is not checked)
    login: ClassVar[str] = ""  # how a person makes a login that can only read
    part: ClassVar[str] = ""  # what the name in "google:<name>" stands for. Empty: there is no name
    more: ClassVar[Registry | None] = None  # checks that only this company has
    door: Door

    def __init__(self, now: datetime | None = None) -> None:
        self._memo = Memo()
        self._notes: list[NotChecked] = []
        self.now = now or datetime.now(UTC)

    @classmethod
    def open(cls, name: str = "") -> Cloud:
        """Uses the login that is already on this computer. Raises Skip when there is none."""
        raise NotImplementedError

    @classmethod
    def usual(cls) -> str:
        """The name to suggest when the person gives none."""
        return ""

    def warning(self) -> str:
        """What the person should know about this login before they say yes."""
        return ""

    def all(self, kind: str) -> list[Any]:
        return self._memo.get(kind, getattr(self, kind))

    def each(self, items: Iterable[Any], read: Callable[[Any], Any]) -> list[Any]:
        """Reads something for every item, a few at a time."""
        with ThreadPoolExecutor(6) as pool:
            return list(pool.map(read, items))

    def who(self) -> str:
        """The account this login opens. A person confirms it once, and it is compared before every check."""
        raise NotImplementedError

    def troubles(self) -> list[tuple[str, str]]:
        """(name, what is wrong) for the account itself and other things that are not in `covers`."""
        return []

    def note(self, area: str, what: str, why: str) -> None:
        """Something this account has, that OORTIA cannot judge."""
        gap = NotChecked(area, what, why)
        if gap not in self._notes:
            self._notes.append(gap)

    def gaps(self) -> list[NotChecked]:
        udp = NotChecked("security", "Firewall rules for UDP", "This version looks at TCP only. Most databases and logins use TCP.")
        return [NotChecked(area, what, why) for area, what, why in self.blind] + [udp, *self._notes]
