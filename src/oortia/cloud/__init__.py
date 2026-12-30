"""Accounts at cloud and hosting companies. One file for each company, and checks that work for all of them.

To add a company, read docs/add-a-cloud.md.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .facts import Cloud

#: the word in a target -> the class in the file with the same name
COMPANIES = {"google": "Google", "azure": "Azure", "digitalocean": "DigitalOcean", "hetzner": "Hetzner", "hostinger": "Hostinger", "ovh": "OVH"}


def company(kind: str) -> type[Cloud]:
    return getattr(import_module(f".{kind}", __name__), COMPANIES[kind])
