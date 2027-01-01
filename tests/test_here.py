"""The hints must name a command that really works, however OORTIA was installed."""

from importlib.metadata import PackageNotFoundError

import pytest

from oortia import here


class Package:
    def __init__(self, note):
        self.note = note

    def read_text(self, name):
        return self.note if name == "direct_url.json" else None


@pytest.mark.parametrize(
    ("note", "temporary", "command"),
    [
        (None, True, "uvx oortia"),
        ('{"url": "https://github.com/vineethnj/oortia"}', True, f"uvx --from {here.SOURCE} oortia"),
        (None, False, "oortia"),
        ('{"url": "file:///src"}', False, "oortia"),
    ],
)
def test_the_command_fits_the_way_it_was_installed(monkeypatch, note, temporary, command):
    monkeypatch.delenv("OORTIA_RUN", raising=False)
    monkeypatch.setattr(here, "distribution", lambda name: Package(note))
    monkeypatch.setattr(here, "temporary", lambda: temporary)
    assert here.here("Run oortia connect aws.") == f"Run {command} connect aws."


def test_without_any_package_note_it_points_to_github(monkeypatch):
    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(here, "distribution", missing)
    assert here.source() == here.SOURCE
