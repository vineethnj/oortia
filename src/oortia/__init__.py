"""OORTIA: an AI cloud engineer that looks, explains and guards. It never changes a cloud."""

__version__ = "0.4.0"

INSTRUCTIONS = """OORTIA is an AI cloud engineer that looks, explains and guards. It never changes a cloud.
To check a cloud: list_connections, then check, then get_findings with the scan_id until status is "done".
Use the target "demo" to show what it does without any cloud.
Before you run anything that touches a cloud, call review_action. If it answers "needs a person" or "blocked",
stop and tell the person. Do not look for another way to do the same thing.
Report "not checked" areas as not checked, never as healthy."""

__all__ = ["Oortia", "__version__"]


def __getattr__(name: str):
    # Loaded on demand so the guard hook starts fast and never imports the AWS SDK.
    if name == "Oortia":
        from .engine import Oortia

        return Oortia
    raise AttributeError(f"module 'oortia' has no attribute {name!r}")
