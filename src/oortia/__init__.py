"""OORTIA: an AI cloud engineer that looks, explains and guards. It never changes a cloud."""

__version__ = "0.1.0"

__all__ = ["Oortia", "__version__"]


def __getattr__(name: str):
    # Loaded on demand so the guard hook starts fast and never imports the AWS SDK.
    if name == "Oortia":
        from .engine import Oortia

        return Oortia
    raise AttributeError(f"module 'oortia' has no attribute {name!r}")
