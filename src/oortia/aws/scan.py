"""Runs the AWS checks over an account."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from botocore.exceptions import ConnectionError as AWSConnectionError

from ..models import Finding, NotChecked
from ..scan import Gaps, Memo, Outcome, Skip, run_checks
from .checks import AWS
from .readonly import NotAllowed, permission

_DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "Client.UnauthorizedOperation",
    "NotAuthorized",
}
_EXPIRED = {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException"}


class Context(Gaps):
    """What one check sees: one account, one region, and questions it may ask."""

    def __init__(self, aws: Any, account: str, region: str, now: datetime, memo: Memo, home: str) -> None:
        super().__init__()
        self.aws, self.account, self.region, self.now, self.home = aws, account, region, now, home
        self._memo = memo

    def call(self, service: str, operation: str, region: str | None = None, **params: Any) -> dict[str, Any]:
        where = region or self.region
        key = ("call", service, where, operation, repr(sorted(params.items())))
        return self._memo.get(key, lambda: self.aws.call(service, where, operation, **params))

    def list(self, service: str, operation: str, key: str, region: str | None = None, **params: Any) -> list[Any]:
        where = region or self.region
        memo = ("list", service, where, operation, key, repr(sorted(params.items())))
        return self._memo.get(memo, lambda: self.aws.list(service, where, operation, key, **params))

    def finding(self, check: str, area: str, **fields: Any) -> Finding:
        fields.setdefault("region", self.region)
        return Finding(check=check, area=area, account=self.account, **fields)

    def gap(self, area: str, what: str, error: Exception, region: str | None = None) -> None:
        """One item could not be checked, while the rest of the check goes on."""
        skip = explain(error)
        self.note(NotChecked(area, what, skip.reason, skip.how, region or self.region))


def error_code(error: Exception) -> str:
    return error.response.get("Error", {}).get("Code", "") if isinstance(error, ClientError) else ""


def explain(error: Exception) -> Skip:
    """A plain reason, and the exact thing to do about it."""
    if isinstance(error, Skip):
        return error
    if isinstance(error, NotAllowed):
        return Skip(str(error))
    if isinstance(error, ClientError):
        code = error_code(error)
        if code in _DENIED:
            # The service model name is not on the error, so the check's own call is looked up by name.
            needed = _permission_for(error.operation_name)
            return Skip(f"This login is not allowed to call {needed}.", f"Add this one permission to the login: {needed}")
        if code in _EXPIRED:
            return Skip("The AWS login has expired or is not valid.", "Sign in again, then repeat the check.")
        if code in ("OptInRequired", "SubscriptionRequiredException"):
            return Skip("This service is not switched on for the account.")
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"):
            return Skip("AWS asked OORTIA to slow down.", "Repeat the check in a few minutes.")
        return Skip(f"AWS answered {code or 'with an error'} to {error.operation_name}.")
    if isinstance(error, (NoCredentialsError, UnauthorizedSSOTokenError, TokenRetrievalError)):
        return Skip("No working AWS login was found.", "Sign in with the AWS command line, then repeat the check.")
    if isinstance(error, (EndpointConnectionError, AWSConnectionError)):
        return Skip("AWS could not be reached from this computer.", "Check the internet connection, then repeat.")
    if isinstance(error, BotoCoreError):
        return Skip(f"The AWS toolkit reported {type(error).__name__}.")
    return Skip(f"OORTIA hit an internal error ({type(error).__name__}). Please report this.")


def _permission_for(operation: str) -> str:
    from .readonly import ALLOWED

    return " or ".join(sorted({permission(s, operation) for s, ops in ALLOWED.items() if operation in ops})) or operation


def scan(
    aws: Any,
    account: str,
    regions: Sequence[str] | None = None,
    areas: Sequence[str] | None = None,
    now: datetime | None = None,
) -> tuple[list[str], Outcome]:
    now, memo = now or datetime.now(UTC), Memo()
    home = aws.home_region
    extra: list[NotChecked] = []
    everywhere = Context(aws, account, "global", now, memo, home)
    try:
        enabled = sorted(r["RegionName"] for r in aws.call("ec2", home, "describe_regions").get("Regions", []))
    except Exception as error:  # noqa: BLE001
        skip = explain(error)
        enabled = [home]
        extra.append(NotChecked("security", f"Regions other than {home}", skip.reason, skip.how))
    chosen = list(regions) if regions else enabled
    left_out = sorted(set(enabled) - set(chosen))
    if left_out:
        extra.append(
            NotChecked("security", f"{len(left_out)} other regions", "You asked for specific regions only.", "Leave out --region to check all.")
        )
    jobs = []
    for check in AWS.checks:
        if areas and check.area not in areas:
            continue
        if check.everywhere:
            jobs += [(check, Context(aws, account, region, now, memo, home)) for region in chosen]
        else:
            jobs.append((check, everywhere))
    outcome = run_checks(jobs, explain)
    outcome.not_checked += extra
    return chosen, outcome
