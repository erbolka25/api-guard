"""Module A: what an OpenAPI document says about itself. **Offline, and that is a design rule.**

This module never opens a socket. The CLI's `inspect-openapi` subcommand takes a path and refuses
a URL, because fetching a schema would be a request - and a request in this tool needs a resolved
target, a budget and a rate cap. A checker that could reach out for its own input would be a
second, unbudgeted way for this package to talk to the network.

WHAT AN OFFLINE CHECK CAN AND CANNOT ESTABLISH
----------------------------------------------
It reads a *description* of an API, not an API. Every finding here therefore carries
`Subject.DOCUMENT`, and the report prints that word. Three consequences, stated rather than
glossed:

  * **An operation that declares no security scheme may still be authenticated.** The document
    would be wrong, not the code. That is worth reporting - a client generator, an API gateway
    and a reviewer all believe this file - but calling it "an unauthenticated endpoint" would be
    inventing a finding. The live counterpart is module B.
  * **An operation that declares security may still be unauthenticated.** This module cannot see
    that at all. Module A is the cheap half, not the strong half.
  * **Nothing here is evidence about a deployment.** A document describes the code at a commit.

WHY THE PUBLIC ALLOW-LIST IS PASSED IN AND NEVER GUESSED
--------------------------------------------------------
A public endpoint is a legitimate design: `/health` and `/auth/login` cannot require a token, and
in this project's reference API exactly five of twenty-one operations are public on purpose. This
module cannot know which, and a built-in default list would make the check quietly wrong for
every API but the one it was written against - the worst kind of wrong, because it would be
*silently* right here and silently wrong elsewhere.

So the caller supplies the list, and with no list every undeclared operation is reported. That
default is deliberate and is the less comfortable one: a tool whose default is "tell you nothing"
is useless, and a tool whose default is "tell you everything, and say plainly that some of it may
be intentional" is a tool somebody can curate. Every such finding's `does_not_establish` says so
in those words.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from api_guard.findings import (
    CheckResult,
    Evidence,
    Finding,
    Subject,
    confirmed,
    passed,
)

#: The HTTP methods an OpenAPI path item may carry as operations. Everything else in a path item
#: (`parameters`, `summary`, `$ref`, `servers`) is not an operation, and counting one as an
#: operation is the obvious way to produce a number that looks precise and is wrong.
OPERATION_METHODS = frozenset(
    {"get", "put", "post", "delete", "patch", "options", "head", "trace"}
)

CHECK_SECURITY_DECLARED = "openapi-security-declared"
CHECK_SECURITY_DISABLED = "openapi-security-explicitly-disabled"
CHECK_DEPRECATED = "openapi-deprecated-operations"


class DocumentUnusable(Exception):
    """The file is not an OpenAPI document this module can read.

    Deliberately **not** a finding. "This is not an OpenAPI document" is a fact about the input,
    and reporting it as a weakness in the API the document was supposed to describe would be
    inventing one - the same distinction `ServiceUnavailable` makes in the HTTP client.
    """


@dataclass(frozen=True)
class Operation:
    """One method on one path, with the few fields the checks below actually read."""

    method: str
    path: str
    operation_id: str | None
    summary: str | None
    deprecated: bool
    #: `None` means the operation declared nothing and inherits the document's top-level
    #: `security`. An empty list means it declared `security: []`, which **switches
    #: authentication off for this operation** even when the document has a default - a
    #: different fact with a different cause, and collapsing the two into "no security" would
    #: hide the only one that somebody wrote on purpose. Hence two checks below, not one.
    security: list[Any] | None

    @property
    def name(self) -> str:
        return f"{self.method} {self.path}"


@dataclass(frozen=True)
class Document:
    title: str
    version: str
    openapi_version: str
    operations: tuple[Operation, ...]
    #: The document-level default. An operation with `security = None` inherits this.
    default_security: list[Any] | None
    security_schemes: tuple[str, ...]
    source: str

    @property
    def paths(self) -> tuple[str, ...]:
        seen: list[str] = []
        for operation in self.operations:
            if operation.path not in seen:
                seen.append(operation.path)
        return tuple(seen)

    def effective_security(self, operation: Operation) -> list[Any] | None:
        return operation.security if operation.security is not None else self.default_security


def load_document(path: Path) -> Document:
    """Read and shape an OpenAPI document. Raises `DocumentUnusable` for anything else."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DocumentUnusable(f"cannot read {path}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DocumentUnusable(f"{path} is not valid JSON: {exc}") from exc
    return shape_document(payload, source=str(path))


def shape_document(payload: object, *, source: str) -> Document:
    if not isinstance(payload, dict):
        raise DocumentUnusable(f"{source} does not hold an object")
    paths = payload.get("paths")
    if not isinstance(paths, dict):
        raise DocumentUnusable(
            f"{source} has no 'paths' object, so it is not an OpenAPI document"
        )

    info = payload.get("info")
    info = info if isinstance(info, dict) else {}
    default_security = payload.get("security")
    if default_security is not None and not isinstance(default_security, list):
        raise DocumentUnusable(f"{source}: top-level 'security' is not a list")

    components = payload.get("components")
    components = components if isinstance(components, dict) else {}
    schemes = components.get("securitySchemes")
    schemes = schemes if isinstance(schemes, dict) else {}

    operations: list[Operation] = []
    for route, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, body in item.items():
            if method.lower() not in OPERATION_METHODS:
                continue
            body = body if isinstance(body, dict) else {}
            security = body.get("security")
            if security is not None and not isinstance(security, list):
                # Malformed rather than absent. Treated as absent so the undeclared-security
                # check sees it: a document whose `security` is a string says nothing a client
                # can use, and silently trusting it would be the one reading that hides it.
                security = None
            operations.append(
                Operation(
                    method=method.upper(),
                    path=route,
                    operation_id=_string_or_none(body.get("operationId")),
                    summary=_string_or_none(body.get("summary")),
                    deprecated=bool(body.get("deprecated", False)),
                    security=security,
                )
            )

    return Document(
        title=_string_or_none(info.get("title")) or "(none)",
        version=_string_or_none(info.get("version")) or "(none)",
        openapi_version=_string_or_none(payload.get("openapi")) or "(none)",
        operations=tuple(sorted(operations, key=lambda op: (op.path, op.method))),
        default_security=default_security,
        security_schemes=tuple(sorted(schemes)),
        source=source,
    )


def _string_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


# --------------------------------------------------------------------------------- the checks


def _reproduce(document: Document) -> str:
    return f"api-guard inspect-openapi {document.source}"


def check_security_declared(
    document: Document, *, public_allow_list: Iterable[str] = ()
) -> CheckResult:
    """Operations that end up with no security scheme once the document's default is applied.

    `public_allow_list` holds operation names (`"GET /api/v1/health"`). See the module docstring
    for why it is never guessed.
    """
    description = (
        "every operation in the document declares a security scheme, or is named as public "
        "by the caller"
    )
    allowed = set(public_allow_list)
    offenders = [
        operation
        for operation in document.operations
        if not document.effective_security(operation) and operation.name not in allowed
    ]
    if not offenders:
        return passed(CHECK_SECURITY_DECLARED, description)

    findings = [
        Finding(
            check=CHECK_SECURITY_DECLARED,
            title=f"{operation.name} declares no security scheme",
            subject=Subject.DOCUMENT,
            detail=(
                f"The document gives {operation.name} no `security` and the document-level "
                f"default is {document.default_security!r}, so a reader of this file - a client "
                "generator, an API gateway, a reviewer - is told the operation needs no "
                "credential."
            ),
            evidence=Evidence(
                what_was_examined=f"{document.source} -> paths[{operation.path!r}]"
                f"[{operation.method.lower()!r}].security",
                excerpt=json.dumps(
                    {
                        "path": operation.path,
                        "method": operation.method,
                        "operationId": operation.operation_id,
                        "security": operation.security,
                        "document.security": document.default_security,
                    },
                    indent=2,
                ),
                how_to_reproduce=_reproduce(document),
            ),
            does_not_establish=(
                "That the operation is actually unauthenticated. A public endpoint is a "
                "legitimate design - a health probe and a login route cannot require a token - "
                "and this check cannot know which of yours are intended to be public. It also "
                "cannot see the opposite error: an operation that declares a scheme and does not "
                "enforce it. Name the intended ones with --public and re-run; the live check is "
                "what tests behaviour."
            ),
        )
        for operation in offenders
    ]
    return confirmed(CHECK_SECURITY_DECLARED, description, findings)


def check_security_explicitly_disabled(document: Document) -> CheckResult:
    """Operations declaring `security: []`, which switches authentication **off** for them.

    A separate check from the one above, and not a special case of it. `security` absent means
    "inherit the document's default", which is usually an oversight. `security: []` means
    "override the default with nothing", which somebody typed on purpose - and it survives the
    document gaining a top-level default later, so it is the one that stays wrong after the
    obvious fix. One check reporting both would let the deliberate one hide inside a list of
    omissions, and the public allow-list that silences the omissions would silence it too.
    """
    description = "no operation overrides the document's security default with an empty list"
    offenders = [op for op in document.operations if op.security == []]
    if not offenders:
        return passed(CHECK_SECURITY_DISABLED, description)

    findings = [
        Finding(
            check=CHECK_SECURITY_DISABLED,
            title=f"{operation.name} sets `security: []`, disabling authentication for it",
            subject=Subject.DOCUMENT,
            detail=(
                f"{operation.name} declares an empty `security` array. That is not the same as "
                "omitting the field: it overrides the document-level default "
                f"({document.default_security!r}) with nothing, and keeps doing so if a default "
                "is added later. It is not something a generator produces by accident."
            ),
            evidence=Evidence(
                what_was_examined=f"{document.source} -> paths[{operation.path!r}]"
                f"[{operation.method.lower()!r}].security",
                excerpt=json.dumps(
                    {"path": operation.path, "method": operation.method, "security": []},
                    indent=2,
                ),
                how_to_reproduce=_reproduce(document),
            ),
            does_not_establish=(
                "That the operation is actually reachable without a credential - only that the "
                "document says so, deliberately. It is reported separately from a missing "
                "`security` field because --public silences those and must not silence this."
            ),
        )
        for operation in offenders
    ]
    return confirmed(CHECK_SECURITY_DISABLED, description, findings)


def check_deprecated_operations(document: Document) -> CheckResult:
    """Deprecated operations that are still published.

    Not a vulnerability, and the finding says so. It is an **attack-surface** observation: a
    deprecated operation is one nobody is maintaining, tested less than the route that replaced
    it, and still serving - which is how an old authorization path outlives the review that would
    have caught it.
    """
    description = "no operation in the document is marked deprecated while still published"
    offenders = [op for op in document.operations if op.deprecated]
    if not offenders:
        return passed(CHECK_DEPRECATED, description)

    findings = [
        Finding(
            check=CHECK_DEPRECATED,
            title=f"{operation.name} is deprecated and still published",
            subject=Subject.DOCUMENT,
            detail=(
                f"{operation.name} carries `deprecated: true`. It is still in the document, so "
                "it is still being offered to clients."
            ),
            evidence=Evidence(
                what_was_examined=f"{document.source} -> paths[{operation.path!r}]"
                f"[{operation.method.lower()!r}].deprecated",
                excerpt=json.dumps(
                    {
                        "path": operation.path,
                        "method": operation.method,
                        "deprecated": True,
                        "summary": operation.summary,
                    },
                    indent=2,
                ),
                how_to_reproduce=_reproduce(document),
            ),
            does_not_establish=(
                "That the operation is vulnerable, or even that it still responds. This is an "
                "attack-surface observation: a deprecated route is maintained and tested less "
                "than the one that replaced it, and is still serving."
            ),
        )
        for operation in offenders
    ]
    return confirmed(CHECK_DEPRECATED, description, findings)


def inspect(
    document: Document, *, public_allow_list: Iterable[str] = ()
) -> list[CheckResult]:
    """Every module A check, in a fixed order. Offline: not one of them spends a request."""
    allow_list = tuple(public_allow_list)
    return [
        check_security_declared(document, public_allow_list=allow_list),
        check_security_explicitly_disabled(document),
        check_deprecated_operations(document),
    ]


def describe_inventory(document: Document) -> str:
    """The counts and the operation list, as context rather than as a check.

    Deliberately not a `CheckResult`: an inventory has no pass or fail, and dressing one up as a
    check that always passes would put a reassuring green line in a report for having counted
    something. The drift question - has this document kept up with the code? - is answered by
    `tests/unit/test_openapi_snapshot.py` in CI, where it can compare against the application
    itself, which this tool cannot do.
    """
    lines = [
        f"{document.source}",
        f"  title:            {document.title}",
        f"  version:          {document.version}",
        f"  openapi:          {document.openapi_version}",
        f"  security schemes: {', '.join(document.security_schemes) or '(none)'}",
        f"  paths:            {len(document.paths)}",
        f"  operations:       {len(document.operations)}",
    ]
    for operation in document.operations:
        declared = document.effective_security(operation)
        marker = "auth" if declared else "OPEN"
        lines.append(f"    [{marker}] {operation.method:<7} {operation.path}")
    return "\n".join(lines)
