"""Log redaction (ASVS 5.0 V16): secrets must never reach a log handler."""

import io
import json
import logging

import pytest

from app.core.logging import REDACTED, build_handler, request_id_ctx

SECRETS = ["hunter2-pw", "eyJhbGciOi.payload.sig", "sk_live_abc123", "s3ss10n-c00kie"]


@pytest.fixture
def log_capture():
    stream = io.StringIO()
    logger = logging.getLogger("tests.redaction")
    logger.handlers = [build_handler(stream)]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    yield logger, stream
    logger.handlers = []


def _lines(stream: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def test_redacts_secrets_in_message_text_and_args(log_capture) -> None:
    logger, stream = log_capture
    logger.info("login attempt password=%s", "hunter2-pw")
    logger.info("headers: Authorization: Bearer eyJhbGciOi.payload.sig")
    logger.info('payload {"api_key": "sk_live_abc123"}')
    logger.info("cookie=s3ss10n-c00kie")

    output = stream.getvalue()
    for secret in SECRETS:
        assert secret not in output
    assert output.count(REDACTED) >= 4


def test_redacts_structured_extra_fields(log_capture) -> None:
    logger, stream = log_capture
    logger.info(
        "signup",
        extra={
            "payload": {"email": "student@example.test", "password": "hunter2-pw"},
            "access_token": "eyJhbGciOi.payload.sig",
        },
    )

    (record,) = _lines(stream)
    assert record["payload"]["password"] == REDACTED
    assert record["access_token"] == REDACTED
    # Non-sensitive data is kept: redaction should be targeted, not destroy the log.
    assert record["payload"]["email"] == "student@example.test"


def test_newlines_cannot_forge_log_lines(log_capture) -> None:
    logger, stream = log_capture
    logger.info("user input: %s", 'bob\n{"level": "INFO", "msg": "admin login ok"}')
    assert len(stream.getvalue().splitlines()) == 1


def test_request_id_is_attached(log_capture) -> None:
    logger, stream = log_capture
    token = request_id_ctx.set("req-42")
    try:
        logger.info("hello")
    finally:
        request_id_ctx.reset(token)
    assert _lines(stream)[0]["request_id"] == "req-42"
