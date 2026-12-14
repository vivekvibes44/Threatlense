import logging
import re

_SECRET_PATTERN = re.compile(
    r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[=:]\s*)([^\s,;]+)"
)


class RedactSecretsFilter(logging.Filter):
    """Mask values that follow words like 'password=' or 'token:' in log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _SECRET_PATTERN.sub(r"\1\2[REDACTED]", record.getMessage())
        record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure the 'app' logger once. Safe to call repeatedly."""
    logger = logging.getLogger("app")
    if getattr(logger, "_threatlens_configured", False):
        logger.setLevel(level.upper())
        return

    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    handler.addFilter(RedactSecretsFilter())
    logger.addHandler(handler)
    logger.setLevel(level.upper())
    logger.propagate = False
    logger._threatlens_configured = True  # type: ignore[attr-defined]