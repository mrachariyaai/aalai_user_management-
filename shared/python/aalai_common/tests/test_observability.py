import logging

from aalai_common.observability import configure_logging


def test_configure_logging_keeps_outbound_request_urls_out_of_the_log():
    # httpx logs every request URL at INFO, and internal paths carry AALAI IDs.
    names = ("", "httpx", "httpcore")
    root = logging.getLogger()
    handlers, levels = root.handlers[:], {n: logging.getLogger(n).level for n in names}
    try:
        configure_logging("probe")
        for name in ("httpx", "httpcore"):
            assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING, name
    finally:
        root.handlers[:] = handlers
        for name, level in levels.items():
            logging.getLogger(name).setLevel(level)
