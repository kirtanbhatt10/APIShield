import os
import socket
import threading
import time
from collections.abc import Iterator

import pytest

os.environ.setdefault("APISHIELD_ENV", "test")
os.environ.setdefault("APISHIELD_SECRET_KEY", "test-secret-key-for-unit-tests-only-0123456789")
os.environ.setdefault("APISHIELD_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("APISHIELD_ALLOW_PRIVATE_TARGETS", "true")  # local labs only


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class LabServer:
    def __init__(self, app) -> None:  # type: ignore[no-untyped-def]
        import uvicorn

        self.port = _free_port()
        self.config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error",
                                     lifespan="off")
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "LabServer":
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


@pytest.fixture(scope="session")
def vulnerable_lab() -> Iterator[LabServer]:
    from tests.labs.vulnerable_api import make_app

    with LabServer(make_app(hardened=False)) as lab:
        yield lab


@pytest.fixture(scope="session")
def hardened_lab() -> Iterator[LabServer]:
    from tests.labs.vulnerable_api import make_app

    with LabServer(make_app(hardened=True)) as lab:
        yield lab
