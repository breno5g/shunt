"""Log em arquivo, erros não tratados e medição de operações lentas."""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from functools import wraps
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType

from .i18n import tr

log = logging.getLogger(__name__)

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
SLOW_OPERATION_MS = 250


class RecentProblems(logging.Handler):
    """Guarda os últimos avisos e erros (janela "Log de erros") e avisa quem escuta."""

    def __init__(self, capacity: int = 500) -> None:
        super().__init__(logging.WARNING)
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s  %(message)s", "%H:%M:%S"))
        self.entries: deque[str] = deque(maxlen=capacity)
        self.listeners: list[Callable[[str], object]] = []

    def emit(self, record: logging.LogRecord) -> None:
        entry = self.format(record)
        self.entries.append(entry)
        for listener in self.listeners:
            listener(record.getMessage())


def configure_logging(log_file: Path) -> RecentProblems:
    """Liga stderr, arquivo rotativo e a memória de problemas recentes."""
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    formatter = logging.Formatter(LOG_FORMAT)
    stderr = logging.StreamHandler(sys.stderr)
    handlers: list[logging.Handler] = [stderr]
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(log_file, maxBytes=2_000_000, backupCount=3))
    except OSError as error:
        print(
            tr("Sem log em arquivo ({log_file}): {error}").format(log_file=log_file, error=error),
            file=sys.stderr,
        )
    for handler in handlers:
        handler.setLevel(logging.INFO)
        handler.setFormatter(formatter)
        root.addHandler(handler)
    recent = RecentProblems()
    root.addHandler(recent)
    return recent


def install_exception_hooks() -> None:
    """Exceção que escapa (inclusive de callbacks do GTK e de threads) vai para o log."""

    def on_error(
        kind: type[BaseException], error: BaseException, traceback: TracebackType | None
    ) -> None:
        if issubclass(kind, KeyboardInterrupt):
            return
        log.error("Erro não tratado: %s", error, exc_info=(kind, error, traceback))

    def on_thread_error(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            on_error(args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = on_error
    threading.excepthook = on_thread_error


def monitored[**P, R](operation: str) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Mede a operação: registra quando demora e quando falha de forma inesperada.

    ValueError é erro de entrada do usuário (quem chama mostra na tela), não entra no log.
    """

    def decorate(function: Callable[P, R]) -> Callable[P, R]:
        @wraps(function)
        def measured(*args: P.args, **kwargs: P.kwargs) -> R:
            started = time.perf_counter()
            try:
                return function(*args, **kwargs)
            except ValueError:
                raise
            except Exception:
                log.exception("Falha em %s", operation)
                raise
            finally:
                elapsed_ms = (time.perf_counter() - started) * 1000
                if elapsed_ms > SLOW_OPERATION_MS:
                    log.warning("%s demorou %.0f ms", operation, elapsed_ms)

        return measured

    return decorate
