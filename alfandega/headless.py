"""Modo sem janela: só o proxy, controlado pela interface web (como o `-headless` do Charles)."""

from __future__ import annotations

import logging
import signal
import threading
from dataclasses import replace

from .core import paths
from .core import settings as settings_store
from .observability import configure_logging, install_exception_hooks
from .proxy.engine import Engine
from .proxy.remote_control import CONTROL_HOST

log = logging.getLogger(__name__)


def run(host: str, port: int, throttling: bool = False) -> int:
    """Roda até receber SIGINT/SIGTERM ou um "encerrar" pela interface web.

    `throttling` liga o Throttle nesta execução, sem gravar isso na configuração.
    """
    configure_logging(paths.log_file())
    install_exception_hooks()
    config = paths.config_file()
    stop = threading.Event()
    engine = Engine(
        lambda row: None,
        host,
        port,
        on_settings_changed=lambda settings: settings_store.save(config, settings),
        on_quit=stop.set,
    )
    try:
        engine.start()
        settings = settings_store.load(config)
        if throttling:
            settings = replace(settings, throttle=replace(settings.throttle, enabled=True))
        engine.apply_settings(settings)
    except (RuntimeError, ValueError) as error:
        log.error("O Alfândega não iniciou: %s", error)
        return 1
    if threading.current_thread() is threading.main_thread():
        for signal_number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signal_number, lambda *_: stop.set())
    log.warning(
        "Alfândega sem janela em %s:%s. Controle em http://%s/ através do proxy "
        "(ative em remote_control no arquivo %s).",
        host,
        engine.listen_port(),
        CONTROL_HOST,
        config,
    )
    stop.wait()
    engine.stop()
    return 0
