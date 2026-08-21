from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from rsc_cracklab.core.hash_detector import detect_hash
from rsc_cracklab.core.search_engine import (
    DEFAULT_PERFORMANCE_PROFILE,
    PERFORMANCE_PROFILES,
    algorithm_from_detection,
    format_seconds,
    search_hash,
)
from rsc_cracklab.core.wordlists import (
    WordlistError,
    prepare_rockyou,
)
from rsc_cracklab.core.archive_search_engine import (
    search_zip_password,
)
from rsc_cracklab.targets.zip_archive import (
    ZipAnalysisError,
    analyze_zip,
)
from rsc_cracklab.version import __version__


APP_NAME = "RSC CrackLab"

PROJECT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = (
    Path.home()
    / ".local"
    / "share"
    / "rsc-cracklab"
)

PID_FILE = DATA_DIR / "rsc-cracklab.pid"
LOG_FILE = DATA_DIR / "cracklab.log"


def read_pid() -> int | None:
    try:
        value = PID_FILE.read_text(
            encoding="utf-8"
        ).strip()

        if not value:
            return None

        return int(value)

    except (
        FileNotFoundError,
        ValueError,
        OSError,
    ):
        return None


def process_exists(pid: int) -> bool:
    if pid <= 0:
        return False

    try:
        os.kill(
            pid,
            0,
        )

    except ProcessLookupError:
        return False

    except PermissionError:
        return True

    return True


def get_running_pid() -> int | None:
    pid = read_pid()

    if pid is None:
        return None

    if process_exists(pid):
        return pid

    try:
        PID_FILE.unlink(
            missing_ok=True
        )
    except OSError:
        pass

    return None


def command_start(_args) -> int:
    running_pid = get_running_pid()

    if running_pid is not None:
        print(
            f"{APP_NAME} ya está ejecutándose."
        )
        print(
            f"PID: {running_pid}"
        )
        return 0

    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    if getattr(sys, "frozen", False):
        command = [
            sys.executable,
            "__rsc_cracklab_gui__",
        ]

        launch_cwd = None

    else:
        command = [
            sys.executable,
            "-m",
            "rsc_cracklab.gui.main",
        ]

        launch_cwd = str(
            PROJECT_DIR
        )

    try:
        log_handle = LOG_FILE.open(
            "ab"
        )

    except OSError as exc:
        print(
            f"ERROR: No se pudo abrir el log: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        process = subprocess.Popen(
            command,
            cwd=launch_cwd,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )

    except Exception as exc:
        log_handle.close()

        print(
            f"ERROR: No se pudo iniciar {APP_NAME}: {exc}",
            file=sys.stderr,
        )
        return 1

    finally:
        try:
            log_handle.close()
        except Exception:
            pass

    try:
        PID_FILE.write_text(
            str(process.pid),
            encoding="utf-8",
        )

    except OSError as exc:
        try:
            process.terminate()
        except Exception:
            pass

        print(
            f"ERROR: No se pudo guardar el PID: {exc}",
            file=sys.stderr,
        )
        return 1

    time.sleep(0.8)

    if process.poll() is not None:
        PID_FILE.unlink(
            missing_ok=True
        )

        print(
            f"ERROR: {APP_NAME} terminó durante el inicio.",
            file=sys.stderr,
        )

        print(
            f"Revise el log: {LOG_FILE}",
            file=sys.stderr,
        )

        return 1

    print(
        f"{APP_NAME} iniciado correctamente."
    )
    print(
        f"PID: {process.pid}"
    )
    print(
        "Puede cerrar esta terminal."
    )

    return 0


def command_stop(_args) -> int:
    pid = get_running_pid()

    if pid is None:
        print(
            f"{APP_NAME} no está ejecutándose."
        )
        return 0

    try:
        os.kill(
            pid,
            signal.SIGTERM,
        )

    except ProcessLookupError:
        PID_FILE.unlink(
            missing_ok=True
        )

        print(
            f"{APP_NAME} no está ejecutándose."
        )

        return 0

    except OSError as exc:
        print(
            f"ERROR: No se pudo detener PID {pid}: {exc}",
            file=sys.stderr,
        )
        return 1

    deadline = (
        time.monotonic()
        + 5.0
    )

    while (
        time.monotonic()
        < deadline
    ):
        if not process_exists(pid):
            break

        time.sleep(
            0.1
        )

    if process_exists(pid):
        print(
            f"ERROR: {APP_NAME} no respondió "
            "a la solicitud de cierre.",
            file=sys.stderr,
        )
        return 1

    PID_FILE.unlink(
        missing_ok=True
    )

    print(
        f"{APP_NAME} detenido."
    )

    return 0


def command_restart(args) -> int:
    result = command_stop(
        args
    )

    if result != 0:
        return result

    time.sleep(
        0.5
    )

    return command_start(
        args
    )


def command_status(_args) -> int:
    pid = get_running_pid()

    if pid is None:
        print(
            f"{APP_NAME} está detenido."
        )
        return 0

    print(
        f"{APP_NAME} está ejecutándose."
    )
    print(
        f"PID: {pid}"
    )

    return 0


def command_version(_args) -> int:
    print(
        f"{APP_NAME} v{__version__}"
    )

    return 0


def command_detect(args) -> int:
    detection = detect_hash(
        args.hash
    )

    print(
        f"Hash:       {detection.original}"
    )
    print(
        f"Tipo:       {detection.hash_type}"
    )
    print(
        f"Confianza:  {detection.confidence}"
    )
    print(
        f"Estado:     {detection.status}"
    )
    print(
        f"Detalles:   {detection.details}"
    )

    return 0


def command_search(args) -> int:
    target_hash = args.hash.strip()

    detection = detect_hash(
        target_hash
    )

    algorithm = algorithm_from_detection(
        detection.hash_type
    )

    if algorithm is None:
        print(
            "ERROR: Tipo de hash no soportado "
            "por el motor de búsqueda.",
            file=sys.stderr,
        )
        print(
            f"Tipo detectado: {detection.hash_type}",
            file=sys.stderr,
        )
        return 2

    if args.wordlist:
        wordlist_path = Path(
            args.wordlist
        ).expanduser()
    else:
        try:
            wordlist_path = prepare_rockyou()
        except WordlistError as exc:
            print(
                f"ERROR: {exc}",
                file=sys.stderr,
            )
            return 2

    profile = args.profile

    def status_callback(message: str):
        print(
            message,
            flush=True,
        )

    def progress_callback(data: dict):
        checked = data.get(
            "checked",
            0,
        )

        total = data.get(
            "total",
            0,
        )

        percent = data.get(
            "percent",
            0.0,
        )

        speed = data.get(
            "speed",
            0.0,
        )

        elapsed = data.get(
            "elapsed",
            0.0,
        )

        eta = data.get(
            "eta"
        )

        candidate = str(
            data.get(
                "candidate",
                "",
            )
        )

        if len(candidate) > 24:
            candidate = (
                candidate[:21]
                + "..."
            )

        line = (
            f"Progreso: {percent:6.2f}%"
            f" | Revisados: {checked:,}/{total:,}"
            f" | {speed:,.0f} hashes/s"
            f" | Tiempo: {format_seconds(elapsed)}"
            f" | ETA: {format_seconds(eta)}"
            f" | Candidato: {candidate}"
        )

        print(
            "\r" + line.ljust(170),
            end="",
            flush=True,
        )

    print()
    print(
        f"{APP_NAME} v{__version__}"
    )
    print("=" * 64)
    print(
        f"Hash:      {target_hash}"
    )
    print(
        f"Algoritmo: {algorithm.upper()}"
    )
    print(
        f"Wordlist:  {wordlist_path}"
    )
    print(
        f"Perfil:    {profile}"
    )
    print("=" * 64)

    try:
        result = search_hash(
            target_hash=target_hash,
            algorithm=algorithm,
            wordlist_path=wordlist_path,
            profile=profile,
            progress_callback=progress_callback,
            status_callback=status_callback,
            stop_callback=None,
        )

    except KeyboardInterrupt:
        print()
        print(
            "Búsqueda interrumpida por el usuario."
        )
        return 130

    except Exception as exc:
        print()
        print(
            f"ERROR: {exc}",
            file=sys.stderr,
        )
        return 2

    print()
    print("=" * 64)

    found = bool(
        result.get(
            "found",
            False,
        )
    )

    status = result.get(
        "status",
        "completed",
    )

    if found:
        print(
            "COINCIDENCIA ENCONTRADA"
        )
        print(
            "Palabra:        "
            + str(
                result.get(
                    "word",
                    "",
                )
            )
        )

    elif status == "stopped":
        print(
            "Búsqueda detenida."
        )

    else:
        print(
            "Wordlist completada."
        )
        print(
            "No se encontró una coincidencia."
        )

    checked = int(
        result.get(
            "checked",
            0,
        )
    )

    total = int(
        result.get(
            "total",
            0,
        )
    )

    speed = float(
        result.get(
            "speed",
            0.0,
        )
    )

    elapsed = float(
        result.get(
            "elapsed",
            0.0,
        )
    )

    workers = result.get(
        "workers",
        "-",
    )

    print(
        f"Revisados:      {checked:,} / {total:,}"
    )

    print(
        f"Velocidad:      {speed:,.0f} hashes/s"
    )

    print(
        "Tiempo total:   "
        + format_seconds(
            elapsed
        )
    )

    print(
        f"Workers:        {workers}"
    )

    print("=" * 64)

    return 0

def command_zip_search(args) -> int:
    archive_path = Path(
        args.archive
    ).expanduser()

    if not archive_path.is_file():
        print(
            f"ERROR: No existe el archivo ZIP: {archive_path}",
            file=sys.stderr,
        )
        return 2

    if args.wordlist:
        wordlist_path = Path(
            args.wordlist
        ).expanduser()
    else:
        try:
            wordlist_path = prepare_rockyou()
        except WordlistError as exc:
            print(
                f"ERROR: {exc}",
                file=sys.stderr,
            )
            return 2

    if not wordlist_path.is_file():
        print(
            f"ERROR: No existe la wordlist: {wordlist_path}",
            file=sys.stderr,
        )
        return 2

    try:
        analysis = analyze_zip(
            archive_path
        )
    except ZipAnalysisError as exc:
        print(
            f"ERROR: {exc}",
            file=sys.stderr,
        )
        return 2

    print()
    print(
        f"{APP_NAME} v{__version__}"
    )
    print("=" * 64)
    print(
        f"Archivo ZIP:      {archive_path}"
    )
    print(
        f"Protegido:        {'Sí' if analysis.encrypted else 'No'}"
    )
    print(
        f"Cifrado:          {analysis.encryption_type}"
    )
    print(
        f"Entradas:         {analysis.entry_count}"
    )
    print(
        f"Entradas cifradas:{analysis.encrypted_entry_count:>9}"
    )
    print(
        f"Wordlist:         {wordlist_path}"
    )
    print(
        f"Perfil:           {args.profile}"
    )
    print("=" * 64)

    last_progress = 0.0

    def status_callback(message: str):
        print(
            message,
            flush=True,
        )

    def progress_callback(data: dict):
        nonlocal last_progress

        now = time.monotonic()

        if now - last_progress < 0.25:
            return

        last_progress = now

        checked = int(
            data.get(
                "checked",
                0,
            )
        )

        total = int(
            data.get(
                "total",
                0,
            )
        )

        percent = float(
            data.get(
                "percent",
                0.0,
            )
        )

        speed = float(
            data.get(
                "speed",
                0.0,
            )
        )

        elapsed = float(
            data.get(
                "elapsed",
                0.0,
            )
        )

        eta = data.get(
            "eta"
        )

        candidate = str(
            data.get(
                "candidate",
                "",
            )
        )

        if len(candidate) > 24:
            candidate = (
                candidate[:21]
                + "..."
            )

        line = (
            f"Progreso: {percent:6.2f}%"
            f" | Revisados: {checked:,}/{total:,}"
            f" | {speed:,.0f} cand/s"
            f" | Tiempo: {format_seconds(elapsed)}"
            f" | ETA: {format_seconds(eta)}"
            f" | Candidato: {candidate}"
        )

        print(
            "\r" + line.ljust(170),
            end="",
            flush=True,
        )

    try:
        result = search_zip_password(
            archive_path=archive_path,
            wordlist_path=wordlist_path,
            profile=args.profile,
            progress_callback=progress_callback,
            status_callback=status_callback,
            stop_callback=None,
        )

    except KeyboardInterrupt:
        print()
        print(
            "Búsqueda interrumpida por el usuario."
        )
        return 130

    except Exception as exc:
        print()
        print(
            f"ERROR: {exc}",
            file=sys.stderr,
        )
        return 2

    print()
    print("=" * 64)

    if result.get("found"):
        print(
            "CONTRASEÑA ENCONTRADA"
        )
        print(
            f"Contraseña:       {result.get('word')}"
        )

    elif result.get("status") == "stopped":
        print(
            "Búsqueda detenida."
        )

    else:
        print(
            "Wordlist completada."
        )
        print(
            "No se encontró la contraseña."
        )

    print(
        f"Revisados:        "
        f"{result.get('checked', 0):,} / "
        f"{result.get('total', 0):,}"
    )

    print(
        f"Velocidad:        "
        f"{result.get('speed', 0):,.0f} candidatos/s"
    )

    print(
        "Tiempo total:     "
        + format_seconds(
            result.get(
                "elapsed",
                0.0,
            )
        )
    )

    print(
        f"Cifrado:          "
        f"{result.get('encryption_type', analysis.encryption_type)}"
    )

    print("=" * 64)

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rsc-cracklab",
        description=(
            "RSC CrackLab - Auditoría local "
            "de hashes mediante wordlists"
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=(
            f"%(prog)s {__version__}"
        ),
    )

    commands = parser.add_subparsers(
        dest="command",
        metavar="COMMAND",
    )

    start_parser = commands.add_parser(
        "start",
        help="Iniciar la interfaz gráfica",
    )
    start_parser.set_defaults(
        handler=command_start
    )

    stop_parser = commands.add_parser(
        "stop",
        help="Detener la interfaz gráfica",
    )
    stop_parser.set_defaults(
        handler=command_stop
    )

    restart_parser = commands.add_parser(
        "restart",
        help="Reiniciar la interfaz gráfica",
    )
    restart_parser.set_defaults(
        handler=command_restart
    )

    status_parser = commands.add_parser(
        "status",
        help="Mostrar estado de la aplicación",
    )
    status_parser.set_defaults(
        handler=command_status
    )

    version_parser = commands.add_parser(
        "version",
        help="Mostrar versión",
    )
    version_parser.set_defaults(
        handler=command_version
    )

    detect_parser = commands.add_parser(
        "detect",
        help="Detectar el tipo probable de un hash",
    )

    detect_parser.add_argument(
        "hash",
        help="Hash que desea analizar",
    )

    detect_parser.set_defaults(
        handler=command_detect
    )

    search_parser = commands.add_parser(
        "search",
        help="Buscar la palabra correspondiente a un hash",
    )

    search_parser.add_argument(
        "hash",
        help="Hash que desea buscar",
    )

    search_parser.add_argument(
        "--profile",
        choices=tuple(
            PERFORMANCE_PROFILES.keys()
        ),
        default=DEFAULT_PERFORMANCE_PROFILE,
        help=(
            "Perfil de rendimiento "
            "(predeterminado: balanced)"
        ),
    )

    search_parser.add_argument(
        "--wordlist",
        metavar="ARCHIVO",
        help=(
            "Wordlist personalizada. "
            "Si se omite, utiliza rockyou.txt."
        ),
    )

    search_parser.set_defaults(
        handler=command_search
    )

    zip_search_parser = commands.add_parser(
        "zip-search",
        help="Buscar la contraseña de un ZIP protegido",
    )

    zip_search_parser.add_argument(
        "archive",
        help="Archivo ZIP protegido",
    )

    zip_search_parser.add_argument(
        "--profile",
        choices=tuple(
            PERFORMANCE_PROFILES.keys()
        ),
        default=DEFAULT_PERFORMANCE_PROFILE,
        help=(
            "Perfil de rendimiento "
            "(eco, balanced o maximum)"
        ),
    )

    zip_search_parser.add_argument(
        "--wordlist",
        metavar="ARCHIVO",
        help=(
            "Wordlist personalizada. "
            "Si se omite, utiliza rockyou.txt."
        ),
    )

    zip_search_parser.set_defaults(
        handler=command_zip_search
    )

    return parser


def main() -> int:
    parser = build_parser()

    args = parser.parse_args()

    if not hasattr(
        args,
        "handler",
    ):
        parser.print_help()
        return 0

    return int(
        args.handler(args)
    )


if __name__ == "__main__":
    raise SystemExit(
        main()
    )
