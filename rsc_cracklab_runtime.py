import multiprocessing
import sys


def main():
    multiprocessing.freeze_support()

    if (
        len(sys.argv) > 1
        and sys.argv[1] == "__rsc_cracklab_gui__"
    ):
        sys.argv = [
            sys.argv[0],
            *sys.argv[2:],
        ]

        from rsc_cracklab.gui.main import main as gui_main

        gui_main()
        return

    from rsc_cracklab.cli.main import main as cli_main

    raise SystemExit(
        cli_main()
    )


if __name__ == "__main__":
    main()
