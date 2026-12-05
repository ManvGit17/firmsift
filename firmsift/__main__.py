"""Command-line entry point. Subcommands arrive with later phases."""

import argparse

from firmsift import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="firmsift", description=__doc__)
    parser.add_argument("--version", action="version", version=f"firmsift {__version__}")
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
