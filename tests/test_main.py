"""Tests for __main__.py entry point."""

import runpy


def test_main_module():
    try:
        runpy.run_module("cybershield.__main__", run_name="__main__")
    except SystemExit as e:
        # Typer / Click exits with code 2 when no args are provided (no_args_is_help=True)
        assert e.code in (0, 2, None)
