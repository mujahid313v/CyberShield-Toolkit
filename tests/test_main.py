"""Tests for __main__.py entry point."""

import runpy

import pytest

from cybershield import __version__


def test_main_module(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["cybershield", "--version"])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybershield.__main__", run_name="__main__")

    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert f"CyberShield-Toolkit v{__version__}" in captured.out
