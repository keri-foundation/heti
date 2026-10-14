"""Fixtures the offline suite shares: a lockbox home, and a machine with its network switched off.

``offline`` is the harness the G18 acceptance rows stand on (@8wvrnmd3, @4y3slxc2). It refuses
every socket connection except to the addresses a row names: the verifier's own Observer, a
process on the verifier's device. Refusing at ``connect`` rather than stopping the witnesses alone
is the point: a stopped witness proves only that one server was down, while a refused connect
proves nothing on the far side of the device could have answered whatever was asked.
"""

import socket

import pytest


@pytest.fixture
def home(tmp_path):
    return str(tmp_path / "home")


@pytest.fixture
def passcode():
    return "0123456789abcdefghijk"


@pytest.fixture
def recovery():
    """A fresh recovery code, as heti generates one for a new lockbox (`this.i` @7eg285mu)."""
    from heti.anchored import produce
    return produce.new_recovery_code()


class NetworkOff:
    """Every connection refused except to ``allowed``; every refusal recorded."""

    def __init__(self) -> None:
        self.allowed: set[tuple[str, int]] = set()
        self.refused: list[tuple] = []

    def allow(self, url: str) -> None:
        host, port = url.split("//", 1)[1].rstrip("/").rsplit(":", 1)
        self.allowed.add((host, int(port)))

    def admits(self, address) -> bool:
        return isinstance(address, tuple) and (address[0], address[1]) in self.allowed


@pytest.fixture
def go_offline(monkeypatch):
    """Switch the network off for the rest of the row; return the record of what was refused."""
    off = NetworkOff()
    connect, connect_ex = socket.socket.connect, socket.socket.connect_ex

    def guarded_connect(sock, address):
        if not off.admits(address):
            off.refused.append(address)
            raise ConnectionRefusedError(f"networking is disabled: {address!r}")
        return connect(sock, address)

    def guarded_connect_ex(sock, address):
        if not off.admits(address):
            off.refused.append(address)
            return 111  # ECONNREFUSED
        return connect_ex(sock, address)

    def switch_off():
        monkeypatch.setattr(socket.socket, "connect", guarded_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
        return off

    return switch_off
