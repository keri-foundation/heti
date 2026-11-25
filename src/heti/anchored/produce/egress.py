"""An egress policy that judges the address heti would connect to, not the URL it was handed.

The lockbox asks its ``egress=`` policy about every URL somebody else chose before anything is sent
(@7kp370s5), and those URLs come from loc-scheme replies whoever controls a witness AID can sign. A
policy that reads the URL alone can be talked past by any name: ``witness.example`` is whatever
its resolver says it is, and may say something different by the time heti connects. :class:`Egress`
is the policy a deployment hands the lockbox when the far end is a stranger (tick 4ma2, imbu
@8dktjkhp). It resolves the host itself, says yes only when EVERY address the name resolves to is
globally routable or in a range the operator named, and offers the lockbox a transport that does
the same again at connect time and then connects to the address it checked, so a rebinding name
cannot pass with one answer and connect with another.

"Globally routable" is checked range by range rather than trusted to :attr:`ipaddress.IPv4Address.
is_global`, whose tables have moved between Python releases and which still calls ``224.0.0.1`` and
``fec0::1`` global. An address wrapped in another (IPv4-mapped, 6to4, Teredo, NAT64) is refused if
anything it wraps is refused, and a NAT64 or mapped address is judged by the IPv4 inside it, since
that is where the packet goes.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable

import httpx

from . import errors

Address = ipaddress.IPv4Address | ipaddress.IPv6Address

NAT64 = ipaddress.ip_network("64:ff9b::/96")
"""The well-known NAT64 prefix (RFC 6052). Python files it under ``::/8`` and calls the whole of
it reserved, which would refuse every public witness from an IPv6-only host behind DNS64."""

SHARED = ipaddress.ip_network("100.64.0.0/10")
"""Shared address space (RFC 6598), carrier NAT and some clouds' metadata services. Python's
``is_global`` excludes it today; it is named here so that stays true whatever Python does."""


def _unwrapped(address: Address) -> tuple[Address, ...]:
    """The address, or what it stands for, plus anything else it carries inside it."""
    if isinstance(address, ipaddress.IPv4Address):
        return (address,)
    if address.ipv4_mapped is not None:
        return (address.ipv4_mapped,)
    if address in NAT64:
        return (ipaddress.IPv4Address(int(address) & 0xFFFFFFFF),)
    carried = [address]
    if address.sixtofour is not None:
        carried.append(address.sixtofour)
    if address.teredo is not None:
        carried.extend(address.teredo)
    return tuple(carried)


def _public(address: Address) -> bool:
    if (address.is_private or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved or address.is_unspecified
            or address in SHARED):
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.is_site_local:
        return False
    return address.is_global


async def _system_resolve(host: str, port: int) -> list[Address]:
    """Every address the system resolver gives for ``host``, in its order, without duplicates."""
    answers = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(ipaddress.ip_address(sockaddr[0]) for *_, sockaddr in answers))


class Egress:
    """Reach only the public internet, plus whatever ranges the operator names.

    There is no switch that turns the check off, and that is the point of taking a list: an operator
    whose witnesses really are on a private network names those ranges, and every other private
    address stays refused (@2pzupjyw).
    """

    def __init__(self, *, allow: Iterable[str] = ()) -> None:
        if isinstance(allow, str):
            raise TypeError("allow must be an iterable of range strings, not one string")
        allow = tuple(allow)
        if not all(isinstance(entry, str) for entry in allow):
            raise TypeError("allow must be an iterable of range strings such as '10.0.0.0/8'")
        try:
            self._allow = tuple(ipaddress.ip_network(entry) for entry in allow)
        except ValueError as failure:
            raise errors.EGRESS_RANGE(cause=str(failure)) from failure

    def __eq__(self, other) -> bool:
        return isinstance(other, Egress) and self._allow == other._allow

    __hash__ = None

    def __repr__(self) -> str:
        return f"Egress(allow={[str(network) for network in self._allow]!r})"

    def permits(self, *, address: Address) -> bool:
        """Whether heti may connect to ``address``: every form of it public or in a named range."""
        return all(self._named(part) or _public(part) for part in _unwrapped(address))

    def _named(self, address: Address) -> bool:
        return any(address.version == network.version and address in network
                   for network in self._allow)

    def __call__(self, url: str) -> bool:
        """The lockbox's ``egress=`` protocol: ``True`` only when every address of the host passes.

        Synchronous, because the protocol is, so a name is resolved with the blocking system
        resolver; the lockbox asks it in a thread so that a slow lookup stalls no other task. That
        answer is not what heti connects to: every path builds its client on :meth:`transport`,
        which checks again at connect time and connects to what it checked (@2pzupjyw).
        """
        try:
            host = httpx.URL(url).host
        except (httpx.InvalidURL, TypeError):
            return False
        if not host:
            return False
        try:
            found = [ipaddress.ip_address(host)]
        except ValueError:
            try:
                found = list(dict.fromkeys(ipaddress.ip_address(sockaddr[0]) for *_, sockaddr in
                                           socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
            except OSError:
                return False
        return bool(found) and all(self.permits(address=address) for address in found)

    def transport(self) -> httpx.AsyncBaseTransport:
        """An httpx transport that checks at connect time and connects to what it checked."""
        return _Guarded(self)


class _Guarded(httpx.AsyncBaseTransport):
    """Resolve, refuse unless every address passes, then send to the first address directly.

    Checked per request, so if a redirect were ever followed each hop would be checked too. The
    request keeps its ``Host`` header, and an HTTPS request carries the name as SNI, so the far end
    sees the name it was asked by and TLS still verifies against it.
    """

    def __init__(self, egress: Egress, *,
                 resolve: Callable[[str, int], Awaitable[list[Address]]] | None = None,
                 inner: httpx.AsyncBaseTransport | None = None) -> None:
        self._egress = egress
        self._resolve = resolve
        # No keep-alive: the pool is keyed by the rewritten address, so a connection kept open for
        # one name would be reused for another name on the same address without its certificate
        # being checked against the second name (codex review, 2026-10-14).
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport(
            limits=httpx.Limits(max_keepalive_connections=0))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        host = url.host
        try:
            found = [ipaddress.ip_address(host)]
        except ValueError:
            found = await self._lookup(request, host, url.port or (443 if url.scheme == "https"
                                                                   else 80))
        refused = [address for address in found if not self._egress.permits(address=address)]
        if refused:
            raise errors.EGRESS_ADDRESS(url=str(url), address=str(refused[0]))
        if url.scheme == "https":
            request.extensions = {**request.extensions, "sni_hostname": host}
        # Every address was checked, so any of them may be tried: a name whose first answer is
        # unreachable from here (an AAAA on a host with no IPv6 route) still reaches the next.
        for address in found[:-1]:
            request.url = url.copy_with(host=str(address))
            try:
                return await self._inner.handle_async_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                # A refused address and a blackholed one alike: the next was checked too.
                continue
        request.url = url.copy_with(host=str(found[-1]))
        return await self._inner.handle_async_request(request)

    async def _lookup(self, request, host: str, port: int) -> list[Address]:
        bound = (request.extensions.get("timeout") or {}).get("connect")
        try:
            async with asyncio.timeout(bound):
                found = await (self._resolve or _system_resolve)(host, port)
        except TimeoutError as failure:
            raise httpx.ConnectTimeout(f"resolving {host} took too long", request=request) \
                from failure
        except OSError as failure:
            raise httpx.ConnectError(f"{host} did not resolve: {failure}", request=request) \
                from failure
        if not found:
            raise httpx.ConnectError(f"{host} resolved to no address", request=request)
        return found

    async def aclose(self) -> None:
        await self._inner.aclose()
