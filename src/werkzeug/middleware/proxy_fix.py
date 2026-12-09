"""
X-Forwarded-For Proxy Fix
=========================

This module provides a middleware that adjusts the WSGI environ based on
``X-Forwarded-`` headers that proxies in front of an application may
set.

It is recommended that the WSGI application and server sit behind a real HTTP
server for efficiency and security, and there may be other proxies in front of
that depending on the services you use to host the server. In this case, WSGI
may see the request as coming from that server rather than the real client.
Proxies set various headers to track where the request actually came from.

This middleware should only be used if the application is actually
behind such a proxy, and should be configured with the number of proxies
that are chained in front of it. Not all proxies set all the headers.
Since incoming headers can be faked, you must set how many proxies are
setting each header so the middleware knows what to trust.

If a header has invalid syntax, it is ignored. That is, it will be as if
``ProxyFix`` wasn't set for that header, so you'll see the original incorrect
but trusted value from the closest proxy.

.. autoclass:: ProxyFix

:copyright: 2007 Pallets
:license: BSD-3-Clause
"""

from __future__ import annotations

import re
import typing as t
import wsgiref.types as wt

from ..http import parse_list_header
from ..sansio.utils import _host_re

# RFC 3986 scheme syntax.
_scheme_re = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*", re.A)
_port_re = re.compile(r"[1-9][0-9]{0,4}", re.A)
# PEP 3333 SCRIPT_NAME starts with "/". Reject leading "//", "\", "?", "#",
# whitespace, and control characters to avoid protocol-relative redirects or
# query/fragment injection in built URLs.
_prefix_re = re.compile(r"/(?:(?![/\\])[^\x00-\x20\x7f?#\\]+)?", re.A)


def _is_valid_scheme(value: str) -> bool:
    return _scheme_re.fullmatch(value) is not None


def _is_valid_host(value: str) -> bool:
    if (m := _host_re.fullmatch(value)) is None:
        return False

    port = m.group("port")
    return port is None or 1 <= int(port) <= 65535


def _is_valid_port(value: str) -> bool:
    return _port_re.fullmatch(value) is not None and 1 <= int(value) <= 65535


def _is_valid_prefix(value: str) -> bool:
    return (
        value.isascii()
        and _prefix_re.fullmatch(value) is not None
        and not any(seg in {".", ".."} for seg in value.split("/"))
    )


class ProxyFix:
    """Adjust the WSGI environ based on ``X-Forwarded-`` headers that proxies in
    front of the application may set.

    -   ``X-Forwarded-For`` sets ``REMOTE_ADDR``.
    -   ``X-Forwarded-Proto`` sets ``wsgi.url_scheme``.
    -   ``X-Forwarded-Host`` sets ``HTTP_HOST``, ``SERVER_NAME``, and
        ``SERVER_PORT``.
    -   ``X-Forwarded-Port`` sets ``HTTP_HOST`` and ``SERVER_PORT``.
    -   ``X-Forwarded-Prefix`` sets ``SCRIPT_NAME``.

    You must tell the middleware how many proxies set each header so it
    knows what values to trust. It is a security issue to trust values
    that came from the client rather than a proxy.

    The original values of the headers are stored in the WSGI
    environ as ``werkzeug.proxy_fix.orig``, a dict.

    :param app: The WSGI application to wrap.
    :param x_for: Number of values to trust for ``X-Forwarded-For``.
    :param x_proto: Number of values to trust for ``X-Forwarded-Proto``.
    :param x_host: Number of values to trust for ``X-Forwarded-Host``.
    :param x_port: Number of values to trust for ``X-Forwarded-Port``.
    :param x_prefix: Number of values to trust for
        ``X-Forwarded-Prefix``.

    .. code-block:: python

        from werkzeug.middleware.proxy_fix import ProxyFix
        # App is behind one proxy that sets the -For and -Host headers.
        app = ProxyFix(app, x_for=1, x_host=1)

    .. versionchanged:: 3.2
        ``SERVER_NAME`` and ``SERVER_PORT`` are not modified.

    .. versionchanged:: 3.2
        The forwarded scheme, host, port, and prefix are validated. An invalid
        value is ignored, as documented for all headers, instead of setting an
        invalid WSGI value.

    .. versionchanged:: 1.0
        The ``num_proxies`` argument and attribute; the ``get_remote_addr`` method; and
        the environ keys ``orig_remote_addr``, ``orig_wsgi_url_scheme``, and
        ``orig_http_host`` were removed.

    .. versionchanged:: 0.15
        All headers support multiple values. Each header is configured with a separate
        number of trusted proxies.

        Original WSGI environ values are stored in the ``werkzeug.proxy_fix.orig`` dict.

        Support ``X-Forwarded-Port`` and ``X-Forwarded-Prefix``.

        ``X-Forwarded-Host`` and ``X-Forwarded-Port`` modify
        ``SERVER_NAME`` and ``SERVER_PORT``.
    """

    def __init__(
        self,
        app: wt.WSGIApplication,
        x_for: int = 1,
        x_proto: int = 1,
        x_host: int = 0,
        x_port: int = 0,
        x_prefix: int = 0,
    ) -> None:
        self.app = app
        self.x_for = x_for
        self.x_proto = x_proto
        self.x_host = x_host
        self.x_port = x_port
        self.x_prefix = x_prefix

    def _get_real_value(self, trusted: int, value: str | None) -> str | None:
        """Get the real value from a list header based on the configured
        number of trusted proxies.

        :param trusted: Number of values to trust in the header.
        :param value: Comma separated list header value to parse.
        :return: The real value, or ``None`` if there are fewer values
            than the number of trusted proxies.

        .. versionchanged:: 1.0
            Renamed from ``_get_trusted_comma``.

        .. versionadded:: 0.15
        """
        if not (trusted and value):
            return None
        values = parse_list_header(value)
        if len(values) >= trusted:
            return values[-trusted]
        return None

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> t.Iterable[bytes]:
        """Modify the WSGI environ based on the various ``Forwarded``
        headers before calling the wrapped application. Store the
        original environ values in ``werkzeug.proxy_fix.orig_{key}``.
        """
        environ_get = environ.get
        environ.update(
            {
                "werkzeug.proxy_fix.orig": {
                    "REMOTE_ADDR": environ_get("REMOTE_ADDR"),
                    "wsgi.url_scheme": environ_get("wsgi.url_scheme"),
                    "HTTP_HOST": environ_get("HTTP_HOST"),
                    "SCRIPT_NAME": environ_get("SCRIPT_NAME"),
                }
            }
        )

        if x_for := self._get_real_value(
            self.x_for, environ_get("HTTP_X_FORWARDED_FOR")
        ):
            environ["REMOTE_ADDR"] = x_for

        if (
            x_proto := self._get_real_value(
                self.x_proto, environ_get("HTTP_X_FORWARDED_PROTO")
            )
        ) and _is_valid_scheme(x_proto):
            environ["wsgi.url_scheme"] = x_proto

        if (
            x_host := self._get_real_value(
                self.x_host, environ_get("HTTP_X_FORWARDED_HOST")
            )
        ) and _is_valid_host(x_host):
            environ["HTTP_HOST"] = x_host

        if (
            x_port := self._get_real_value(
                self.x_port, environ_get("HTTP_X_FORWARDED_PORT")
            )
        ) and _is_valid_port(x_port):
            if host := environ_get("HTTP_HOST"):
                # "]" to check for IPv6 address without port
                if ":" in host and not host.endswith("]"):
                    host = host.rpartition(":")[0]

                environ["HTTP_HOST"] = f"{host}:{x_port}"

        if (
            x_prefix := self._get_real_value(
                self.x_prefix, environ_get("HTTP_X_FORWARDED_PREFIX")
            )
        ) and _is_valid_prefix(x_prefix):
            environ["SCRIPT_NAME"] = x_prefix

        return self.app(environ, start_response)
