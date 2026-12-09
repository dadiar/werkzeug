import pytest

from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.routing import Map
from werkzeug.routing import Rule
from werkzeug.test import Client
from werkzeug.test import create_environ
from werkzeug.utils import redirect
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response


@pytest.mark.parametrize(
    ("kwargs", "base", "url_root"),
    (
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
            },
            "https://spam/",
            id="for",
        ),
        pytest.param(
            {"x_proto": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PROTO": "https"},
            "https://spam/",
            id="proto",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "eggs"},
            "http://eggs/",
            id="host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host with port",
        ),
        pytest.param(
            {"x_port": 1},
            {
                "SERVER_NAME": "spam",
                "SERVER_PORT": "9000",
                "HTTP_X_FORWARDED_PORT": "8080",
            },
            "http://spam:9000/",
            id="port, no host",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PREFIX": "/eggs"},
            "http://spam/eggs/",
            id="prefix",
        ),
        pytest.param(
            {"x_for": 1, "x_proto": 1, "x_host": 1, "x_port": 1, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam:9000",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
                "HTTP_X_FORWARDED_HOST": "eggs",
                "HTTP_X_FORWARDED_PORT": "443",
                "HTTP_X_FORWARDED_PREFIX": "/ham",
            },
            "https://eggs/ham/",
            id="all",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.3",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.2",
            },
            "http://spam/",
            id="multiple for",
        ),
        pytest.param(
            {"x_for": 0},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.2",
            },
            "http://spam/",
            id="ignore 0",
        ),
        pytest.param(
            {"x_for": 3},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.2",
            },
            "http://spam/",
            id="ignore len < trusted",
        ),
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.1",
            },
            "http://spam/",
            id="ignore untrusted",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": ", 192.168.0.3",
            },
            "http://spam/",
            id="ignore empty",
        ),
        pytest.param(
            {"x_for": 2, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.3",
                "HTTP_X_FORWARDED_PREFIX": "/ham, /eggs",
            },
            "http://spam/eggs/",
            id="prefix < for",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "[2001:db8::a]"},
            "http://[2001:db8::a]/",
            id="ipv6 host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 - port, host with port",
        ),
    ),
)
def test_proxy_fix(monkeypatch, kwargs, base, url_root):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)

    @Request.application
    def app(request):
        # for header
        assert request.remote_addr == "192.168.0.1"
        # proto, host, port, prefix headers
        assert request.url_root == url_root

        urls = url_map.bind_to_request(request)
        parrot_url = urls.build("parrot")
        # build includes prefix
        assert urls.build("parrot") == "/".join((request.script_root, "parrot"))
        # match doesn't include prefix
        assert urls.match("/parrot")[0] == "parrot"

        # With autocorrect_location_header enabled, location header will
        # start with url_root
        return redirect(parrot_url)

    url_map = Map([Rule("/parrot", endpoint="parrot")])
    app = ProxyFix(app, **kwargs)

    base.setdefault("REMOTE_ADDR", "192.168.0.1")
    environ = create_environ(environ_overrides=base)

    # host is always added, remove it if the test doesn't set it
    if "HTTP_HOST" not in base:
        del environ["HTTP_HOST"]

    with pytest.deprecated_call():
        response = Client(app).open(Request(environ))

    assert response.location == f"{url_root}parrot"


@pytest.mark.parametrize(
    ("kwargs", "headers", "expected_url_root", "expected_built"),
    (
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/"},
            "http://spam/",
            "/parrot",
            id="valid prefix root",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/v1..2/app/"},
            "http://spam/v1..2/app/",
            "/v1..2/app/parrot",
            id="valid prefix trailing slash and dots in segment",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "foo"},
            "http://spam/",
            "/parrot",
            id="invalid prefix missing leading slash",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "//evil.com"},
            "http://spam/",
            "/parrot",
            id="invalid prefix protocol-relative",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/\\evil.com"},
            "http://spam/",
            "/parrot",
            id="invalid prefix backslash",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/foo?x=1"},
            "http://spam/",
            "/parrot",
            id="invalid prefix query",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/foo#frag"},
            "http://spam/",
            "/parrot",
            id="invalid prefix fragment",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/foo bar"},
            "http://spam/",
            "/parrot",
            id="invalid prefix whitespace",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/foo/../bar"},
            "http://spam/",
            "/parrot",
            id="invalid prefix dotdot segment",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_X_FORWARDED_PREFIX": "/caf\u00e9"},
            "http://spam/",
            "/parrot",
            id="invalid prefix non-ascii",
        ),
        pytest.param(
            {"x_proto": 1},
            {"HTTP_X_FORWARDED_PROTO": "https://evil.com/?"},
            "http://spam/",
            "/parrot",
            id="invalid proto",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_X_FORWARDED_HOST": "evil.com/path"},
            "http://spam/",
            "/parrot",
            id="invalid host",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_X_FORWARDED_HOST": "evil.com:70000"},
            "http://spam/",
            "/parrot",
            id="invalid host port range",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_X_FORWARDED_PORT": "8080/evil"},
            "http://spam/",
            "/parrot",
            id="invalid port non-numeric",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_X_FORWARDED_PORT": "65536"},
            "http://spam/",
            "/parrot",
            id="invalid port out of range",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_X_FORWARDED_PORT": "0"},
            "http://spam/",
            "/parrot",
            id="invalid port zero",
        ),
    ),
)
def test_header_validation(kwargs, headers, expected_url_root, expected_built):
    url_map = Map([Rule("/parrot", endpoint="parrot")])

    @Request.application
    def app(request):
        assert request.url_root == expected_url_root
        urls = url_map.bind_to_request(request)
        built = urls.build("parrot")
        assert built == expected_built
        return redirect(built)

    wrapped = ProxyFix(app, **kwargs)
    environ = create_environ(
        environ_overrides={
            "REMOTE_ADDR": "192.168.0.1",
            "HTTP_HOST": "spam",
            **headers,
        }
    )
    response = Client(wrapped).open(Request(environ))
    assert response.location == expected_built
