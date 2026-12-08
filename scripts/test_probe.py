"""Offline pilot gate and endpoint checks; no connections or credentials required."""
from probe import run


def check():
    m = dict(echo="https://echo.example/ip", local_auth="test:local",
             targets=[dict(name="AI", url="https://ai.example/models", method="GET",
                           status=401, marker="auth_required")],
             pairs=[dict(name="front%d" % i, port=50000+i, expected="192.0.2.1") for i in (1, 2)])
    ports = []
    def fake(port, auth, url, method):
        ports.append(port)
        if url == m["echo"]:
            return 200, 1, b"", echo
        return 401, 12, b"", reply
    echo, reply = b"192.0.2.2", b"auth_required"
    assert run(m, True, 1, fake) == 1 and ports == [50001]
    echo, reply = b"192.0.2.1", b"unrelated page"
    ports.clear()
    assert run(m, True, 1, fake) == 1 and ports == [50001, 50001]
    reply = b"auth_required"
    ports.clear()
    assert run(m, False, 1, fake) == 0 and 50002 not in ports
    assert run(m, True, 2, fake) == 0 and ports.count(50002) == 4


if __name__ == "__main__":
    check()
    print("offline checks passed")
