"""Offline pilot gate and endpoint checks; no connections or credentials required."""
from probe import measure_round, run, summarize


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
    targets = [dict(m["targets"][0], name=name, url="https://ai.example/" + name)
               for name in ("first", "second")]
    multi = dict(m, targets=targets)

    def partial(port, auth, url, method):
        if url == targets[0]["url"]:
            raise RuntimeError("curl-7")
        return fake(port, auth, url, method)

    passed_second = measure_round(multi, multi["pairs"][0], partial)
    echo = b"192.0.2.2"
    ports.clear()
    wrong_exit = measure_round(multi, multi["pairs"][0], partial)
    assert ports == [50001]
    echo = b"192.0.2.1"
    passed_both = measure_round(multi, multi["pairs"][0], fake)
    result = summarize([passed_second, wrong_exit, passed_both], targets)
    assert (result["ok"], result["echo_ok"], result["tries"]) == (1, 2, 3)
    first, second = (result["services"][name] for name in ("first", "second"))
    assert first == dict(ok=1, tries=2, skipped=1, median_ms=12, failures=["curl-7"])
    assert second == dict(ok=2, tries=2, skipped=1, median_ms=12, failures=[])
    partial_only = summarize([passed_second], targets)["services"]["first"]
    assert partial_only["tries"] == 1 and partial_only["median_ms"] is None
    for code in (403, 405):
        m2 = dict(m, targets=[dict(name="AI", url="https://ai.example/models", method="GET",
                                   status=code, marker="denied")])
        assert run(m2, False, 1, lambda p, a, u, meth, c=code: (200, 1, b"", b"192.0.2.1") if u == m["echo"] else (c, 10, b"", b"denied")) == 0
    try:
        run(dict(m, targets=[dict(name="AI", url="https://ai.example/models", method="GET",
                                  status=500, marker="err")]), False, 1, fake)
    except ValueError:
        pass
    else:
        raise AssertionError("unexpected status should fail validation")


if __name__ == "__main__":
    check()
    print("offline checks passed")
