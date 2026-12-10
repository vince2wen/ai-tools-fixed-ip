"""Offline regression check for inventorying a profile that already has fixed exits."""
from inventory import inventory


def test_chained_exit_is_not_an_upstream():
    profile = {"proxies": [
        {"name": "🇭🇰 HK-03"},
        {"name": "🇯🇵 JP-01", "dialer-proxy": "🇭🇰 HK-03"},
    ]}
    lines = ["192.0.2.1:1080:user:example"] * 2
    assert inventory(profile, lines, lambda _: {"country": {"iso_code": "JP"}}) == [
        ("HK", 0, 1), ("JP", 1, 0),
    ]


if __name__ == "__main__":
    test_chained_exit_is_not_an_upstream()
    print("offline inventory check passed")
