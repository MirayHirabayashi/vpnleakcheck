# vpnleakcheck

[![CI](https://github.com/MirayHirabayashi/vpnleakcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/MirayHirabayashi/vpnleakcheck/actions/workflows/ci.yml)

**Is your VPN actually protecting you? Find out in one command.**

`vpnleakcheck` is a command-line tool for people who use a VPN on hotel, airport, and café Wi-Fi. It looks at your connection the way the rest of the internet sees it and tells you, in plain English, whether your VPN is doing its job or whether your real IP address, IPv6 traffic, or DNS lookups are slipping past it.

No browser tabs, no leak-test websites, no account. Just run it and get an answer.

> 🚧 **Work in progress.** This project is being built in public. Follow along as it comes together.

## Your own provider rules

If your ISP or VPN provider is classed `unknown`, name it in `~/.config/vpnleakcheck/known_providers.json`. Find its AS number in the `asn` field of `vpnleakcheck --json`.

```json
{
  "asns": [{"asn": 64500, "class": "isp/residential", "name": "Example Home ISP"}],
  "keywords": {"vpn/hosting": ["examplevpn"]}
}
```

The classes are `vpn/hosting`, `isp/residential`, `mobile` and `public-dns` (`public-dns` works with `asns` only). Your AS numbers override the built-in ones, and your keywords are added to the built-in ones. If the file has a mistake, the whole file is ignored and you get a warning.

## Your own services

To change which services are asked, create `~/.config/vpnleakcheck/endpoints.json`. Every key is optional.

```json
{
  "ipv4": [
    {"name": "one", "url": "https://ip4.example.com"},
    {"name": "two", "url": "https://ip4.example.net"}
  ],
  "ipv6": [
    {"name": "one", "url": "https://ip6.example.com"},
    {"name": "two", "url": "https://ip6.example.net"}
  ],
  "captive_portal": {"name": "probe", "url": "http://probe.example.org/generate_204"},
  "dns_whoami_name": "whoami.example.org"
}
```

A key you give replaces the built-in value. If the file has a mistake, the whole file is ignored and you get a warning.

- `ipv4` and `ipv6` need at least two services on different hosts, with `https` URLs. Each must answer with your address as plain text.
- An `ipv6` host must have only an IPv6 (AAAA) address. **Test your URLs:** if none of them can be reached, the result is "no IPv6 route", which counts as safe, so a typo in all of them can hide an IPv6 leak.
- `captive_portal` must use `http` and answer with an empty 204.
- `dns_whoami_name` must be a name that answers with the address of the resolver asking.

The IP ownership service (RIPEstat) can't be changed.

## Baseline

A baseline is a saved fingerprint of your own network. At home, **with your VPN off**:

```sh
vpnleakcheck baseline                  # check, confirm, save as "home"
vpnleakcheck baseline --name phone-hotspot
vpnleakcheck baseline --show
vpnleakcheck baseline --clear          # deletes "home"
```

It refuses to save while a VPN seems to be on (`--force` overrides). It is stored in `~/.config/vpnleakcheck/baselines.json`, readable only by you: your public IPv4 address, the first half of your IPv6 address, your provider and your DNS resolver. Every normal run then compares against it: a match with your own network is reported as a leak, and a clean run reads `PROTECTED (verified)`. `--json` lists what matched under `matches`.

Every run is also saved to a local history, so you can look back at which networks leaked:

```bash
vpnleakcheck --label "hotel lobby"   # name the place for later
vpnleakcheck history            # newest first
vpnleakcheck history --last 5
vpnleakcheck history --export csv > history.csv   # or json
vpnleakcheck history --clear    # deletes every run
```

It is stored in `~/.local/share/vpnleakcheck/history.db`, readable only by you. Each run records the Wi-Fi name where the system allows it. Recent macOS versions hide it, so use `--label` there. An export holds real IP addresses, so take care where you share it.

To test your VPN's kill switch, connect the VPN, then run:

```bash
vpnleakcheck killswitch
```

It asks you to disconnect, checks for 10 seconds whether anything still gets out (PASS, FAIL or INCONCLUSIVE; exit code 0, 1 or 2), then asks you to reconnect. It never changes your VPN itself. Many VPN apps turn the kill switch off when you disconnect yourself, so a FAIL doesn't show what happens after an unexpected drop.

To keep an eye on a network while you work:

```bash
vpnleakcheck watch                 # checks every 30 seconds
vpnleakcheck watch --interval 60   # at least 10
```

It prints a line and rings the terminal bell when the verdict or what's leaking changes; a single UNCERTAIN round is ignored. History gets the first result and each change. Press Ctrl-C to stop.

## Development

You need [uv](https://docs.astral.sh/uv/) and Python 3.11 or newer.

```sh
git clone https://github.com/MirayHirabayashi/vpnleakcheck
cd vpnleakcheck
uv sync                      # create .venv and install everything
uv run vpnleakcheck --help   # run the CLI
uv run pytest                # run the tests
uv run ruff check --fix . && uv run ruff format .   # lint and format
```

Every push and pull request runs the linter and the tests on Python 3.11 and 3.13 with GitHub Actions.
