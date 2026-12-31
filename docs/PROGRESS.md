# Progress

Updated at the end of every step. A new session starts by reading this file.

Concepts worth writing about are in [PORTFOLIO_NOTES.md](PORTFOLIO_NOTES.md).

**Current milestone:** M7 Kill switch, watch, release
**Current step:** M7.3 (M5.4 still open: manual scenarios 4 and 5)

## Milestones

Each milestone is split into small steps. One step = one small change I can read, run, and understand before moving on.

### M1 Skeleton
- [x] M1.1 `pyproject.toml` with uv: project metadata, Python 3.11+, src layout, `vpnleakcheck` entry point
- [x] M1.2 Minimal Typer app in `cli.py` with `--version` and `--help`
- [x] M1.3 ruff config + first pytest test (`--version` prints the version)
- [x] M1.4 README "Development" section + GitHub Actions CI (ruff and pytest on Python 3.11 and 3.13). `.gitignore`, README stub and LICENSE already existed

### M2 IP checks
- [x] M2.1 Shared result object (name, status, value, owner, classification, reason)
- [x] M2.2 Endpoint config file; pick and verify two free, no-key IPv4 services
- [x] M2.3 IPv4 lookup from two services + disagreement warning, with respx tests
- [x] M2.4 IPv6-only lookup; timeout = "no IPv6 route"; ignore `fe80::`
- [x] M2.5 Captive-portal detection (dedicated plain-HTTP probe, not the IP services' bodies)

### M3 Ownership
- [x] M3.1 Pick and verify an ownership API (ASN, org, country)
- [x] M3.2 Ownership lookup with mocked tests
- [x] M3.3 `data/known_providers.json` + keyword classification rules

### M4 DNS and interfaces
- [x] M4.1 `whoami.akamai.net` resolver lookup with dnspython
- [x] M4.2 Configured resolvers (`scutil --dns` on macOS, `/etc/resolv.conf` / resolvectl on Linux)
- [x] M4.3 VPN interface detection with psutil (watch for macOS system `utun` interfaces)

### M5 Verdict and report (Level 1 done)
- [x] M5.1 `verdict.py` + table-driven tests for every verdict row
- [x] M5.2 Rich report (`report.py`, rendering only)
- [x] M5.2b Run every check together (`run_checks()`: checks in parallel, owners + classes on ipv4/ipv6/dns, `decide()`) and wire the default CLI run to the report
- [x] M5.2c Security hardening: overall run deadline (a pending check becomes `unavailable`), capped portal-probe body, one sanitiser for untrusted text in the report (drop control characters, cap length), httpx `trust_env=False`, absolute `/usr/sbin/scutil`
- [x] M5.3 `--json` output and exit codes
- [ ] M5.4 Manual test on real networks (results in [MANUAL_TESTS.md](MANUAL_TESTS.md))
- [x] M5.4a Fix: a deadline per RIPEstat request, so a slow country call keeps the ASN
- [x] M5.4b Fix: IP services that answer from the same /24 (IPv6 /64) agree
- [x] M5.4c Fix: a public resolver in the VPN's network is safe when no configured resolver is on the LAN
- [x] M5.4d Fix: DNS check falls back to AAAA when the resolver has no A record
- [x] M5.4e Fix: each report note goes on its own line, so narrow terminals keep it
- [x] M5.5a User `known_providers.json` in `~/.config/vpnleakcheck/`, merged over the built-in rules; a broken file gives a warning, never a crash
- [x] M5.5b User endpoint overrides in the same folder: IPv4 and IPv6 service lists (`https` only), portal probe URL, DNS who's-asking name

### M6 Baseline and history
- [x] M6.1a `baseline.py`: `Baseline` shape, save / load / clear by name. Security: dirs `0700`, files `0600`, atomic write (temp file + `os.replace`), IPv6 cut to /64 in one tested function, `json` only + validation, a broken file warns instead of crashing
- [x] M6.1b `baseline` command: collect the fingerprint, confirm, refuse when a VPN is on (`--force`), `--name`, `--show`, `--clear`
- [x] M6.2a `compare()` in `baseline.py` + verdict rules for matches, with table tests
- [x] M6.2b Wire the comparison into the run, report and `--json`
- [x] M6.3a `history.py`: SQLite storage (add a run, read newest first). Parameterised SQL only, folder `0700`, DB file `0600`, IPv6 cut to /64
- [x] M6.3b Record every run + `history` command with `--last` (M5.2c sanitiser on display; a failed write warns, never crashes)
- [x] M6.3c `--export csv|json` with CSV-injection escaping (prefix `'` to cells starting with `= + - @`, tab, CR); `--clear` deletes rows, runs `VACUUM`
- [x] M6.3d Network name: SSID where the OS allows it, else "unknown network"; optional `--label`

### M7 Kill switch, watch, release (Level 2 done)
- [x] M7.1a `killswitch.py`: decide PASS / FAIL / INCONCLUSIVE from what was polled, with tests
- [x] M7.1b `killswitch` command: record the VPN's address, prompt, poll IPv4 and IPv6 once a second for 10 s, confirm the reconnect. Exit 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 3 error. Refuses if no VPN seems to be on; not saved to history
- [x] M7.2a `watch.py`: owner cache and "is this news?" logic; `run()` takes an owner lookup
- [x] M7.2b `watch --interval` command: the loop, timestamped lines with a terminal bell, history on the first result and each change. Interval at least 10 s; Ctrl-C exits 0
- [ ] M7.3 README with demo GIF
- [ ] M7.4 Publish to PyPI

## Decisions

Record each choice and why, one line each, so later sessions don't reopen them.

### M1 Skeleton and tooling

- **Name:** Name everything `vpnleakcheck`: PyPI distribution, import package (`src/vpnleakcheck/`), and CLI command. `leakcheck` is already taken on PyPI (checked 2026-11-10), and one name everywhere matches the GitHub repo and README.
- **Build backend:** `uv_build` (pinned `>=0.11.21,<0.12`). Zero config for the src layout and one fewer tool to learn; bump the range when uv moves to 0.12.
- **Adding dependencies:** Add each dependency in the step that first uses it (`uv add`), not all up front, so every library's purpose is clear when it arrives.
- **Version:** Version lives only in `pyproject.toml` (`0.1.0`); code reads it with `importlib.metadata` instead of a second hard-coded copy.
- **Entry point:** Entry point is `vpnleakcheck.cli:app`, where `app` is the `typer.Typer()` object (it is callable).
- **Default run:** The default run lives in an `@app.callback(invoke_without_command=True)` function, not an `@app.command()`, so bare `vpnleakcheck` runs the checks and subcommands (`baseline`, `history`, ...) can be added later without restructuring.
- **--version flag:** `--version` is an eager option with a callback, so it prints and exits before any other argument is parsed.
- **Shell completion:** Shell completion options are hidden (`add_completion=False`) to keep `--help` short; revisit at M7 if wanted.
- **Python version:** Development Python is 3.13 (`.python-version`); `requires-python` stays `>=3.11`. `uv.lock` is committed.
- **Dev dependencies:** ruff and pytest are dev dependencies in `[dependency-groups] dev` (`uv add --dev`), so users who install the tool never get them. Their config lives in `pyproject.toml`, no extra config files.
- **ruff rules:** `E`, `W`, `F`, `I`, `UP`, `B`, `SIM`; line length 88 (the default). Wider than ruff's default `E`/`F` but still low-noise; add more only when a rule would have caught a real problem.
- **CLI tests:** CLI tests call the app in-process with Typer's `CliRunner` (no subprocess). The version test compares against `importlib.metadata`, not a hard-coded `0.1.0`, so a version bump doesn't break it.
- **Plain text in tests:** The test `CliRunner` sets `TERM=dumb` so Rich prints plain text. Typer forces coloured output when `GITHUB_ACTIONS` is set, and the ANSI codes split `--version` in two, which broke the `--help` test on CI only. `NO_COLOR` doesn't help (it keeps bold).
- **M1.4 scope:** M1.4 repurposed: `.gitignore`, README and LICENSE already existed, so the step became a README "Development" section plus CI. GitHub Actions is free for public repos.
- **CI workflow:** CI (`.github/workflows/ci.yml`) runs on pushes to `main` and on pull requests, on `ubuntu-latest`, with a matrix of Python 3.11 (oldest supported) and 3.13 (development). Steps: `uv sync --locked`, `ruff check`, `ruff format --check`, `pytest`. CI never uses `--fix`.
- **Pinned actions:** Actions are pinned to full commit SHAs (with the version in a comment), as the uv docs do, so a moved tag can't change what runs. Update the SHA and the comment together.
- **CI platforms:** CI runs on Linux and macOS (`ubuntu-latest` + `macos-latest`, added in M4.2 when `scutil --dns` arrived), each with Python 3.11 and 3.13.

### M2 IP checks

- **Result object:** The shared result object is `CheckResult` in `src/vpnleakcheck/result.py`: a frozen dataclass (standard library, immutable once a check returns it, `dataclasses.asdict()` feeds `--json`). Only `name` and `status` are required; `value`, `owner` and `classification` default to `None` and `reason` to `""`.
- **Status and classification:** `Status` (`ok`, `leak`, `unavailable`) and `Classification` (`vpn/hosting`, `isp/residential`, `mobile`, `unknown`) are `StrEnum`s: a typo fails at once, and members are real strings so they serialise to JSON unchanged. Add a `warning` status in M2.3 only if "services disagree" needs it.
- **No classification:** `classification=None` means "doesn't apply to this check" (e.g. interfaces); `Classification.UNKNOWN` means "looked up, but fits no class".
- **Owner type:** `owner` is a frozen `Owner` dataclass (`org`, `asn`, `country`), not a string, so the M6 baseline can compare ASNs without parsing. `asn` is an `int` (64496, not "AS64496"); `country` is a two-letter code.
- **Endpoint file:** All external endpoints live in `src/vpnleakcheck/endpoints.py`: a Python module with a frozen `Endpoint` dataclass (`name`, `url`) and an `IPV4_ENDPOINTS` tuple. No parsing code, a typo fails at import, and comments record where and when each service was verified. Checks import from it and never hard-code a URL.
- **IPv4 services:** ipify (`https://api.ipify.org`) and ident.me (`https://4.ident.me`), verified 2026-11-15. Both are free, need no key, and state in writing that any use is allowed (ident.me asks for an email above 500 requests/s). Both hostnames have no AAAA record, so the request can only leave over IPv4, and both have IPv6-only siblings (`api6.ipify.org`, `6.ident.me`) for M2.4.
- **Rejected IP services:** Rejected icanhazip as the second service: it and ipify both sit behind Cloudflare (AS13335), so they aren't independent. ident.me is on Hetzner. Rejected `checkip.amazonaws.com`: no published terms and no IPv6-only sibling. Either can be a fallback if ident.me (run by one person) proves unreliable.
- **Response format:** Responses are bare `text/plain` addresses, but some services add a trailing newline, so M2.3 must strip the body before parsing.
- **Concurrency:** async httpx (`httpx.AsyncClient` + `asyncio.gather`), chosen in M2.3 over threads or sequential calls. Every request in a run happens at once, so the run takes as long as the slowest request (about 5 s at worst), not the sum, which keeps the 10-second goal. The CLI will wrap the checks in `asyncio.run()`. Tests call `asyncio.run()` too, so no pytest-asyncio dependency.
- **Shared HTTP client:** Checks take an `httpx.AsyncClient` from the caller instead of creating their own, so one client (one timeout, one connection pool) is shared by every check in a run.
- **Warning status:** Added `Status.WARNING` (M2.3): the check ran but its sources conflict. Used when IPv4 services disagree, so the verdict can see "signals conflict" from the status alone without parsing `reason`.
- **IPv4 result:** IPv4 check returns one `CheckResult` named `ipv4` (matches the spec JSON). Majority wins. On a tie, the service listed first in `endpoints.py` wins (`Counter.most_common` keeps first-seen order). One service answering is still `ok`, and the reason names the silent one. None answering is `unavailable`.
- **Non-IPv4 body:** A non-IPv4 body (login page, empty, an IPv6 address) counts as "no answer" from that service for now. M2.5 will turn it into a captive-portal signal.
- **HTTP libraries:** httpx is a runtime dependency (added in M2.3), respx a dev dependency.
- **IPv6 services (M2.4):** `api6.ipify.org` and `6.ident.me`, verified 2026-11-17 as AAAA-only (no A record), so the request can only leave over IPv6. Same operators and terms as the IPv4 pair. Both are asked at once: for IPv6 a failure reads as "safe", so one service's outage must not be able to fake "no IPv6 route".
- **IPv6 no route:** IPv6 "no route" means connection-level failure only (`httpx.ConnectError`, `httpx.ConnectTimeout`) from every service: `ok`, `value=None`. If any service was reached over IPv6 but gave no usable address (4xx/5xx, read timeout, non-IPv6 body), a route exists, so the check is `unavailable`, not safe. Known gap: httpx reports a failed TLS handshake as `ConnectError`, so it counts as no route.
- **Valid IPv6 answer:** An IPv6 answer counts only if `ipaddress` says `is_global`: link-local `fe80::`, unique-local `fc00::/7`, loopback and documentation `2001:db8::` are rejected as bad answers. Test fixtures therefore use a made-up global address, not `2001:db8::`.
- **Found IPv6 address:** A found IPv6 address is `ok` with the address as `value`, like IPv4. Whether it leaks depends on its owner (VPN-tunnelled IPv6 exists), so M3 ownership and M5 verdict decide, not the check.
- **Shared comparison:** IPv4 and IPv6 share one `_compare` helper (majority wins, `warning` on disagreement), so both behave the same. IPv6 tests live in their own file, `tests/test_public_ipv6.py`. Endpoint rule tests now run over every endpoint list, and no host may appear in two lists.
- **Captive portals (M2.5):** a dedicated probe, not the IP services. Behind a portal our HTTPS IP services fail with TLS errors or timeouts instead of returning a login page, so "non-IP body" almost never fires. Rejected: reading IP-service bodies only (misses the common case) and treating TLS errors as a portal (corporate HTTPS inspection and antivirus break TLS too).
- **Probe:** Firefox's `http://firefox-portal-detection.com/generate_204` (Mozilla Corporation, Fastly, A + AAAA), verified 2026-11-19 against the Firefox source docs. Chosen over Apple's and Google's probes because Mozilla documents it openly; no published terms for other clients, accepted since every Firefox install calls it. The older `detectportal.firefox.com/success.txt` still answers but is no longer the documented default.
- **Plain-HTTP probe:** The probe is the only plain-HTTP endpoint, on purpose: a portal can only show itself by rewriting a request it can read. The HTTPS endpoint test excludes it, and a separate test pins it to `http`.
- **Portal rules:** Portal rules copy Firefox's: empty 200/204 = `ok`; 3xx, 511 or any other 2xx = portal; connection errors and other 4xx/5xx = `unavailable` (not proof of a portal). Redirects are never followed (`follow_redirects=False` on the request), and the `Location` header becomes `value`, so the report can show the login page.
- **Portal status:** A portal is `Status.WARNING` (widened to "the check ran and found something the user must act on that isn't a leak"), not `LEAK` and not a new status. Lives in its own module `checks/captive_portal.py` as a `CheckResult` named `captive_portal`.
- **IPv6 behind a portal:** Behind a portal, the IPv6 check's TLS-as-no-route gap (M2.4) can fake "no IPv6 route". M5.1 verdict must not call IPv6 safe while `captive_portal` is `warning`; the IP checks themselves are unchanged.
- **Endpoint override:** ship built-in defaults only for now. An optional override file in `~/.config/vpnleakcheck/` gets added in a later step, once the checks that read the endpoints exist. Until then the spec's "make the endpoints configurable" is not met.

### M3 Ownership

- **Ownership API (M3.1):** RIPEstat (RIPE NCC, non-profit), verified 2026-11-19. Free, no key, no paid tier, IPv4 + IPv6, global coverage, no request cap (register above ~1000/day, max 8 parallel per IP). Two calls per IP, run in parallel: `prefix-overview` (ASN + holder) and `maxmind-geo-lite` (country where the IP is used). Both send `sourceapp=vpnleakcheck` (`RIPESTAT_SOURCEAPP`); the check adds `resource` and `sourceapp` as params, URLs carry no query.
- **RIPEstat terms:** RIPEstat terms Art. 3.3: commercial use (paid services/products) needs written permission from stat@ripe.net, and the data may not be redistributed. Fine for a free tool doing live lookups of the user's own IP; revisit before selling anything built on it.
- **Rejected for ownership:** ip-api.com (free tier is plain HTTP only, so the untrusted network could read or rewrite the answer; non-commercial only), Team Cymru DNS (query goes through the suspect resolver, portals hijack DNS, country is registry data not location), ipinfo without a token (legacy API "may be discontinued"), ipapi.co (rate-limited on first call), iptoasn.com (no response). ipwho.is (1000/day, no SLA, one call, commercial OK) is the fallback if RIPEstat proves unreliable.
- **RIPEstat response shapes:** RIPEstat response shapes M3.2 must handle (fixtures `tests/fixtures/ripestat_*.json`): `data.asns` is a list (can be empty with `announced: false`, or hold several ASNs); `holder` reads `"SHORTNAME - Full Name"`; an unknown country is an empty `located_resources`, not an error; a 200 still needs `status == "ok"` checked.
- **Ownership host:** Ownership endpoints share one host (`stat.ripe.net`) on purpose, so they're outside the "different hosts" test; a separate test keeps that host apart from every IP service and the portal probe.
- **Ownership helper:** Ownership (M3.2) is a helper, not a check: `lookup_owner(client, ip) -> Owner | None` in `checks/ownership.py`. The spec JSON has no separate ownership entry, so a later step puts the `Owner` on the ipv4/ipv6/dns results (`dataclasses.replace`). Rejected: a separate `CheckResult` per owner (duplicates the IP, doesn't match the spec JSON).
- **Holder name:** `Owner.org` stores RIPEstat's holder raw. Its format differs by registry (`"CLOUDFLARENET - Cloudflare, Inc."` from ARIN, `"HETZNER-AS Hetzner Online GmbH"` and `"M247 M247 Europe SRL"` from RIPE), so no cleaning heuristic is safe; M3.3 keywords can match the handle too, and M5.2 may tidy it for display only.
- **Partial answers:** Partial answers are kept (only the ASN call worked → `country=None`, and the reverse); `None` only when nothing was learned. Several ASNs → first listed wins. Any HTTP error, non-JSON body, RIPEstat `status` other than `"ok"`, or unexpected shape drops that half of the answer.
- **Unknown country:** Unknown country arrives three ways: empty `located_resources`, a missing key, or `"country": "?"` (real, for anycast addresses like 1.1.1.1). Only `^[A-Z]{2}$` is accepted.
- **Private addresses:** `lookup_owner` never sends a non-global address (private, CGNAT `100.64/10`, loopback, link-local, unique-local, documentation): it means nothing on the internet and would leak local network details. Tests therefore use 8.8.8.8 / `2001:4860:4860::8888`, not the documentation ranges.
- **No endpoints argument:** `lookup_owner` takes no `endpoints` argument (unlike the IP checks): the parsing is RIPEstat-specific, so swapping the URL for another service couldn't work anyway.
- **Classification (M3.3):** `classify(owner, providers=None) -> Classification` in `checks/ownership.py` (where the spec puts it). Exact ASN match first, then whole-word, case-insensitive keywords in the holder name, else `unknown`. The caller only classifies when `lookup_owner` returned an `Owner`; no owner keeps `classification=None`.
- **Keyword precedence:** Keyword precedence is mobile > isp/residential > vpn/hosting, the cautious order: calling an ISP "hosting" hides a leak, calling a VPN server an ISP is only a false alarm. It lives in code (`KEYWORD_PRECEDENCE`), not in the JSON, because it's a safety rule.
- **Public DNS class:** New `Classification.PUBLIC_DNS` (`"public-dns"`) for Cloudflare 13335, Google 15169, Quad9 19281, Cisco OpenDNS 36692. Assigned by exact ASN only (no keywords), so a DNS leak to 8.8.8.8 doesn't read as the VPN's resolver. `classify` only labels; M5.1 decides what it means per check.
- **Known providers file:** `src/vpnleakcheck/data/known_providers.json`: an `asns` list (`asn`, `class`, `name` = RIPEstat holder) plus `keywords` per class, with `about` and `verified` keys in place of comments (JSON has none). 26 ASNs seeded, each verified via RIPEstat `as-overview` on 2026-11-19: hosting/VPN networks (M247, Datacamp, Hetzner, OVH, DigitalOcean, LeaseWeb, Vultr, Linode, AWS ×2, Google Cloud, Microsoft, Mullvad's 31173 Services, NordVPN's PacketHub ×2, Proton ×2), 4 public DNS, 4 US mobile, Comcast.
- **Why an ASN list:** The ASN list catches what keywords can't: Verizon's mobile ASNs are registered as "CELLCO - Verizon Business", AT&T Mobility as "AT&T Enterprises" (hence the `mobility` keyword, matched in the handle).
- **Loading the data file:** Read with `importlib.resources.files("vpnleakcheck")`, so it works from an installed wheel (confirmed: uv_build includes `data/known_providers.json` with no config). Loaded once per run (`functools.cache`).
- **Provider validation:** `load_providers(path)` validates and raises `ValueError` on any broken entry (bad ASN, unknown class, `unknown` assigned, duplicate ASN, keywords for `public-dns`, empty keyword), so a bad edit fails loudly instead of quietly making everything `unknown`. M5.5 turns that error into a warning for user override files.
- **User overrides:** User overrides for both endpoints and providers get their own step, M5.5, once the CLI runs the checks.
- **Slow RIPEstat:** RIPEstat is sometimes slow: uncached `as-overview` queries took over 15 s in testing, and a 3.7 s answer was common. With the 5 s default timeout an ownership lookup will sometimes come back `None`; M5 must treat that as "owner unknown", not as an error.
- **Owner caching in watch:** `watch` (M7.2) must cache owners by IP (an IP's owner doesn't change in 30 s) to stay within RIPEstat's fair-use guidance.

### M4 DNS and interfaces

- **DNS resolver check (M4.1):** dnspython's `dns.asyncresolver`, chosen over the OS resolver (`loop.getaddrinfo`). It's async, has a real timeout (`lifetime`), separate exceptions per failure, and is easy to fake. `getaddrinfo` runs in a thread with no real timeout, so a dropped DNS query could hold the tool at exit for 30 s or more.
- **Known gap:** dnspython sends plain DNS to the servers in `/etc/resolv.conf`. On macOS with a system-wide encrypted DNS profile (NextDNS, 1.1.1.1 apps) apps use that instead, so the check can raise a false alarm, never hide a leak. Linux with systemd-resolved is fine (the `127.0.0.53` stub forwards). Goes in the M7.3 README Limitations.
- **Who's-asking name:** `whoami.akamai.net` A only (`DNS_WHOAMI_NAME` in `endpoints.py`, a bare name, not an `Endpoint`), verified 2026-11-21 with dig. AAAA gives NXDOMAIN. One source only: Google's `o-o.myaddr.l.google.com` TXT gave NXDOMAIN on the test network.
- **DNS check result:** `check_dns(resolver)` in `checks/dns.py` returns a `CheckResult` named `dns`. A global IPv4 answer is `ok` with the resolver's IP as `value`. A non-global answer (private, CGNAT, loopback, `0.0.0.0`) is `warning`, because Akamai can only see a public address, so the network made it up (portal or DNS filter). Any lookup failure is `unavailable`. Owner and class get added later, as for the IPs.
- **DNS resolver object:** The caller owns the resolver (like the httpx client): `make_system_resolver(timeout)` sets `lifetime` to `--timeout`. With no DNS config it returns an empty resolver, whose lookup fails with `NoNameservers`, so the check reports `unavailable` instead of crashing. Tests pass a `FakeResolver` that returns real dnspython `RRset`s or raises real dnspython errors.
- **DNS library:** dnspython is a runtime dependency (added in M4.1, 2.9.2).
- **Configured resolvers:** Configured resolvers (M4.2) are a helper, not a check: `get_configured_resolvers() -> list[ConfiguredResolver]` in `checks/resolvers.py` (`address`, `interface`), like `lookup_owner`. It keeps the interface per server, which M4.3 and the verdict need to tell a VPN resolver (on `utun*`) from the router's. It doesn't match the spec JSON, so M5 decides how to show it. It blocks briefly (runs a command), so async code calls it via `asyncio.to_thread`.
- **Sources:** macOS `scutil --dns`; Linux `resolvectl status` first (systemd-resolved's `/etc/resolv.conf` only shows the `127.0.0.53` stub), then `/etc/resolv.conf`. If a command is missing, times out (5 s) or fails, fall back to the file; if that fails too, return an empty list. Never raises.
- **Skipped scutil entries:** From `scutil --dns` we skip entries with a `domain :` line (mdns `.local`, split-DNS for one company domain): they don't answer general lookups. The same server appears twice (plain and "scoped"); we dedupe by address and keep the copy with an interface. IPv6 `%en0` zone suffixes are stripped.
- **Parser tests:** Parsers read saved output (`tests/fixtures/scutil_dns_*.txt`, `resolvectl_status.txt`, `resolv_conf_plain.txt`), so they're tested on every OS; `get_configured_resolvers` takes fake `run`/`read` functions. Real `resolvectl` prints `Current DNS Server:` at column 0, so only `Global`/`Link N` lines start a new section.
- **Unverified on Linux:** Unverified on a real Linux machine: the `resolvectl` fixture is written from the documented format. Check it in the M5.4 manual test.
- **VPN interface check (M4.3):** `check_interfaces()` in `checks/interfaces.py`, a `CheckResult` named `vpn_interface` (matches the spec JSON). A tunnel counts only if its name matches `utun|wg|tun|ppp|ipsec|nordlynx|proton|tailscale` (prefix), it's up, and it has a routable address (not link-local `fe80::`/`169.254.x`, loopback or unspecified). Chosen over names only and over "any point-to-point interface".
- **Why the address rule:** on a real Mac with no VPN, six `utun0..utun5` were up with only `fe80::` addresses (macOS system services). Names alone would report six VPNs. A real VPN gives its tunnel a routable address (`10.x`, `100.64.x`, a ULA/global IPv6).
- **Interface status:** Status follows the IPv4 precedent (the check reports, the verdict judges): tunnel found = `ok` with the names joined by `, ` as `value`; none = `ok` with `value=None`; psutil `Error`/`OSError` = `unavailable`. The reason lists ignored VPN-like names, so the report can explain the system `utun`s.
- **Interface names vs. IPv4 ownership (was an open question):** the check gives no weight; M5.1 decides. Known gap: a Linux tunnel with a custom name (`myvpn`) is missed, but IPv4 ownership still sees a working VPN. Tailscale without an exit node shows as a tunnel; its ISP-owned IPv4 still gives NOT PROTECTED.
- **Synchronous check:** Synchronous (psutil reads local kernel data instantly), so no `asyncio.to_thread`. `stats`/`addrs` arguments take fakes in tests, like `get_configured_resolvers`.
- **psutil:** psutil is a runtime dependency (added in M4.3, 7.2.2).

### M5 Verdict and report

- **Verdict (M5.1):** `decide(results) -> VerdictResult(verdict, reasons)` in `verdict.py`, a pure function over `CheckResult`s; a missing check counts as unavailable. `Verdict` and `Reason` are `StrEnum`s; `Verdict` values are the report text (`"NOT PROTECTED"`), `Reason` values are snake_case codes for `--json`. Reasons list only what decided the verdict (the report shows every check anyway).
- **Rule order, first match wins:** LOG IN FIRST > NOT PROTECTED > LEAKING > UNCERTAIN > PROTECTED. A definite bad finding beats "couldn't tell"; PROTECTED needs every check to answer. SPEC.md verdict table updated to match.
- **Captive portal verdict:** Captive portal gets its own 5th verdict, `LOG IN FIRST` (chosen over UNCERTAIN + reason), and wins over everything: behind a portal the IP checks can't be trusted.
- **Unavailable checks:** "Too many unavailable" has no number: an unavailable/warning/unknown check gives UNCERTAIN only if no definite finding came first. A found leak is reported even if other checks failed. No tunnel + IPv4 unavailable = UNCERTAIN (maybe offline), not NOT PROTECTED.
- **Active VPN:** VPN is "active" if a tunnel is up OR the IPv4 owner is vpn/hosting (or public-dns). IPv4 ownership is the stronger signal, so a router VPN or custom-named Linux tunnel can be PROTECTED, with the note reason `vpn_interface_not_found`. No tunnel + IPv4 unknown or owner lookup failed = NOT PROTECTED (cautious). A failed interface check only matters if the IPv4 owner can't vouch.
- **public-dns:** `public-dns`: on ipv4/ipv6 it counts as VPN (Cloudflare WARP); on dns it gives UNCERTAIN (`dns_resolver_public`), since a query through the tunnel and one leaking around it to 8.8.8.8 look the same. Any `unknown` or missing owner gives UNCERTAIN, except a resolver in the same ASN as a VPN-owned IPv4 (the spec's "matches the VPN's network").
- **Verdict tests:** Verdict tests are one parametrized table (`tests/test_verdict.py`): each row starts from a PROTECTED run and overrides only the checks that matter, plus a test that every `Verdict` has at least one row.
- **M5.2 split:** M5.2 split in two: the report (M5.2) and the orchestrator + CLI wiring (M5.2b). Nothing ran the checks together yet, and both together were too much to read in one step.
- **Report (M5.2):** `render_report(console, results, verdict, resolvers=())` in `report.py`, printing to a Rich `Console` the caller passes in, so tests render into a `StringIO` with `color_system=None`. Pure rendering: it decides nothing. Rich is a direct runtime dependency (15.0.0; Typer already pulled it in, but we import it ourselves now).
- **Layout:** headline (`VERDICT: summary`, coloured by verdict), then a `Table.grid` with one row per check (VPN interface, Wi-Fi login, Public IPv4, Public IPv6, DNS resolver), then a `Fix:` line (none for PROTECTED). Label, value and badge columns never wrap; only the note column does, so rows stay aligned on narrow terminals.
- **Row badges:** Row badges come from the verdict's reason codes, not only `check.status`: checks never mark themselves `leak` (an ISP resolver is `ok` + `isp/residential`). Every `Reason` maps to one row (`REASON_ROW`) and a short note (`REASON_TEXT`), and a test keeps both maps complete. Badge order: `not trusted` (every non-portal row under LOG IN FIRST) > `LEAK` (definite finding) > `unavailable` > `check` (warning or doubt) > `ok`. `vpn_interface_not_found` is a note only and keeps the row `ok`. A failed or warning check with no verdict reason shows its own `reason` text.
- **no_vpn row:** `no_vpn` sits on the IPv4 row (websites see a non-VPN address), not the interface row.
- **Owner display:** ARIN-style holders `"HANDLE - Full Name"` show only the full name; other formats are shown raw; an owner with only an ASN shows `AS64500`. Display only; `Owner.org` stays raw.
- **Configured resolvers line:** Configured resolvers are a dim `configured: 10.2.0.1 (utun4), 192.168.0.1 (en0)` line under the DNS row, printed after the table (DNS stays the last row) so its width can't stretch the value column; skipped when the list is empty.
- **Orchestrator (M5.2b):** `run_checks(client, resolver, *, interfaces, configured) -> RunResult(results, verdict, resolvers)` in `run.py`, the only module that knows which checks exist. `run(timeout)` builds the real httpx client and resolver and wraps it in `asyncio.run()`; the CLI calls only `run`. Results come back in report order: `vpn_interface`, `captive_portal`, `ipv4`, `ipv6`, `dns`.
- **Ownership ordering:** per-check chains (`_with_owner(client, check_ipv4(client))`), all run with one `asyncio.gather`, chosen over two phases (all checks, then all owner lookups). An owner lookup starts as soon as its own IP is known, never waiting for an unrelated slow check. Worst case is still about timeout + timeout (~10 s). At most 6 RIPEstat calls at once, within its limit of 8.
- **Missing IP:** No IP (`value=None`) means no owner lookup; a failed lookup leaves `owner` and `classification` as `None`. The interface check runs directly (instant); `get_configured_resolvers` runs via `asyncio.to_thread`.
- **--timeout:** `--timeout` (float, default 5, `min=0.5`) sets both the httpx client timeout and the DNS resolver `lifetime`. A Rich `console.status` spinner shows during the run (Rich hides it on a non-terminal). The `Console` is created inside `main`, not at import, so `CliRunner` captures it.
- **CLI and run tests:** CLI tests monkeypatch `cli.run` with a fake that records the timeout; `run()` itself isn't unit-tested (it only builds the real client), `run_checks` is tested with respx + fakes.
- **Exit code for now:** The default run still exits 0 for every verdict until M5.3. When M6.1 adds the first subcommand, `main` must return early if `ctx.invoked_subcommand` is set, or every subcommand would run the checks first.
- **First real run:** First real run (2026-12-18, home, VPN off): NOT PROTECTED in 2.2 s.

- **Exit codes (M5.3):** 0 PROTECTED, 1 LEAKING or NOT PROTECTED, 2 UNCERTAIN or LOG IN FIRST (both "can't judge yet"; `--json` names which), 3 usage or internal error. Replaces the "Exit code for now" note above.
- **Entry wrapper (M5.3):** the command is now `cli:entry`, not `cli:app`. It runs Typer with `standalone_mode=False` and turns every error into exit 3, because Typer exits 2 on a bad option (= UNCERTAIN) and a Python crash exits 1 (= LEAKING). Rejected: changing the spec table to fit Typer. Usage errors print as plain text, without Typer's boxed style (that needs a private import).
- **JSON shape (M5.3):** `json_output.py`: `verdict`, `reasons`, `checks`, `resolvers`, `timestamp` (UTC). Every check always has `status`, `value`, `owner`, `class`, `reason`, `null` when empty, so scripts never hit a missing key. Values are raw (not sanitised); `json.dumps` escapes control and non-ASCII characters.
- **JSON leak status (M5.3):** a check the verdict blames gets `"status": "leak"`, matching the report's LEAK badge. So `REASON_CHECK` (was `REASON_ROW`) and `LEAK_REASONS` moved from `report.py` to `verdict.py`, shared by both outputs.

- **Manual test log (M5.4):** a redacted table and findings in `docs/MANUAL_TESTS.md`; raw `--json` output in the gitignored `manual-runs/`. The test VPN is Cloudflare WARP.
- **Per-request owner deadline (M5.4a):** `lookup_owner(client, ip, seconds)` limits each RIPEstat call on its own. One shared deadline cancelled both, so a slow country call (10.7 s seen) threw away the ASN; 6 of 10 real lookups came back empty. Replaces "a cut-off owner lookup" in "Run deadline (M5.2c)".
- **Home ISP stays private:** the tester's ISP is not added to the shipped `known_providers.json`, since the public repo would reveal it. It goes in the local override file (M5.5), so M5.5 comes before manual scenario 3.

- **Same network is agreement (M5.4b):** different answers in one /24 (IPv6 /64) are `ok`, noted in `reason`; WARP gives each destination its own exit address. Chosen over comparing owners (extra lookups, bigger change); a VPN whose exits span blocks still reads as a disagreement.

- **Public DNS behind the VPN (M5.4c):** `decide(results, resolvers)` accepts a `public-dns` resolver only if it shares the IPv4's ASN and every configured resolver is loopback or on a detected tunnel (none known = no). WARP can now be PROTECTED; a router (`tunnel_only` test) still can't. Chosen over plain same-ASN (a router forwarding to 1.1.1.1 would read PROTECTED) and always UNCERTAIN. Known gap: a local forwarder that sends queries outside the tunnel. Replaces the public-dns rule in "public-dns" above.

- **AAAA fallback (M5.4d):** `check_dns` asks A, then AAAA on `NoAnswer` only. A resolver that reaches Akamai over IPv6 (seen on a school VPN) has no A answer. Replaces "`whoami.akamai.net` A only" and "global IPv4 answer" above.

- **M5.5 split (M5.5a):** providers first (unblocks manual scenario 3), endpoints in M5.5b. One JSON file per concern in `~/.config/vpnleakcheck/`.
- **Overridable endpoints (M5.5b):** IPv4/IPv6 lists, portal probe URL and who's-asking name; a given list replaces the built-in one. IP services must be `https`. RIPEstat stays fixed, since the parsing is specific to it.
- **Broken user file:** any mistake ignores the whole file and warns on stderr. Chosen over skipping bad entries: simpler, and nothing is dropped silently. Unknown top-level keys count as mistakes, so a misspelt `asns` can't load as an empty file.
- **Provider merge (M5.5a):** user ASNs override built-in ones; user keywords are added. `config.py` loads the file, the CLI passes the rules through `run()` to `run_checks()`. An autouse fixture in `tests/conftest.py` gives every test an empty `HOME`.
- **Notes under the row (M5.4e):** a note goes on its own line under its row, at any width. At 80 columns the note column vanished and LEAK had no explanation. Chosen over two layouts by width and over cutting owner names harder. Rows are now built as single `Text` lines (no `Table`); the value is cut to whatever leaves room for the badge. Replaces the column layout in "Layout" and "Report columns (M5.2c)".
- **Endpoint file (M5.5b):** `endpoints.json`, each service a `{name, url}` object, the same shape as in the code; chosen over bare URLs, whose names would be long hostnames. Optional `about` key for comments. The loaded `Endpoints` dataclass goes through `run()` to `run_checks()`. Replaces "built-in defaults only" in "Endpoint override".
- **Two services minimum (M5.5b):** a user IP list needs at least two, with different names and hosts. Chosen over allowing one: for IPv6 one service's outage would read as "no route", which counts as safe. Known gap: typos in every IPv6 URL read the same way (README says to test them).
- **URL validation (M5.5b):** each URL is also parsed with `httpx.URL` and its hostname checked at load, because a URL httpx rejects raises outside `HTTPError` and would crash a check.

### M6 Baseline and history

- **M6.1 split:** M6.1a storage (no network, no CLI), M6.1b the command; together they were too much to read in one step.
- **One baselines file (M6.1a):** `~/.config/vpnleakcheck/baselines.json` holds every name, with a `version` field. A name is only a JSON key, never a path. Chosen over one file per name. A broken file is never written over (save and clear raise), since that would delete the other baselines. Clearing the last one deletes the file.
- **Stored fields (M6.1a):** date, IPv4 and its ASN (both required), org, country, IPv6 /64, resolver and its ASN. Loading rejects private addresses, anything narrower or wider than /64 for IPv6, and unknown keys. An IPv6 resolver is cut to /64 too.
- **Resolver stored (M6.1a):** only the one outside servers see (who's-asking). Configured resolvers like `192.168.0.1` would match half the routers in the world.
- **VPN refusal (M6.1b):** refuse if a VPN interface is up OR the IPv4 owner is vpn/hosting or public-dns, which also catches a router VPN. Wider than the spec's interface-only rule. `--force` overrides; confirmation is still asked.
- **Failed lookups (M6.1b):** saving needs the IPv4 and its ASN; the rest is optional.
- **Names (M6.1):** 1-32 letters, digits, `-`, `_`; default `home`. `--clear` removes only that name; `--show` without `--name` lists all.
- **Command (M6.1b):** `fingerprint()` in `baseline.py` builds a `Baseline` from the same `run()` a normal check uses. Anything not saved (refusal, "no", Ctrl-C, broken file) exits 3, since 1 and 2 are verdicts. `--force` skips only the VPN test: a captive portal, a missing ASN or IP services that disagree still refuse. `--timeout` goes after the command; `--json` or `--timeout` before it is a usage error rather than silently ignored.
- **For M6.2:** a home resolver that is public DNS (8.8.8.8) must not count as a home match on its own, since a VPN can use it too.
- **M6.2 split:** M6.2a matching and verdict (pure logic), M6.2b wiring and display.
- **Matching (M6.2a):** `compare(results, baselines)` returns `Match(kind, check, baseline)`; every saved baseline is compared. A resolver address counts only if an ASN is known (from this run or the baseline) and it isn't public DNS.
- **Home IPv4 match (M6.2a):** NOT PROTECTED, whatever the owner is classed as, since websites see the home network. Chosen over the spec's LEAKING while a VPN is up. IPv6 or DNS matches with a VPN active are LEAKING. SPEC.md updated.
- **Verdict names (M6.2a):** unchanged, so scripts don't break. Matches add `baseline_match_*` reason codes; a PROTECTED run compared without a match adds `baseline_verified`. `VerdictResult.matches` says which check and which baseline, since one code can apply to several rows.
- **Wiring (M6.2b):** the CLI reads `baselines.json` and passes it through `run()` to `run_checks()`; a broken file warns on stderr and the run goes on without comparing. No baselines means `matches=None`, so the run is never called verified.
- **Showing matches (M6.2b):** the row's note names what matched and which network (`same provider as your 'home' network`). "(verified)" is added to the report headline only. With nothing saved, the report ends with a one-line tip. `--json` has an always-present `matches` list. Only matches that decided the verdict appear, like reasons.
- **Which row leaks (M6.2b):** `leaking_checks()` in `verdict.py` is the one answer for the report and `--json`, since a baseline reason code can belong to any of three rows.

- **M6.3 split (M6.3a):** storage, then recording and `history`, then export and clear, then the network name; together they were too much to read in one step.
- **One table (M6.3a):** `runs`, with check results as JSON in one column; no schema change for a new check field. Chosen over `runs` + `checks` tables. `PRAGMA user_version` marks the layout; a newer one is refused.
- **History privacy (M6.3a):** IPv6 cut to /64. Check `reason` sentences aren't stored (they can quote full addresses); verdict reason codes are. A portal URL keeps only scheme and host, since its query can carry the device's MAC or IP.
- **Network name (M6.3d, decided in M6.3a):** read the SSID where the OS allows it, else "unknown network", plus an optional `--label`. On macOS 15.7 `ipconfig` and `system_profiler` redact it and `networksetup` reports "not associated" (tested 2026-12-31). Rejected: `pyobjc` for Location Services (new dependency, unsure a terminal program gets the permission).
- **Recording (M6.3b):** every normal run is saved after its output; a failure warns on stderr and keeps the verdict and exit code. `baseline` runs aren't recorded.
- **History display (M6.3b):** one line per run (local time, verdict, network) with a note underneath (IPv4 owner, then what leaked or was in doubt), not a table, so narrow terminals keep it.
- **Export (M6.3c):** to stdout. CSV is one flat row per run with fixed columns, every cell quoted, control characters dropped and formula starts prefixed with `'`; JSON keeps raw values, as `--json` does.
- **Clear (M6.3c):** `DELETE` then `VACUUM`, no confirmation (like `baseline --clear`), and not combinable with `--last` or `--export`.
- **Network name (M6.3d):** `get_network_name()` in `checks/network.py`, a helper called only when a run is saved. macOS: `ipconfig getsummary` on the Wi-Fi device; Linux: `nmcli`, else `iwgetid`; absolute paths. `--label` is a root option, refused before a subcommand. The Linux commands are untested on a real machine.
### M7 Kill switch, watch, release

- **M7.1 split:** M7.1a the decision logic, M7.1b the command and its prompts.
- **Telling the VPN's address apart (M7.1a):** same /24 (IPv6 /64) or same ASN as recorded is still the VPN, since WARP varies exit addresses. A different network with an unknown owner counts as exposed.
- **INCONCLUSIVE (M7.1a):** added to the spec's PASS/FAIL. PASS needs every poll blocked and the VPN's address back afterwards; seeing only the VPN, or a reply with no address in it, proves nothing. One exposed address is FAIL regardless.
- **IPv6 (M7.1a):** polled as well as IPv4, since a kill switch can miss it.
- **Manual disconnect (M7.1b):** many VPN apps switch the kill switch off on a deliberate disconnect, so the FAIL text must say "exposed when disconnected this way".
- **What counts as the VPN (M7.1b):** refused unless one clear IPv4 that isn't ISP, mobile or a saved home address, with a tunnel up or a vpn/hosting owner. An ISP or home IPv6 is left out, so the test reports it.
- **Polling (M7.1b):** new connection for every request (no keep-alive). Connect error = blocked; any later failure or non-address reply = unreadable. Known gap: services are reached by name, so a DNS-only failure reads as blocked.
- **Reconnect (M7.1b):** always asked, even after a FAIL; skipping it warns and still prints the result.
- **M7.2 split:** M7.2a the cache and change logic, M7.2b the command and loop.
- **What is news (M7.2a):** a different verdict or a different set of leaking checks. UNCERTAIN must show two rounds in a row, since one slow lookup causes it; everything else is immediate.
- **Owner cache (M7.2a):** in memory, keeps only answers with an ASN; failures are retried each round. Replaces the note in "Owner caching in watch".
- **Alerts and history (M7.2b):** timestamped line plus terminal bell, no desktop notifications (platform-specific). History gets the first result and each change, not every round (about 2,900 rows a day at 30 s); the spec's "every run" is narrowed for `watch`.
- **Loop (M7.2b):** the interval is the wait between rounds, so rounds never overlap. Settings and baselines are read once at start. No bell for the first line.

### Security hardening (M5.2c)

- **Security review (2026-12-18, before M6):** base is sound (read-only, no sudo, TLS verified, redirects off, IPs validated, private IPs never sent out, no shell, Rich `Text` blocks markup injection, CI SHA-pinned, read-only token). Three fixes go in their own step, M5.2c, right after M5.2b, because they affect the M5.4 real-network test. A full security milestone was rejected as too big for the work; M6 security rules are written into the M6.1/M6.3 lines instead.
- **Why a run deadline:** httpx's `timeout` applies to each read, not the whole request, so a hostile network can drip the plain-HTTP portal probe one byte every few seconds and hang the tool forever. M5.2c adds a wall-clock `asyncio.timeout` per stage (see below) and stops reading the probe body at the first byte.
- **Untrusted text:** Untrusted text (portal `Location` arrives over plain HTTP; RIPEstat holder names come from whoever registered the AS; later the SSID) is cleaned only for display: control characters dropped, length capped. `--json` keeps the raw value.
- **httpx `trust_env=False` (decided 2026-12-18):** proxy environment variables (`HTTPS_PROXY`, `ALL_PROXY`) are ignored, so the tool always measures the direct route that the browser and the DNS check use. Followed proxies could give PROTECTED while the browser leaks. Side effect: `SSL_CERT_FILE`/`SSL_CERT_DIR` are ignored too (certifi only).
- **Run deadline (M5.2c):** per stage, not per chain or per run. The check gets `--timeout` seconds, then its owner lookup gets its own `--timeout`; a cut-off check becomes `unavailable` ("No answer within N s"), a cut-off owner lookup leaves the IP and reads as owner unknown. Rejected: one deadline per chain (a slow RIPEstat throws away a found IP) and one per run (one stuck check cancels every check). `--timeout` now means "no check or lookup takes longer than N s"; a run ends within about 2N. `run_checks` takes `timeout` (default `DEFAULT_TIMEOUT = 5.0`, shared with the CLI).
- **Resolver thread:** `get_configured_resolvers` runs in a thread with no deadline: a thread can't be cancelled, and `asyncio.run` waits for it at exit anyway. Its command's own 5 s limit bounds it.
- **Portal probe body (M5.2c):** streamed (`client.stream`), stops at the first non-empty chunk. The check only needs "empty or not", so the cap is one chunk rather than "a few KB". Other HTTP bodies aren't capped: they come over TLS from the services themselves, so the local network can't inflate them.
- **Sanitiser (M5.2c):** `clean(text, limit=100)` in `sanitize.py`, its own module so M6.3 can reuse it. Whitespace becomes a space (a newline could fake a report row); every other Unicode category "C" character is dropped (control incl. ESC, format incl. bidi overrides and zero-width, private-use, unassigned). Over the limit ends in `…`. Checked first: Rich's `Text` drops BEL but keeps ESC and U+202E. The report cleans every string from a `CheckResult` (values, owner text, check reasons) and the configured-resolvers line.
- **Report columns (M5.2c):** value column capped at `VALUE_WIDTH = 50` with `…`; label and badge have a `min_width`. Without this a long value (hostile holder name, long login URL) made Rich shrink every column, down to `Pub…` and `u…`, which could hide a LEAK badge. Badges now stay whole down to about 80 columns.
- **Commands by absolute path (M5.2c):** `/usr/sbin/scutil`; on Linux `/usr/bin/resolvectl` then `/bin/resolvectl`, never a PATH search. `_run` returns `None` when the program isn't at that path (`FileNotFoundError`) and `""` when it ran but failed, so a failing resolvectl isn't run a second time through the merged-/usr `/bin` symlink.

## Open questions

Resolve each one before (or during) the step in brackets.

- [M7.3] README "Limitations" section: ownership lookups send your IP to a third party; browser DNS-over-HTTPS and WebRTC are invisible to a CLI. Add a "Privacy" note: your public IP (your real home IP when the VPN is off) and the resolver IP go to RIPEstat; the IP services see your IP; the local network sees the DNS lookups and the plain-HTTP portal probe. Proxy environment variables are ignored on purpose.
- [M7.3] README Limitations: recent macOS hides the Wi-Fi name (use `--label`); the Linux `nmcli`/`iwgetid` lookup is unverified on a real machine.
- [M7.3] README Limitations: the kill-switch test can't tell a DNS-only failure from blocked traffic.
- [M7.3] Windows support: not a goal (spec is macOS first, Linux second), and untested (CI has no Windows runner). It wouldn't crash, but `check_interfaces` would nearly always say "no VPN": Windows adapter names are free text (`NordLynx`, `ProtonVPN`, `OpenVPN Wintun`, a WireGuard tunnel named `Home`) and don't fit the case-sensitive prefix pattern. `get_configured_resolvers` returns an empty list (no `scutil`/`resolvectl`/`/etc/resolv.conf`); the HTTP and DNS checks should work. For now, say "Windows not supported" in README Limitations. If wanted later, make it its own milestone: detect tunnels by adapter type (psutil doesn't expose it) and add a Windows resolver source.
