# Architecture

How a `vpnleakcheck` run flows from the command line to the report. Dashed boxes and arrows are planned but not built yet (see `docs/PROGRESS.md`).

```mermaid
flowchart TD
    CLI["cli.py<br/>Typer app: vpnleakcheck"]
    RUN["run_checks()<br/>orchestrator, asyncio.gather,<br/>one shared httpx client<br/><i>M5.2b</i>"]

    subgraph CHECKS["checks/"]
        IF["interfaces.py<br/>VPN tunnel up? (psutil)"]
        CP["captive_portal.py<br/>Wi-Fi login page? (HTTP probe)"]
        IP["public_ip.py<br/>public IPv4 + IPv6"]
        DNS["dns.py<br/>resolver via whoami.akamai.net"]
        RES["resolvers.py<br/>configured resolvers<br/>(scutil / resolvectl / resolv.conf)"]
        OWN["ownership.py<br/>lookup_owner() + classify()"]
    end

    EP[("endpoints.py<br/>all external URLs")]
    KP[("data/known_providers.json<br/>ASNs + keywords")]
    RIPE(["RIPEstat API (HTTPS)"])

    RESULT["result.py<br/>CheckResult: name, status, value,<br/>owner, classification, reason"]
    VERDICT["verdict.py<br/>decide() → VerdictResult<br/>(verdict, reasons)"]
    REPORT["report.py<br/>render_report() → Rich terminal output"]
    JSON["--json output + exit codes<br/><i>M5.3</i>"]

    CLI -.-> RUN
    RUN -.-> IF & CP & IP & DNS & RES

    IP -- "IPv4 / IPv6 address" --> OWN
    DNS -- "resolver IP" --> OWN
    OWN --> RIPE
    KP --> OWN
    EP --> CP & IP & DNS & OWN

    IF & CP & IP & DNS --> RESULT
    OWN -- "owner + class attached" --> RESULT
    RESULT --> VERDICT
    VERDICT --> REPORT
    RES -- "shown under the DNS row" --> REPORT
    VERDICT -.-> JSON

    classDef planned stroke-dasharray: 5 5
    class RUN,JSON planned
```

## The pieces

- **Checks** each answer one question and return a `CheckResult`. A failed request becomes `status = unavailable`, never a crash.
- **Ownership** is a helper, not a check: it adds the owner (ASN, organisation, country) and a class (`vpn/hosting`, `isp/residential`, `mobile`, `public-dns`, `unknown`) to the `ipv4`, `ipv6` and `dns` results.
- **Configured resolvers** is a helper too: the report shows its list, but the verdict doesn't use it.
- **Verdict** is a pure function over the results. The first matching rule wins: LOG IN FIRST → NOT PROTECTED → LEAKING → UNCERTAIN → PROTECTED.
- **Report** only displays results: it renders the verdict and the results and decides nothing.
- **endpoints.py** holds every external URL, so no check hard-codes one.
