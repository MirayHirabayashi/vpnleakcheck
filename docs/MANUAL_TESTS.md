# Manual tests (M5.4)

Real-network runs, redacted: no IP addresses or network names. Raw `--json`
output stays in `manual-runs/` (gitignored).

The VPN used is Cloudflare WARP, on macOS.

| # | Scenario | Expected (exit) | Actual (exit) | Date | Notes |
|---|---|---|---|---|---|
| 1 | Home, VPN off | NOT PROTECTED (1) | NOT PROTECTED (1) | 2026-12-23 | See findings 1-3 |
| 2 | Home, VPN on | PROTECTED (0) | UNCERTAIN (2) | 2026-12-23 | `warp+doh`. `utun6` found, no IPv6 outside the tunnel. See findings 4-5 |
| 3 | Home, VPN on, DNS protection off | LEAKING (1) or UNCERTAIN (2) | LEAKING (1) | 2026-12-28 | `tunnel_only`. The resolver is the home ISP's, classed `isp/residential` by a local `known_providers.json`. The first run (2026-12-23) read UNCERTAIN, see finding 1 |
| 4 | Phone hotspot, VPN off, then on | NOT PROTECTED (1), PROTECTED (0) | | | |
| 5 | Café or hotel, before login | LOG IN FIRST (2) | | | |
| 6 | Airport, logged in, VPN on | PROTECTED (0) | PROTECTED (0) | 2026-12-25 | `utun8` found, loopback resolvers, no IPv6 outside the tunnel. First real PROTECTED run; confirms the M5.4c fix (public resolver behind the VPN) |
| 7 | Wi-Fi off, VPN off | UNCERTAIN (2) | UNCERTAIN (2) | 2026-12-27 | No crash. Only `ipv4_unavailable` as the reason; the portal probe and DNS also `unavailable`, IPv6 `ok` (no route), no configured resolvers. Eight system `utun`s ignored. Exit code taken from the verdict, not noted on screen |
| 8 | Home, school VPN on (split tunnel) | NOT PROTECTED (1) | UNCERTAIN (2) | 2026-12-23 | `utun6` found, but the public IPv4 is still the home ISP's. See findings 1, 3 and 6 |
| 9 | Airport, logged in, VPN off | NOT PROTECTED (1) | NOT PROTECTED (1) | 2026-12-25 | Every owner lookup answered. The ISP and the resolver's owner are classed `unknown`, which doesn't change the verdict with no tunnel up |

## Findings

1. The home ISP is classed `unknown`, so a DNS leak to its resolver would read as
   UNCERTAIN instead of LEAKING. Fixed (M5.5a): add the ISP to the local
   `known_providers.json`. Without that entry it still reads UNCERTAIN.
2. At 80 columns and below the report's notes disappear. Fixed (M5.4e): each
   note has its own line.
3. Owner lookups fail often: 6 of 10 in five runs with the VPN off, and the row
   still shows `ok`. Likely cause: one deadline covers both RIPEstat calls, so a
   slow country call (10.7 s seen) throws away an ASN that already arrived.
   Fixed (M5.4a): each call has its own deadline. Still open: after the fix, 2 of
   10 lookups with WARP on came back without an ASN (UNCERTAIN, owner unknown).
4. Under WARP the two IPv4 services see different addresses (same /24, both
   AS13335, 3 runs of 3), so the check reports a disagreement. Fixed (M5.4b).
5. Under WARP the DNS resolver is Cloudflare (`public-dns`), which is always
   UNCERTAIN, even when the IPv4 is in the same network. Fixed (M5.4c).
6. The school VPN's resolver reaches name servers over IPv6, so
   `whoami.akamai.net` has no A record and only AAAA answers. The DNS check asks
   for A only and reports `unavailable`. Fixed (M5.4d).
