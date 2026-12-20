# irrresolve

`irrresolve` asks an IRRd server to expand one registry set recursively.
`as-set` lists visible member ASNs. `route-set` lists selectors for IPv4 or
IPv6 route announcements, including permitted prefix lengths. The CLI uses
[`swift-irrd-client` 0.3.0](https://github.com/RouteObjects/swift-irrd-client/tree/0.3.0)
for both lookups. It does not generate router configuration.

New in [0.2.0](Documentation/ReleaseNotes/0.2.0.md): `route-set` resolves
exact prefixes and RPSL length ranges. Existing `as-set` commands and
output formats are unchanged.

## Install with Homebrew

The [RouteObjects tap](https://github.com/RouteObjects/homebrew-tap) provides
prebuilt binaries for macOS 15+ and Linux on ARM64 and x86_64. No Swift
toolchain is required.

```sh
brew install RouteObjects/tap/irrresolve
irrresolve --version
```

## Build and run

To build from source, use Swift 6.2 or later on macOS 15+ or Linux.
For the [0.2.0 source release](https://github.com/RouteObjects/irrresolve/releases/tag/0.2.0),
check out that tag. SwiftPM fetches public dependencies; no sibling
checkout is required. From the package root:

```sh
swift build --force-resolved-versions -c release --product irrresolve
.build/release/irrresolve --version  # 0.2.0
.build/release/irrresolve as-set --help
.build/release/irrresolve route-set --help
```

The examples below use `irrresolve` for `.build/release/irrresolve`.

```text
irrresolve as-set [--host HOST] [--port PORT] [--sources A,B]
                  [--connect-timeout SEC] [--query-timeout SEC]
                  [--raw | --json] AS-SET

irrresolve route-set [-4 | -6] [--host HOST] [--port PORT] [--sources A,B]
                     [--connect-timeout SEC] [--query-timeout SEC]
                     [--raw | --json] ROUTE-SET
```

The default endpoint is `rr.ntt.net:43`. Omit `--sources` to use the
server-selected sources, or pass a comma-separated list in priority order.
Both timeouts are in seconds: the connection default is 10, and the default
for each complete IRRd response is 30. Compact Whois uses plaintext TCP.

Both commands default to raw output (`--raw`). Choose `--json` or `-j` for
a versioned JSON object. The query sources describe the session, not the
registry or path of each member. These are registry results, not observed
BGP announcements. Both commands limit rendered output to 16 MiB. Invalid
input, failed lookups, malformed replies and oversized results produce a
nonzero exit status and a diagnostic on stderr, without partial results
on stdout.

## AS-set membership

For this example, assume a lab IRRd on port 4343 with the
[AS-LAB fixture](https://github.com/RouteObjects/swift-irrd-client/tree/0.3.0/Tests/Fixtures/AS-LAB)
loaded into source `LABA`:

```sh
irrresolve as-set --host 127.0.0.1 --port 4343 --sources LABA AS-LAB
```

```text
AS64496
AS64497
```

Raw output (the default, also `--raw`) is one canonical AS-prefixed number
per line, numerically sorted and deduplicated even when an ASN is reached
through multiple nested sets. Add `--json` (or `-j`) to the same command
for a versioned object with numeric ASNs:

```json
{"kind":"as-set","members":[64496,64497],"name":"AS-LAB","query":{"host":"127.0.0.1","mode":"server-recursive","port":4343,"sources":["LABA"]},"schemaVersion":1}
```

An empty or not-found answer writes zero raw bytes or JSON with
`"members":[]`. Membership has no IP family; `-4` and `-6` apply only to
`route-set`.

To look up origin prefixes for those ASNs, pipe the raw output into
[`asroutes`](https://github.com/RouteObjects/asroutes) 0.4.0 or newer:

```sh
irrresolve as-set --host 127.0.0.1 --port 4343 --sources LABA AS-LAB |
  asroutes -4 --stdin --host 127.0.0.1 --port 4343 --sources LABA
```

## Route-set selectors

With [RS-LAB](Tests/Fixtures/RS-LAB/LABA.rpsl) loaded into source `LABA`:

```sh
irrresolve route-set --host 127.0.0.1 --port 4343 --sources LABA RS-LAB
irrresolve route-set -6 --json --host 127.0.0.1 --port 4343 --sources LABA RS-LAB
```

The first command prints IPv4 selectors (also `-4`):

```text
192.0.2.0/24^26-27
192.0.2.0/25^28
198.51.100.0/25
198.51.100.128/25^27
203.0.113.0/26^+
203.0.113.128/26^-
```

A bare CIDR matches **only that exact announcement**. A caret selects
announcements within the base: `^+` includes the base and all more-specifics,
`^-` excludes the base, `^n` selects length n, and `^n-m` selects an inclusive
range. A match on any selector is sufficient. The client removes identical
selectors and sorts numerically without merging overlaps or enumerating subnets.

For example, the first two selectors allow /26 and /27 announcements
anywhere in `192.0.2.0/24`, but /28s only in its first half.
`192.0.2.16/28` matches; `192.0.2.128/28` does not.

The second command returns `schemaVersion: 1`, `kind: "route-set"`, the
normalized `name`, `family` (`"ipv4"` or `"ipv6"`), the same `query` fields
as above, and a `selectors` array. For example, its first selector is
`{"base":"2001:db8::/48","minLength":50,"maxLength":51}`.

One recursive query can return both families. The client validates the
entire reply before the CLI selects a family, so a malformed member in
either family fails the command. No visible selectors for the chosen
family means zero raw bytes or `"selectors":[]` in JSON. A server can omit
IPv6 members; an empty answer does not establish that none exist.

## Generate routing policy definitions

These optional pipelines use the same synthetic IRRd source as above.
Put the tools on your `PATH`. An AS-set supplies numbers, while a route-set
already supplies prefix selectors. Keep the permitted lengths intact.

```bash
set -o pipefail

irrresolve as-set --host 127.0.0.1 --port 4343 --sources LABA AS-LAB |
  asroutes -4 --stdin --host 127.0.0.1 --port 4343 --sources LABA |
  prefixlist --vendor junos --name CUSTOMERS4

irrresolve route-set -6 --host 127.0.0.1 --port 4343 --sources LABA RS-LAB |
  prefixlist --vendor junos --name CUSTOMERS6 --rpsl-range

irrresolve as-set --host 127.0.0.1 --port 4343 --sources LABA AS-LAB |
  aspathfilter --vendor junos --name CUSTOMERS
```

Check each pipeline's exit status before using its output. The renderers
reject empty input; they don't attach policy or change a router. A flat
prefix list and a separate origin list cannot say which ASN belongs to
each prefix. Use `asroutes --json` to retain that association.

## Test

```sh
swift build --force-resolved-versions --product irrresolve
swift test --force-resolved-versions
python3 -B scripts/test-as-lab.py .build/debug/irrresolve
python3 -B scripts/test-rs-lab.py .build/debug/irrresolve
```

The scripts run the executable against a loopback IRRd peer and check raw
and JSON output. The [RS-LAB expectations](Tests/Fixtures/RS-LAB/expected)
and snapshot match the [0.3.0 fixture](https://github.com/RouteObjects/swift-irrd-client/tree/0.3.0/Tests/Fixtures/RS-LAB).
The tests check both families and 52 announcement decisions without
contacting a public IRR or qualifying a live server's recursive expansion.

## RouteObjects ecosystem

Other tools and libraries in the **Swift for Network Infrastructure** toolkit:

- [swift-cidr](https://github.com/RouteObjects/swift-cidr) — Typed IP networks, prefix ranges and ASNs.
- [swift-irrd-client](https://github.com/RouteObjects/swift-irrd-client) — The Swift library for IRRd queries.
- [asroutes](https://github.com/RouteObjects/asroutes) — Direct IPv4 or IPv6 origin-route lookups.
- [prefixlist](https://github.com/RouteObjects/prefixlist) — Exact prefix lists and length selectors.
- [aspathfilter](https://github.com/RouteObjects/aspathfilter) — Terminal-AS matches for ordered paths.

## License

[Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.txt)
for dependency attribution and [SECURITY.md](SECURITY.md) for private reporting.
