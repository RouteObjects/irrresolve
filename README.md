# irrresolve

`irrresolve as-set` asks an IRRd server to expand one AS-set recursively and
prints its visible member ASNs. It uses
[`swift-irrd-client` 0.2.0](https://github.com/RouteObjects/swift-irrd-client/tree/0.2.0)
for the lookup. It does not query origin prefixes, resolve route-sets, or
generate router configuration.

## Build and run

From the package root, with Swift 6.2 or newer:

```sh
swift build -c release
.build/release/irrresolve as-set --help
```

```text
irrresolve as-set [--host HOST] [--port PORT] [--sources A,B]
                  [--connect-timeout SEC] [--query-timeout SEC]
                  [--raw | --json] AS-SET
```

The default endpoint is `rr.ntt.net:43`. Omit `--sources` to use the
server-selected sources, or pass a comma-separated list in priority order.
Both timeouts are in seconds: the connection default is 10, and the default
for each complete IRRd response is 30. Compact Whois uses plaintext TCP.

## Output

For this example, assume a lab IRRd on port 4343 with the
[AS-LAB fixture](https://github.com/RouteObjects/swift-irrd-client/tree/0.2.0/Tests/Fixtures/AS-LAB)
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

The source list describes the query, not the registry or membership path
of each ASN. These are registry records, not observed BGP announcements.
An empty or not-found answer is a successful lookup with no visible members;
it writes zero raw bytes or JSON with `"members":[]`. An invalid operand,
failed lookup, or malformed reply exits nonzero and reports the error to
stderr instead of printing a partial result.

## Test

```sh
swift build
swift test
python3 scripts/test-as-lab.py .build/debug/irrresolve
```

The last command runs the executable against a local scripted IRRd peer and
checks its raw and JSON output against AS-LAB. It requires no public IRR
connectivity and does not certify a live server's recursive expansion.

## License

[Apache License 2.0](LICENSE).
