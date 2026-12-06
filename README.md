# ipgrep

`ipgrep` scans text or packet/log files for IPv4 addresses and reports each
match with its line number and character position. It provides two different
ways to match networks:

- **Network matching (`-n` or `-nf`)** filters individual IPv4 addresses. You
  provide one or more IP addresses or CIDR networks, and `ipgrep` prints a
  detected address when that address belongs to one of the configured
  networks. For example, filtering with `10.0.0.0/8` matches `10.24.3.7`.
  This mode treats the detected value as a host address; if the input contains
  `10.24.3.7/24`, only `10.24.3.7` is used for the lookup.

- **Subnet matching (`-s`)** compares CIDR ranges with other CIDR ranges. You
  provide subnets to look for, and `ipgrep` reports an input CIDR when it
  covers one or more requested subnets. It emits an `M` record for each
  matching input CIDR and a `U` record for every requested subnet that was not
  covered. This mode is useful for checking whether a route or address-range
  file contains coverage for a set of required subnets.

In short, `-n`/`-nf` answers “does this detected address belong to one of my
networks?”, while `-s` answers “does this detected subnet cover one of my
target subnets?”.

## Build

```sh
make
```

This creates the `ipgrep` executable.

## Usage

```sh
./ipgrep [--print-line] [-v|--invert-match] [-f <input-file>] [-n <ip-or-cidr>[,<ip-or-cidr>...] | -nf <cidr-file> | -s <cidr>[,<cidr>...]]
```

If `-f` is omitted, input is read from standard input. `-f -` is also
accepted as an explicit standard-input argument. If neither `-n` nor `-nf`
is supplied, every detected IPv4 address is printed.

Use `--print-line` to print the complete input line containing a match rather
than the detected IP/CIDR. Matching lines are printed once, even if a line
contains multiple matching addresses. Lines are limited to 4096 bytes in this
mode. The option works with unfiltered input, `-n`, `-nf`, and `-s`.

Use `-v` or `--invert-match` with `-n` or `-nf` to print complete lines that
contain at least one valid IPv4 address, but contain no address belonging to
the configured network filter. Inverted matching is line-oriented and implies
`--print-line`. Lines without any detected IPv4 address are not printed, and a
line is excluded if even one of its detected addresses matches the filter.
The option is mutually exclusive with `-s` and cannot be used without `-n` or
`-nf`.

For example, with this input:

```text
src=10.1.2.3 dst=192.168.1.10
src=172.16.0.4 dst=192.168.1.11
status=ok
```

this command:

```sh
./ipgrep -v -n 10.0.0.0/8 -f traffic.log
```

prints:

```text
2:src=172.16.0.4 dst=192.168.1.11
```

For ordinary matching, line output is written as:

```text
<line-number>:<input-line>
```

In subnet mode, matching source lines are written as `M` records:

```text
M,<line-number>:<input-line>
```

Uncovered subnet targets are still written as `U` records because they do not
correspond to a source input line.

Use `-n` for an inline filter list. It may contain:

- A single IPv4 address, treated as `/32`.
- A CIDR range such as `192.168.10.0/24`.
- Multiple addresses or ranges separated by commas.

Use `-nf` when the filter list is stored in a file. The two options are
mutually exclusive.

By default, filtering uses the existing CIDR-list lookup. Set
`IPGREP_USE_TRIE=1` to build an uncompressed binary trie once and use
trie-based lookups:

```sh
IPGREP_USE_TRIE=1 ./ipgrep -f capture.txt -n 192.168.10.0/24
```

The values `true`, `yes`, and `on` also enable trie mode. Any other value, or
an unset variable, keeps the list-based lookup.

Set `IPGREP_USE_RADIX=1` to use a compressed binary radix trie (also known as
a Patricia trie):

```sh
IPGREP_USE_RADIX=1 ./ipgrep -f capture.txt -n 192.168.10.0/24
```

The radix selector accepts the same `1`, `true`, `yes`, and `on` values. If
both `IPGREP_USE_RADIX` and `IPGREP_USE_TRIE` are enabled, radix mode takes
precedence.

The filter file must be smaller than 1 MiB (1,048,576 bytes).

Examples:

```sh
./ipgrep -f capture.log -n 192.168.10.45
./ipgrep -f capture.log -n 192.168.10.0/24
./ipgrep -f capture.log -n '192.168.10.0/24,10.240.12.0/24,172.16.4.12'
./ipgrep -f capture.log -nf cidr-ranges.txt
```

For a filter file, entries may be written one per line or separated by
commas. Whitespace is ignored, so this is valid:

```text
10.2.3.4/30, 10.2.3.12/29,
10.2.3.32/28
10.2.3.48/28
```

The program exits with an error if the `-n` value or `-nf` file contains an
invalid IPv4 address or CIDR range. CIDR prefixes must be between `0` and
`32`. The `-n` and `-nf` options are mutually exclusive.

Use `-s` for CIDR coverage mode. Its comma-separated values are the subnets
to find in the input. A plain IP is treated as a `/32`. Each CIDR detected in
the input file is reported when it covers at least one `-s` value. `-s` is
mutually exclusive with `-n` and `-nf`.

Coverage output is written as:

```text
M,<line>,<position>:<file-cidr>
```

After the input is processed, each requested subnet that was not covered is
written as a normalized CIDR:

```text
U,<input-cidr>
```

For example:

```sh
./ipgrep -f routes.txt -s '10.1.0.0/16,10.1.0.2,172.16.4.0/24'
```

A file CIDR that covers multiple requested subnets produces one `M` record;
all covered subnets are marked so only uncovered values produce `U` records.

## CIDR matching semantics

Configured filters are treated as networks. A detected address is matched
using its raw IPv4 address, even if the text includes a CIDR suffix.

For example:

```text
Filter: 172.16.4.12/30
Input:  172.16.4.12/24
Result: match
```

The detected token contributes the address `172.16.4.12`; its `/24` suffix is
not used as the lookup mask. Conversely:

```text
Filter: 172.16.4.0/30
Input:  172.16.4.12/24
Result: no match
```

This is host-address filtering, not CIDR-range comparison. In standard CIDR
notation, `172.16.4.12/24` normalizes to the network `172.16.4.0/24`; the
`-n` and `-nf` modes do not use that range for matching. The separate `-s`
mode performs CIDR-to-CIDR coverage checks as described above.

## Output

Each matching address is printed as:

```text
line:position:address
```

Line and position numbers are 1-based. For example:

```text
33:42:10.240.12.102
```

The matcher also understands tcpdump-style endpoint text, such as:

```text
192.168.10.45.49152 > 10.240.12.102.8080
```

In this case, `192.168.10.45` and `10.240.12.102` are treated as the IP
addresses; the port suffixes are not included in the matches.

## Project structure

- `main.c` — command-line handling, file streaming, line/position tracking,
  and output.
- `ip_matcher.c/.h` — character-by-character IPv4 and CIDR token matcher.
- `ip_cidr.c/.h` — shared CIDR parsing, normalization, list management, and
  range membership checks.
- `ip_cidr_trie.c/.h` — separate binary-trie construction and numeric IPv4
  lookup. It accepts parsed `ip_cidr_t` values and does not parse text while
  inserting entries.
- `ip_cidr_radix.c/.h` — compressed binary-radix construction and numeric
  IPv4 lookup. It stores prefix paths compactly while preserving the same
  address-membership semantics as the list and binary-trie backends.
- `ip_cidr_store.c/.h` — common function-pointer dispatch layer selecting the
  list, binary-trie, or radix storage and lookup backend.
- `Makefile` — build and cleanup targets.

CIDR text parsing is separated from storage. The parser emits normalized
`ip_cidr_t` values through an insertion callback, and the selected store
backend receives those values through its common insert operation.

The trie and radix modules are compiled with the application and are selected
at runtime by `IPGREP_USE_TRIE` or `IPGREP_USE_RADIX`. Without either variable,
the existing list-based lookup path is used unchanged.

## Cleanup

```sh
make clean
```
