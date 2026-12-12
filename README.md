Check a saved NSEC3 RDATA line for malformed fields and notable values.

![Checks](https://github.com/bde-labs/nsec3-rr-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/nsec3-rr-check nsec3-rr-check samples/clean.txt
pipx install git+https://github.com/bde-labs/nsec3-rr-check
python3 -B -m nsec3_rr_check samples/clean.txt
```

The clean command prints:

```text
hash-algorithm: 1
flags: 0
iterations: 0
salt-octets: 0
next-hash-octets: 20
types: A
```

## What it checks

The tool validates the fields and type tokens in one saved line and reports errors, warnings, and informational findings. It does not print the salt or next hash. It exits 0 without errors, 1 for a finding marked as an error, and 2 for usage or file errors.

## Scope and non-goals

The tool does not hash a name, does not query DNS, and does not read NSEC3PARAM. It does not parse owner names, TTLs, classes, or bitmap windows. Parentheses and semicolons have no special syntax.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
