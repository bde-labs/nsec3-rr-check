"""Check one saved NSEC3 RDATA line."""

from __future__ import annotations

import re
import sys

# Assigned DNS type mnemonics, including meta-types.
_TYPES = {
    1: 'A', 2: 'NS', 3: 'MD', 4: 'MF', 5: 'CNAME', 6: 'SOA',
    7: 'MB', 8: 'MG', 9: 'MR', 10: 'NULL', 11: 'WKS', 12: 'PTR',
    13: 'HINFO', 14: 'MINFO', 15: 'MX', 16: 'TXT', 17: 'RP',
    18: 'AFSDB', 19: 'X25', 20: 'ISDN', 21: 'RT', 22: 'NSAP',
    23: 'NSAP-PTR', 24: 'SIG', 25: 'KEY', 26: 'PX', 27: 'GPOS',
    28: 'AAAA', 29: 'LOC', 30: 'NXT', 31: 'EID', 32: 'NIMLOC',
    33: 'SRV', 34: 'ATMA', 35: 'NAPTR', 36: 'KX', 37: 'CERT',
    38: 'A6', 39: 'DNAME', 40: 'SINK', 41: 'OPT', 42: 'APL',
    43: 'DS', 44: 'SSHFP', 45: 'IPSECKEY', 46: 'RRSIG', 47: 'NSEC',
    48: 'DNSKEY', 49: 'DHCID', 50: 'NSEC3', 51: 'NSEC3PARAM',
    52: 'TLSA', 53: 'SMIMEA', 54: 'DELEGPARAM', 55: 'HIP', 56: 'NINFO', 57: 'RKEY',
    58: 'TALINK', 59: 'CDS', 60: 'CDNSKEY', 61: 'OPENPGPKEY',
    62: 'CSYNC', 63: 'ZONEMD', 64: 'SVCB', 65: 'HTTPS', 66: 'DSYNC',
    67: 'HHIT', 68: 'BRID', 69: 'UNECE', 70: 'ISO',
    99: 'SPF', 100: 'UINFO', 101: 'UID', 102: 'GID', 103: 'UNSPEC',
    104: 'NID', 105: 'L32', 106: 'L64', 107: 'LP', 108: 'EUI48',
    109: 'EUI64', 128: 'NXNAME', 249: 'TKEY', 250: 'TSIG', 251: 'IXFR', 252: 'AXFR',
    253: 'MAILB', 254: 'MAILA', 255: '*', 256: 'URI', 257: 'CAA',
    258: 'AVC', 259: 'DOA', 260: 'AMTRELAY', 261: 'RESINFO',
    262: 'WALLET', 263: 'CLA', 264: 'IPN', 265: 'AIDISCA', 266: 'AIINDEX', 32768: 'TA', 32769: 'DLV',
    61440: 'DELEG',
}
_NAMES = {name: number for number, name in _TYPES.items()}
_USAGE = 'usage: nsec3-rr-check <file>\n'


def _number(token: str, digits: int, maximum: int) -> int | None:
    if not re.fullmatch('[0-9]{1,' + str(digits) + '}', token):
        return None
    number = int(token)
    return number if number <= maximum else None


def _next_length(token: str) -> int | None:
    if not re.fullmatch('[0-9A-Va-v]+', token) or len(token) % 8 not in (0, 2, 4, 5, 7):
        return None
    length = len(token) * 5 // 8
    if not 1 <= length <= 255:
        return None
    unused = len(token) * 5 % 8
    last = '0123456789ABCDEFGHIJKLMNOPQRSTUV'.find(token[-1].upper())
    if unused and last & ((1 << unused) - 1):
        return None
    return length


def _type(token: str) -> int | None:
    if token in _NAMES:
        return _NAMES[token]
    if token.startswith('TYPE'):
        return _number(token[4:], 5, 65535)
    return None


def _type_finding(number: int) -> str | None:
    if number == 0:
        return 'error type-zero'
    if number == 65535:
        return 'error reserved-type'
    if 65280 <= number <= 65534:
        return 'info private-type'
    if any(low <= number <= high for low, high in (
        (71, 98), (110, 127), (129, 248), (267, 32767),
        (32770, 61439), (61441, 65279),
    )):
        return 'info unknown-type-number'
    return None


def check(data: bytes) -> tuple[str, int]:
    if len(data) > 2048:
        return 'error too-large\n', 1
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return 'error bad-encoding\n', 1
    if '\0' in line:
        return 'error bad-encoding\n', 1
    if line.endswith('\r\n'):
        line = line[:-2]
    elif line.endswith(('\r', '\n')):
        line = line[:-1]
    if '\r' in line or '\n' in line:
        return 'error extra-line\n', 1
    tokens = [token for token in re.split('[ \t]+', line) if token]
    if tokens and re.fullmatch('[Nn][Ss][Ee][Cc]3', tokens[0]):
        tokens.pop(0)
    tokens += [''] * 5
    numbers = []
    for index, digits, maximum, error in (
        (0, 3, 255, 'bad-hash-alg'), (1, 3, 255, 'bad-flags'),
        (2, 5, 65535, 'bad-iterations'),
    ):
        number = _number(tokens[index], digits, maximum)
        if number is None:
            return 'error ' + error + '\n', 1
        numbers.append(number)
    algorithm, flags, iterations = numbers
    salt = tokens[3]
    if salt == '-':
        salt_length = 0
    elif re.fullmatch('[0-9A-Fa-f]{2,510}', salt) and len(salt) % 2 == 0:
        salt_length = len(salt) // 2
    else:
        return 'error bad-salt\n', 1
    next_length = _next_length(tokens[4])
    if next_length is None:
        return 'error bad-next-hash\n', 1
    names = []
    type_findings = []
    for token in tokens[5:-5]:
        number = _type(token)
        if number is None:
            type_findings.append('error unknown-type')
            break
        names.append(_TYPES.get(number, 'TYPE' + str(number)))
        finding = _type_finding(number)
        if finding:
            type_findings.append(finding)
    lines = [
        'hash-algorithm: ' + str(algorithm), 'flags: ' + str(flags),
        'iterations: ' + str(iterations), 'salt-octets: ' + str(salt_length),
        'next-hash-octets: ' + str(next_length),
        'types:' + (' ' + ' '.join(names) if names else ''),
    ]
    if algorithm == 0:
        lines.append('error reserved-hash')
    elif algorithm != 1:
        lines.append('info unknown-hash')
    if flags > 1:
        lines.append('error reserved-flag')
    if iterations:
        lines.append('error extra-iterations')
    if salt_length:
        lines.append('warning salt-present')
    if algorithm == 1 and next_length != 20:
        lines.append('error bad-sha1-length')
    lines.extend(type_findings)
    return '\n'.join(lines) + '\n', int(any(item.startswith('error ') for item in lines))


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 1 and args[0] in ('-h', '--help'):
        sys.stdout.write(_USAGE)
        return 0
    if len(args) != 1 or not args[0] or args[0].startswith('-') or any(c in args[0] for c in '\r\n\0'):
        sys.stderr.write('nsec3-rr-check: usage error\n')
        return 2
    try:
        with open(args[0], 'rb') as stream:
            data = stream.read(2049)
    except (OSError, ValueError):
        sys.stderr.write('nsec3-rr-check: unreadable\n')
        return 2
    output, status = check(data)
    sys.stdout.write(output)
    return status


if __name__ == '__main__':
    sys.exit(main())
