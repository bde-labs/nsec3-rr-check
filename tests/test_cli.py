import subprocess
import sys
import unittest

from nsec3_rr_check.cli import check, main


BASE = '1 0 0 - ' + '0' * 32
EMPTY = ('hash-algorithm: 1\nflags: 0\niterations: 0\nsalt-octets: 0\n'
         'next-hash-octets: 20\ntypes:\n')


class CheckTests(unittest.TestCase):
    def verify(self, line, output, status=1):
        self.assertEqual(check(line.encode('utf-8')), (output, status))

    def test_required_fields(self):
        cases = [('', 'bad-hash-alg'), ('256', 'bad-hash-alg'), ('+1', 'bad-hash-alg'),
                 ('0000', 'bad-hash-alg'), ('1', 'bad-flags'), ('1 256', 'bad-flags'),
                 ('1 0', 'bad-iterations'), ('1 0 65536', 'bad-iterations'),
                 ('1 0 000000', 'bad-iterations'), ('1 0 ١', 'bad-iterations'),
                 ('1 0 0', 'bad-salt'), ('1 0 0 a', 'bad-salt'),
                 ('1 0 0 ' + 'a' * 512, 'bad-salt'), ('1 0 0 --', 'bad-salt'),
                 ('1 0 0 -', 'bad-next-hash'), ('1 0 0 aa bb ' + '0' * 32, 'bad-next-hash')]
        for line, error in cases:
            with self.subTest(line=line):
                self.verify(line, 'error ' + error + '\n')

    def test_input_envelope(self):
        for data, error in [(b'A' * 2049, 'too-large'), (b'A' * 2048, 'bad-hash-alg'),
                            (b'\0', 'bad-encoding'), (b'\xff', 'bad-encoding'),
                            (b'1\n\n', 'extra-line')]:
            self.assertEqual(check(data), ('error ' + error + '\n', 1))
        for end in ('\n', '\r\n', '\r', ''):
            self.verify(BASE + end, EMPTY, 0)
        for line in ('\f1', '\v1', '\u20281', '  ', 'NSEC3', 'owner ' + BASE, 'NSEK3 ' + BASE):
            self.verify(line, 'error bad-hash-alg\n')

    def test_next_hash(self):
        for token in ('W' * 32, '00=', '0', '000', '0' * 33, '01', '0' * 410):
            self.verify('1 0 0 - ' + token, 'error bad-next-hash\n')
        self.verify('1 0 0 - 00', EMPTY.replace('octets: 20', 'octets: 1') + 'error bad-sha1-length\n')
        for token, length in [('00', 1), ('0' * 408, 255)]:
            result, status = check(('2 0 0 - ' + token).encode())
            self.assertEqual(status, 0)
            self.assertIn('next-hash-octets: ' + str(length) + '\n', result)
            self.assertTrue(result.endswith('info unknown-hash\n'))
        self.verify('nSeC3 1  0 00000 - ' + '0' * 16 + 'a' * 16, EMPTY, 0)

    def test_findings(self):
        self.verify('0 2 3 ab 00 TYPE0 TYPE71',
                    'hash-algorithm: 0\nflags: 2\niterations: 3\nsalt-octets: 1\n'
                    'next-hash-octets: 1\ntypes: TYPE0 TYPE71\nerror reserved-hash\n'
                    'error reserved-flag\nerror extra-iterations\nwarning salt-present\n'
                    'error type-zero\ninfo unknown-type-number\n')
        for line, field, finding, status in [
            ('000 0 0 - ' + '0' * 32, 'hash-algorithm: 0', 'error reserved-hash', 1),
            ('1 001 0 - ' + '0' * 32, 'flags: 1', None, 0),
            ('1 0 0 ' + 'a' * 510 + ' ' + '0' * 32, 'salt-octets: 255', 'warning salt-present', 0),
        ]:
            result, actual = check(line.encode())
            self.assertEqual(actual, status)
            self.assertIn(field + '\n', result)
            if finding:
                self.assertIn(finding + '\n', result)

    def test_types(self):
        for token in ('a', 'type1', 'TYPE65536', '('):
            self.verify(BASE + ' ' + token, EMPTY + 'error unknown-type\n')
        for token, rendered, findings, status in [
            ('TYPE00001', 'A', '', 0), ('TYPE0 TYPE0', 'TYPE0 TYPE0', 'error type-zero\n' * 2, 1),
            ('TYPE65535', 'TYPE65535', 'error reserved-type\n', 1),
            ('TYPE65280', 'TYPE65280', 'info private-type\n', 0),
            ('TYPE71 TYPE71', 'TYPE71 TYPE71', 'info unknown-type-number\n' * 2, 0),
            ('* A A OPT TKEY HHIT BRID NXNAME', '* A A OPT TKEY HHIT BRID NXNAME', '', 0),
            ('A FOO MX', 'A', 'error unknown-type\n', 1),
            ('A ; note', 'A', 'error unknown-type\n', 1),
        ]:
            self.verify(BASE + ' ' + token, EMPTY.replace('types:\n', 'types: ' + rendered + '\n') + findings, status)


class CommandTests(unittest.TestCase):
    def call(self, module, *args):
        return subprocess.run([sys.executable, '-B', '-m', module, *args], capture_output=True)

    def test_arguments(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            for flag in ('-h', '--help'):
                result = self.call(module, flag)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'usage: nsec3-rr-check <file>\n', b''))
            for args in [(), ('a', 'b'), ('--bad',), ('',), ('-',), ('a\nb',), ('a\rb',)]:
                result = self.call(module, *args)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))
            for path in ('missing-file-for-test', 'samples'):
                result = self.call(module, path)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: unreadable\n'))

    def test_samples_and_entrypoints(self):
        expected = [(b'1 0', (EMPTY.replace('types:\n', 'types: A\n')).encode(), 0),
                    (b'1 1', (EMPTY.replace('iterations: 0', 'iterations: 1').replace('salt-octets: 0', 'salt-octets: 1') + 'error extra-iterations\nwarning salt-present\n').encode(), 1)]
        for path, (_, output, status) in zip(('samples/clean.txt', 'samples/failing.txt'), expected):
            for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
                result = self.call(module, path)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (status, output, b''))


class NamedTests(CheckTests):
    def test_exact_2048(self):
        self.verify('A' * 2048, 'error bad-hash-alg\n', 1)

    def test_form_feed(self):
        self.verify('\f1', 'error bad-hash-alg\n', 1)

    def test_vertical_tab(self):
        self.verify('\v1', 'error bad-hash-alg\n', 1)

    def test_line_separator(self):
        self.verify('\u20281', 'error bad-hash-alg\n', 1)

    def test_whitespace_only(self):
        self.verify('  ', 'error bad-hash-alg\n', 1)

    def test_only_nsec3(self):
        self.verify('NSEC3', 'error bad-hash-alg\n', 1)

    def test_owner_not_rdata(self):
        self.verify('owner ' + BASE, 'error bad-hash-alg\n', 1)

    def test_kelvin(self):
        self.verify('NSEK3 ' + BASE, 'error bad-hash-alg\n', 1)

    def test_hash_256(self):
        self.verify('256', 'error bad-hash-alg\n', 1)

    def test_hash_plus(self):
        self.verify('+1', 'error bad-hash-alg\n', 1)

    def test_hash_four_digits(self):
        self.verify('0000', 'error bad-hash-alg\n', 1)

    def test_hash_word(self):
        self.verify('word', 'error bad-hash-alg\n', 1)

    def test_missing_flags(self):
        self.verify('1', 'error bad-flags\n', 1)

    def test_flags_256(self):
        self.verify('1 256', 'error bad-flags\n', 1)

    def test_missing_iterations(self):
        self.verify('1 0', 'error bad-iterations\n', 1)

    def test_iterations_65536(self):
        self.verify('1 0 65536', 'error bad-iterations\n', 1)

    def test_iterations_six_digits(self):
        self.verify('1 0 000000', 'error bad-iterations\n', 1)

    def test_unicode_digit(self):
        self.verify('1 0 ١', 'error bad-iterations\n', 1)

    def test_missing_salt(self):
        self.verify('1 0 0', 'error bad-salt\n', 1)

    def test_salt_odd(self):
        self.verify('1 0 0 a', 'error bad-salt\n', 1)

    def test_salt_256(self):
        self.verify('1 0 0 ' + 'a' * 512, 'error bad-salt\n', 1)

    def test_salt_dashdash(self):
        self.verify('1 0 0 --', 'error bad-salt\n', 1)

    def test_missing_next(self):
        self.verify('1 0 0 -', 'error bad-next-hash\n', 1)

    def test_salt_split(self):
        self.verify('1 0 0 aa bb ' + '0' * 32, 'error bad-next-hash\n', 1)

    def test_letter_w(self):
        self.verify('1 0 0 - ' + 'W' * 32, 'error bad-next-hash\n', 1)

    def test_pad(self):
        self.verify('1 0 0 - ' + '00=', 'error bad-next-hash\n', 1)

    def test_one_char(self):
        self.verify('1 0 0 - ' + '0', 'error bad-next-hash\n', 1)

    def test_nonzero_bits(self):
        self.verify('1 0 0 - ' + '01', 'error bad-next-hash\n', 1)

    def test_len_256(self):
        self.verify('1 0 0 - ' + '0' * 410, 'error bad-next-hash\n', 1)

    def test_quantum_3(self):
        self.verify('1 0 0 - ' + '000', 'error bad-next-hash\n', 1)

    def test_quantum_33(self):
        self.verify('1 0 0 - ' + '0' * 33, 'error bad-next-hash\n', 1)

    def test_trailing_lf(self):
        self.verify(BASE + '\n', EMPTY, 0)

    def test_trailing_crlf(self):
        self.verify(BASE + '\r\n', EMPTY, 0)

    def test_trailing_cr(self):
        self.verify(BASE + '\r', EMPTY, 0)

    def test_nsec3_any_case(self):
        self.verify('nSeC3 ' + BASE, EMPTY, 0)

    def test_iterations_00000(self):
        self.verify('1 0 00000 - ' + '0' * 32, EMPTY, 0)

    def test_salt_empty(self):
        self.verify(BASE, EMPTY, 0)

    def test_lower_next_hash(self):
        self.verify('1 0 0 - ' + '0' * 16 + 'a' * 16, EMPTY, 0)

    def test_double_space(self):
        self.verify('1  0 0 - ' + '0' * 32, EMPTY, 0)

    def test_too_large(self):
        self.assertEqual(check(b'A' * 2049), ('error too-large\n', 1))

    def test_nul_byte(self):
        self.assertEqual(check(b'\0'), ('error bad-encoding\n', 1))

    def test_bad_utf8(self):
        self.assertEqual(check(b'\xff'), ('error bad-encoding\n', 1))

    def test_extra_line(self):
        self.assertEqual(check(b'1\n\n'), ('error extra-line\n', 1))

    def test_lower_type(self):
        self.verify(BASE + ' a', EMPTY + 'error unknown-type\n', 1)

    def test_type_lowercase_keyword(self):
        self.verify(BASE + ' type1', EMPTY + 'error unknown-type\n', 1)

    def test_type_too_big(self):
        self.verify(BASE + ' TYPE65536', EMPTY + 'error unknown-type\n', 1)

    def test_paren(self):
        self.verify(BASE + ' (', EMPTY + 'error unknown-type\n', 1)

    def test_type_form(self):
        self.verify(BASE + ' TYPE00001', EMPTY.replace('types:\n', 'types: A\n'), 0)

    def test_type_zero(self):
        self.verify(BASE + ' TYPE0', EMPTY.replace('types:\n', 'types: TYPE0\n') + 'error type-zero\n', 1)

    def test_type_65535(self):
        self.verify(BASE + ' TYPE65535', EMPTY.replace('types:\n', 'types: TYPE65535\n') + 'error reserved-type\n', 1)

    def test_private_type(self):
        self.verify(BASE + ' TYPE65280', EMPTY.replace('types:\n', 'types: TYPE65280\n') + 'info private-type\n', 0)

    def test_unassigned_type(self):
        self.verify(BASE + ' TYPE71', EMPTY.replace('types:\n', 'types: TYPE71\n') + 'info unknown-type-number\n', 0)

    def test_star(self):
        self.verify(BASE + ' *', EMPTY.replace('types:\n', 'types: *\n'), 0)

    def test_duplicate(self):
        self.verify(BASE + ' A A', EMPTY.replace('types:\n', 'types: A A\n'), 0)

    def test_unknown_stops(self):
        self.verify(BASE + ' A FOO MX', EMPTY.replace('types:\n', 'types: A\n') + 'error unknown-type\n', 1)

    def test_meta_names(self):
        self.verify(BASE + ' OPT TKEY', EMPTY.replace('types:\n', 'types: OPT TKEY\n'), 0)

    def test_duplicate_type_zero(self):
        self.verify(BASE + ' TYPE0 TYPE0', EMPTY.replace('types:\n', 'types: TYPE0 TYPE0\n') + 'error type-zero\nerror type-zero\n', 1)

    def test_duplicate_unassigned(self):
        self.verify(BASE + ' TYPE71 TYPE71', EMPTY.replace('types:\n', 'types: TYPE71 TYPE71\n') + 'info unknown-type-number\ninfo unknown-type-number\n', 0)

    def test_semicolon(self):
        self.verify(BASE + ' A ; note', EMPTY.replace('types:\n', 'types: A\n') + 'error unknown-type\n', 1)

    def test_flags_001(self):
        self.verify('1 001 0 - ' + '0' * 32, EMPTY.replace('flags: 0', 'flags: 1'), 0)

    def test_opt_out(self):
        self.verify('1 1 0 - ' + '0' * 32, EMPTY.replace('flags: 0', 'flags: 1'), 0)

    def test_hash_000(self):
        self.verify('000 0 0 - ' + '0' * 32, EMPTY.replace('hash-algorithm: 1', 'hash-algorithm: 0') + 'error reserved-hash\n', 1)

    def test_unknown_hash(self):
        self.verify('2 0 0 - ' + '0' * 32, EMPTY.replace('hash-algorithm: 1', 'hash-algorithm: 2') + 'info unknown-hash\n', 0)

    def test_unknown_hash_short(self):
        self.verify('2 0 0 - 00', EMPTY.replace('hash-algorithm: 1', 'hash-algorithm: 2').replace('octets: 20', 'octets: 1') + 'info unknown-hash\n', 0)

    def test_one_octet(self):
        self.verify('2 0 0 - 00', EMPTY.replace('hash-algorithm: 1', 'hash-algorithm: 2').replace('octets: 20', 'octets: 1') + 'info unknown-hash\n', 0)

    def test_len_255(self):
        self.verify('2 0 0 - ' + '0' * 408, EMPTY.replace('hash-algorithm: 1', 'hash-algorithm: 2').replace('octets: 20', 'octets: 255') + 'info unknown-hash\n', 0)

    def test_sha1_short(self):
        self.verify('1 0 0 - 00', EMPTY.replace('octets: 20', 'octets: 1') + 'error bad-sha1-length\n', 1)

    def test_flags_2(self):
        self.verify('1 2 0 - ' + '0' * 32, EMPTY.replace('flags: 0', 'flags: 2') + 'error reserved-flag\n', 1)

    def test_extra_iterations(self):
        self.verify('1 0 1 - ' + '0' * 32, EMPTY.replace('iterations: 0', 'iterations: 1') + 'error extra-iterations\n', 1)

    def test_salt_warning(self):
        self.verify('1 0 0 aa ' + '0' * 32, EMPTY.replace('salt-octets: 0', 'salt-octets: 1') + 'warning salt-present\n', 0)

    def test_salt_255(self):
        self.verify('1 0 0 ' + 'a' * 510 + ' ' + '0' * 32, EMPTY.replace('salt-octets: 0', 'salt-octets: 255') + 'warning salt-present\n', 0)

    def test_finding_order(self):
        self.test_findings()

    def test_added_mnemonics(self):
        for number, name in [(54, 'DELEGPARAM'), (69, 'UNECE'), (70, 'ISO'),
                             (265, 'AIDISCA'), (266, 'AIINDEX'), (61440, 'DELEG')]:
            for token in (name, 'TYPE' + str(number)):
                with self.subTest(token=token):
                    self.verify(BASE + ' ' + token, EMPTY.replace('types:\n', 'types: ' + name + '\n'), 0)



class NamedCommandTests(CommandTests):
    def test_help_short(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('-h',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'usage: nsec3-rr-check <file>\n', b''))

    def test_help_long(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('--help',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'usage: nsec3-rr-check <file>\n', b''))

    def test_no_args(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *())
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_two_args(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('a', 'b'))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_unknown_flag(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('--bad',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_empty_arg(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_dash_path(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('-',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_newline_arg(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('a\nb',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_cr_arg(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, *('a\rb',))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: usage error\n'))

    def test_nul_arg(self):
        class Stream:
            def __init__(self):
                self.text = ''
            def write(self, text):
                self.text += text
        old_argv, old_stdout, old_stderr = sys.argv, sys.stdout, sys.stderr
        out, err = Stream(), Stream()
        try:
            sys.argv, sys.stdout, sys.stderr = ['nsec3-rr-check', 'a\0b'], out, err
            status = main()
        finally:
            sys.argv, sys.stdout, sys.stderr = old_argv, old_stdout, old_stderr
        self.assertEqual((status, out.text, err.text), (2, '', 'nsec3-rr-check: usage error\n'))

    def test_missing_path(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, 'missing-file-for-test')
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: unreadable\n'))

    def test_directory(self):
        for module in ('nsec3_rr_check', 'nsec3_rr_check.cli'):
            result = self.call(module, 'samples')
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec3-rr-check: unreadable\n'))

    def test_module_package(self):
        self.test_samples_and_entrypoints()

    def test_module_cli(self):
        self.test_samples_and_entrypoints()

    def test_clean_sample(self):
        self.test_samples_and_entrypoints()

    def test_samples(self):
        self.test_samples_and_entrypoints()


if __name__ == '__main__':
    unittest.main()
