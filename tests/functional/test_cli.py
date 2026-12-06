import os
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
IPGREP = PROJECT_ROOT / "ipgrep"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


class IpGrepFunctionalTests(unittest.TestCase):
    def run_ipgrep(self, *args, input_text="", env=None):
        if not IPGREP.exists():
            self.fail("ipgrep is not built; run 'make' before the functional tests")

        process_env = os.environ.copy()
        if env:
            process_env.update(env)

        return subprocess.run(
            [str(IPGREP), *args],
            cwd=PROJECT_ROOT,
            input=input_text,
            text=True,
            capture_output=True,
            env=process_env,
        )

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stderr, "")

    def test_reads_stdin_and_reports_positions(self):
        result = self.run_ipgrep(
            input_text="src=192.168.1.10\ndst=10.1.2.3"
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:5:192.168.1.10\n"
            "2:5:10.1.2.3\n",
        )

    def test_reads_input_file(self):
        result = self.run_ipgrep(
            "-f", str(FIXTURES / "input.txt")
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:5:192.168.1.10\n"
            "2:5:10.1.2.3\n"
            "3:6:10.1.0.0/16\n",
        )

    def test_explicit_stdin_file_argument(self):
        result = self.run_ipgrep(
            "-f", "-", input_text="value=10.2.3.4\n"
        )

        self.assert_success(result)
        self.assertEqual(result.stdout, "1:7:10.2.3.4\n")

    def test_print_line_without_filter(self):
        result = self.run_ipgrep(
            "--print-line",
            input_text="src=192.168.1.10 protocol=tcp\n"
                       "status=ok\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:src=192.168.1.10 protocol=tcp\n",
        )

    def test_print_line_with_network_filter(self):
        result = self.run_ipgrep(
            "--print-line",
            "-n", "10.0.0.0/8",
            input_text="src=192.168.1.10\n"
                       "dst=10.1.2.3 protocol=tcp\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "2:dst=10.1.2.3 protocol=tcp\n",
        )

    def test_print_line_only_once_for_multiple_matches(self):
        result = self.run_ipgrep(
            "--print-line",
            input_text="src=10.1.2.3 dst=10.1.2.4\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:src=10.1.2.3 dst=10.1.2.4\n",
        )

    def test_print_line_with_filter_file(self):
        result = self.run_ipgrep(
            "--print-line",
            "-nf", str(FIXTURES / "network-filters.txt"),
            input_text="src=192.168.1.10 owner=api\n"
                       "dst=10.1.2.3 owner=db\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:src=192.168.1.10 owner=api\n"
            "2:dst=10.1.2.3 owner=db\n",
        )


    def test_invert_match_prints_only_lines_with_nonmatching_ips(self):
        result = self.run_ipgrep(
            "-v",
            "-n", "10.0.0.0/8",
            input_text="src=10.1.2.3 dst=192.168.1.10\n"
                       "src=172.16.0.4 dst=192.168.1.11\n"
                       "src=172.16.0.5 dst=10.2.3.4\n"
                       "status=ok\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "2:src=172.16.0.4 dst=192.168.1.11\n",
        )

    def test_invert_match_works_with_filter_file(self):
        result = self.run_ipgrep(
            "--invert-match",
            "-nf", str(FIXTURES / "network-filters.txt"),
            input_text="src=192.168.1.10 owner=api\n"
                       "dst=172.16.0.4 owner=cache\n",
        )

        self.assert_success(result)
        self.assertEqual(result.stdout, "2:dst=172.16.0.4 owner=cache\n")

    def test_invert_match_matches_list_trie_and_radix_modes(self):
        args = (
            "-v",
            "-n", "10.0.0.0/8,192.168.1.0/24",
        )
        input_text = (
            "src=10.1.2.3 dst=192.168.1.10\n"
            "src=172.16.0.4 dst=172.16.0.5\n"
            "status=ok\n"
        )

        list_result = self.run_ipgrep(*args, input_text=input_text)
        trie_result = self.run_ipgrep(
            *args, input_text=input_text, env={"IPGREP_USE_TRIE": "1"}
        )
        radix_result = self.run_ipgrep(
            *args, input_text=input_text, env={"IPGREP_USE_RADIX": "1"}
        )

        self.assert_success(list_result)
        self.assert_success(trie_result)
        self.assert_success(radix_result)
        self.assertEqual(list_result.stdout,
                         "2:src=172.16.0.4 dst=172.16.0.5\n")
        self.assertEqual(trie_result.stdout, list_result.stdout)
        self.assertEqual(radix_result.stdout, list_result.stdout)

    def test_invert_match_requires_network_filter(self):
        result = self.run_ipgrep(
            "-v",
            input_text="src=172.16.0.4\n",
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("requires -n or -nf", result.stderr)

    def test_invert_match_is_incompatible_with_subnet_mode(self):
        result = self.run_ipgrep(
            "-v",
            "-s", "10.0.0.0/8",
            input_text="route 10.0.0.0/8\n",
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("incompatible with -s", result.stderr)

    def test_inline_network_filter(self):
        result = self.run_ipgrep(
            "-n", "10.0.0.0/8",
            input_text="src=192.168.1.10\n"
                        "dst=10.1.2.3\n"
                        "cidr=10.1.0.0/16\n",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "2:5:10.1.2.3\n"
            "3:6:10.1.0.0/16\n",
        )

    def test_filter_file(self):
        result = self.run_ipgrep(
            "-f", str(FIXTURES / "input.txt"),
            "-nf", str(FIXTURES / "network-filters.txt"),
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:5:192.168.1.10\n"
            "2:5:10.1.2.3\n"
            "3:6:10.1.0.0/16\n",
        )

    def test_network_filter_uses_detected_address(self):
        result = self.run_ipgrep(
            "-n", "172.16.4.12/30",
            input_text="value=172.16.4.12/24\n",
        )

        self.assert_success(result)
        self.assertEqual(result.stdout, "1:7:172.16.4.12/24\n")

    def test_subnet_coverage_reports_matches_and_uncovered_targets(self):
        result = self.run_ipgrep(
            "-f", str(FIXTURES / "routes.txt"),
            "-s", "10.1.0.2,172.16.4.0/24,10.2.0.0/16",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "M,1,7:10.1.0.0/16\n"
            "M,2,7:172.16.4.0/24\n"
            "U,10.2.0.0/16\n",
        )

    def test_print_line_subnet_mode_preserves_unmatched_targets(self):
        result = self.run_ipgrep(
            "--print-line",
            "-f", str(FIXTURES / "routes.txt"),
            "-s", "10.1.0.2,172.16.4.0/24,10.2.0.0/16",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "M,1:route 10.1.0.0/16\n"
            "M,2:route 172.16.4.0/24\n"
            "U,10.2.0.0/16\n",
        )

    def test_print_line_from_stdin_without_trailing_newline(self):
        result = self.run_ipgrep(
            "--print-line",
            input_text="final line address=10.1.2.3",
        )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:final line address=10.1.2.3\n",
        )

    def test_print_line_rejects_lines_longer_than_limit(self):
        result = self.run_ipgrep(
            "--print-line",
            input_text="x" * 4097,
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("input line exceeds 4096 bytes", result.stderr)

    def test_trie_mode_matches_list_mode(self):
        args = (
            "-f", str(FIXTURES / "input.txt"),
            "-n", "10.0.0.0/8,192.168.1.0/24",
        )
        list_result = self.run_ipgrep(*args)
        trie_result = self.run_ipgrep(*args, env={"IPGREP_USE_TRIE": "1"})

        self.assert_success(list_result)
        self.assert_success(trie_result)
        self.assertEqual(trie_result.stdout, list_result.stdout)

    def test_radix_mode_matches_list_and_trie_modes(self):
        args = (
            "-f", str(FIXTURES / "input.txt"),
            "-n", "10.0.0.0/8,10.1.0.0/16,192.168.1.0/24,192.168.1.10",
        )
        list_result = self.run_ipgrep(*args)
        trie_result = self.run_ipgrep(*args, env={"IPGREP_USE_TRIE": "1"})
        radix_result = self.run_ipgrep(*args, env={"IPGREP_USE_RADIX": "1"})

        self.assert_success(list_result)
        self.assert_success(trie_result)
        self.assert_success(radix_result)
        self.assertEqual(trie_result.stdout, list_result.stdout)
        self.assertEqual(radix_result.stdout, list_result.stdout)

    def test_radix_handles_specific_prefixes_inserted_before_parents(self):
        args = (
            "-f", str(FIXTURES / "input.txt"),
            "-n", "192.168.1.10,10.1.0.0/16,192.168.0.0/16,10.0.0.0/8",
        )
        list_result = self.run_ipgrep(*args)
        radix_result = self.run_ipgrep(*args, env={"IPGREP_USE_RADIX": "1"})

        self.assert_success(list_result)
        self.assert_success(radix_result)
        self.assertEqual(radix_result.stdout, list_result.stdout)

    def test_match_can_cross_read_buffer_boundary(self):
        input_text = "x" * 4094 + "10.0.0.1\n"
        result = self.run_ipgrep(input_text=input_text)

        self.assert_success(result)
        self.assertEqual(result.stdout, "1:4095:10.0.0.1\n")

    def test_invalid_filter_returns_error(self):
        result = self.run_ipgrep(
            "-n", "10.0.0.0/33", input_text="value=10.0.0.1\n"
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Invalid IP/CIDR input", result.stderr)

    def test_network_and_subnet_filters_are_mutually_exclusive(self):
        result = self.run_ipgrep(
            "-n", "10.0.0.0/8",
            "-s", "10.0.0.0/8",
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Usage:", result.stderr)

    def test_filter_file_is_read_as_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            filter_path = Path(directory) / "filters.txt"
            filter_path.write_text("192.168.0.0/16, 10.0.0.0/8\n")

            result = self.run_ipgrep(
                "-f", str(FIXTURES / "input.txt"),
                "-nf", str(filter_path),
            )

        self.assert_success(result)
        self.assertEqual(
            result.stdout,
            "1:5:192.168.1.10\n"
            "2:5:10.1.2.3\n"
            "3:6:10.1.0.0/16\n",
        )


if __name__ == "__main__":
    unittest.main()
