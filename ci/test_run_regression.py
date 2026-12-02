"""Check isolation of stateful go-ftw identities without changing assertions."""

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from run_regression import (
    MARKER_RACE,
    RATE_LIMIT_IDENTITIES,
    SUITES,
    prepare_suites,
    run_corpus,
    run_ftw,
    run_suite,
)


class RegressionIsolationTests(unittest.TestCase):
    def copy_rate_limit_fixtures(self, source: Path) -> None:
        for name in RATE_LIMIT_IDENTITIES:
            original = SUITES / "wordpress-hardening-plugin" / name
            destination = source / "wordpress-hardening-plugin" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, destination)

    def test_all_configured_fixtures_are_prepared_once(self):
        count = sum(map(len, RATE_LIMIT_IDENTITIES.values()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target = root / "source", root / "output"
            self.copy_rate_limit_fixtures(source)
            prepare_suites(source, target,
                           [f"198.18.0.{n}" for n in range(1, count + 1)])
            self.assertEqual(set(RATE_LIMIT_IDENTITIES),
                             {path.name for path in target.rglob("*.yaml")})

    def test_missing_configured_fixture_fails_closed(self):
        count = sum(map(len, RATE_LIMIT_IDENTITIES.values()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target = root / "source", root / "output"
            self.copy_rate_limit_fixtures(source)
            (source / "wordpress-hardening-plugin/9522510.yaml").unlink()
            with self.assertRaisesRegex(ValueError, "missing rate-limit fixture.*9522510.yaml"):
                prepare_suites(source, target,
                               [f"198.18.0.{n}" for n in range(1, count + 1)])
            self.assertFalse(target.exists())

    def test_duplicate_configured_fixture_fails_closed(self):
        count = sum(map(len, RATE_LIMIT_IDENTITIES.values()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target = root / "source", root / "output"
            self.copy_rate_limit_fixtures(source)
            shutil.copyfile(source / "wordpress-hardening-plugin/9522510.yaml",
                            source / "9522510.yaml")
            with self.assertRaisesRegex(ValueError, "duplicate rate-limit fixture.*9522510.yaml"):
                prepare_suites(source, target,
                               [f"198.18.0.{n}" for n in range(1, count + 1)])
            self.assertFalse(target.exists())

    def test_fresh_run_preserves_stages_and_assertions(self):
        count = sum(map(len, RATE_LIMIT_IDENTITIES.values()))
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory) / "first", Path(directory) / "second"
            prepare_suites(SUITES, first, [f"198.18.0.{n}" for n in range(1, count + 1)])
            prepare_suites(SUITES, second, [f"198.18.1.{n}" for n in range(1, count + 1)])
            threshold = Path("wordpress-hardening-plugin/9522412.yaml")
            original = (SUITES / threshold).read_text()
            a, b = (first / threshold).read_text(), (second / threshold).read_text()
            self.assertEqual(6, a.count("X-Forwarded-For: 198.18.0.3"))
            self.assertEqual(6, b.count("X-Forwarded-For: 198.18.1.3"))
            self.assertNotIn("203.0.113.77", a + b)
            self.assertEqual(original.count('log_contains: id "9522412"'),
                             a.count('log_contains: id "9522412"'))
            self.assertEqual(original.count('no_log_contains: id "9522412"'),
                             b.count('no_log_contains: id "9522412"'))
            self.assertEqual((SUITES / "wordpress-hardening-plugin/9522113.yaml").read_text(),
                             (first / "wordpress-hardening-plugin/9522113.yaml").read_text())

    def test_missing_identity_fails_closed(self):
        count = sum(map(len, RATE_LIMIT_IDENTITIES.values()))
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            self.copy_rate_limit_fixtures(source)
            fixture = source / "wordpress-hardening-plugin/9522412.yaml"
            fixture.write_text("tests: []\n")
            with self.assertRaisesRegex(ValueError, "missing X-Forwarded-For"):
                prepare_suites(source, Path(directory) / "output",
                               [f"198.18.0.{n}" for n in range(1, count + 1)])

    def test_address_count_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            ValueError, "one fresh address"
        ):
            prepare_suites(SUITES, Path(directory), [])

    def test_failed_stage_is_failure_even_when_ftw_exits_zero(self):
        results = [type("Result", (), {"stdout": "ftw/check: checked 50 files\n"})(),
                   type("Result", (), {"stdout": "💥 9522412-1 failed in 10ms\n"
                                               "🎉 All tests successful!\n"})()]
        with (tempfile.TemporaryDirectory() as directory,
              patch("run_regression.subprocess.run", side_effect=results),
              self.assertRaisesRegex(RuntimeError, "go-ftw reported failed stages")):
            root = Path(directory)
            run_ftw(root / "ftw", root / "config", root / "suites")

    def test_clean_stage_output_passes(self):
        results = [type("Result", (), {"stdout": "ftw/check: checked 50 files\n"})(),
                   type("Result", (), {"stdout": "🎉 All tests successful!\n"})()]
        output = io.StringIO()
        with (tempfile.TemporaryDirectory() as directory,
              patch("run_regression.subprocess.run", side_effect=results) as runner,
              redirect_stdout(output)):
            root = Path(directory)
            run_ftw(root / "ftw", root / "config", root / "suites")
        self.assertEqual(2, runner.call_count)
        self.assertEqual("ftw/check: checked 50 files\n🎉 All tests successful!\n",
                         output.getvalue())

    def test_check_failure_prints_diagnostics_before_raising(self):
        diagnostic = "ftw/check: malformed suite at line 7\n"
        failure = subprocess.CalledProcessError(1, ["ftw", "check"], output=diagnostic)
        output = io.StringIO()
        with (tempfile.TemporaryDirectory() as directory,
              patch("run_regression.subprocess.run", side_effect=failure) as runner,
              redirect_stdout(output),
              self.assertRaises(subprocess.CalledProcessError) as raised):
            root = Path(directory)
            run_ftw(root / "ftw", root / "config", root / "suites")
        self.assertEqual(1, runner.call_count)
        self.assertIs(failure, raised.exception)
        self.assertIn(diagnostic, output.getvalue())

    def test_run_failure_prints_diagnostics_before_raising(self):
        diagnostic = "ftw/run: request failed with exit status 2\n"
        failure = subprocess.CalledProcessError(2, ["ftw", "run"], output=diagnostic)
        results = [type("Result", (), {"stdout": "ftw/check: checked 50 files\n"})(),
                   failure]
        output = io.StringIO()
        with (tempfile.TemporaryDirectory() as directory,
              patch("run_regression.subprocess.run", side_effect=results) as runner,
              redirect_stdout(output),
              self.assertRaises(subprocess.CalledProcessError) as raised):
            root = Path(directory)
            run_ftw(root / "ftw", root / "config", root / "suites")
        self.assertEqual(2, runner.call_count)
        self.assertIs(failure, raised.exception)
        self.assertIn(diagnostic, output.getvalue())



def ftw_result(stdout: str):
    return type("Result", (), {"stdout": stdout})()


CHECK_OK = ftw_result("ftw/check: checked 50 files\n")
RUN_OK = ftw_result("🎉 All tests successful!\n")


def marker_race() -> subprocess.CalledProcessError:
    return subprocess.CalledProcessError(
        1, ["ftw", "run"],
        output=f"Error: failed to find end marker: {MARKER_RACE}. Am I reading "
               "the correct log? Log file: tests/logs/apache/audit.log\n")


class MarkerRaceRetryTests(unittest.TestCase):
    """go-ftw#473: a lost log marker reruns the suite once, nothing else does."""

    def setUp(self):
        self.calls = 0
        self.sleeps = []
        self.prepared = []
        self.output = ""

    def run_suite_with(self, results):
        output = io.StringIO()
        with (patch("run_regression.subprocess.run", side_effect=results) as runner,
              patch("run_regression.time.sleep") as sleep,
              patch("run_regression.prepare_suites") as prepare,
              redirect_stdout(output)):
            try:
                run_suite(Path("ftw"), Path("config"), pause=5)
            finally:
                self.calls, self.sleeps = runner.call_count, sleep.call_args_list
                self.prepared = [call.args[2] for call in prepare.call_args_list]
                self.output = output.getvalue()

    def test_marker_race_reruns_once_with_fresh_identities(self):
        self.run_suite_with([CHECK_OK, marker_race(), CHECK_OK, RUN_OK])
        self.assertEqual(4, self.calls)
        self.assertEqual(1, len(self.sleeps))
        self.assertEqual(5, self.sleeps[0].args[0])
        self.assertEqual(2, len(self.prepared))
        self.assertNotEqual(self.prepared[0], self.prepared[1])
        self.assertIn("rerunning the suite once", self.output)

    def test_second_marker_race_fails(self):
        second = marker_race()
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.run_suite_with([CHECK_OK, marker_race(), CHECK_OK, second])
        self.assertIs(second, raised.exception)
        self.assertEqual(4, self.calls)
        self.assertEqual(1, len(self.sleeps))

    def test_other_run_failure_is_not_retried(self):
        failure = subprocess.CalledProcessError(2, ["ftw", "run"],
                                                output="ftw/run: connection refused\n")
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.run_suite_with([CHECK_OK, failure])
        self.assertIs(failure, raised.exception)
        self.assertEqual(2, self.calls)
        self.assertEqual([], self.sleeps)
        self.assertNotIn("rerunning", self.output)

    def test_failed_stage_is_not_retried(self):
        stage = ftw_result(f"💥 9522100-8 failed in 10ms\n{MARKER_RACE}\n")
        with self.assertRaisesRegex(RuntimeError, "go-ftw reported failed stages"):
            self.run_suite_with([CHECK_OK, stage])
        self.assertEqual(2, self.calls)
        self.assertEqual([], self.sleeps)

    def test_marker_race_after_failed_stage_is_not_retried(self):
        failure = subprocess.CalledProcessError(
            1, ["ftw", "run"],
            output=f"💥 9522100-8 failed in 10ms\n{MARKER_RACE}\n")
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.run_suite_with([CHECK_OK, failure])
        self.assertIs(failure, raised.exception)
        self.assertEqual(2, self.calls)
        self.assertEqual([], self.sleeps)
        self.assertNotIn("rerunning", self.output)

    def test_clean_run_does_not_retry(self):
        self.run_suite_with([CHECK_OK, RUN_OK])
        self.assertEqual(2, self.calls)
        self.assertEqual([], self.sleeps)
        self.assertEqual(1, len(self.prepared))


def corpus_result(returncode: int, stdout: str):
    return type("Result", (), {"returncode": returncode, "stdout": stdout})()


MARKER_OUT = f"Error: failed to find end marker: {MARKER_RACE}. Am I reading\n"


class CorpusMarkerRetryTests(unittest.TestCase):
    """The security corpus run reruns once on a lost marker, nothing else."""

    def run_corpus_with(self, results):
        output = io.StringIO()
        with (patch("run_regression.subprocess.run", side_effect=results) as runner,
              patch("run_regression.time.sleep") as sleep,
              redirect_stdout(output)):
            status = run_corpus(Path("ftw"), Path("config"), Path("tests/security"),
                                pause=5)
        return status, runner.call_count, sleep.call_count, output.getvalue()

    def test_marker_race_reruns_once_and_passes(self):
        status, calls, sleeps, out = self.run_corpus_with(
            [corpus_result(1, MARKER_OUT), corpus_result(0, "ok\n")])
        self.assertEqual((0, 2, 1), (status, calls, sleeps))
        self.assertIn("rerunning the corpus once", out)

    def test_second_marker_race_fails_with_original_status(self):
        status, calls, sleeps, _ = self.run_corpus_with(
            [corpus_result(1, MARKER_OUT), corpus_result(3, MARKER_OUT)])
        self.assertEqual((3, 2, 1), (status, calls, sleeps))

    def test_assertion_failure_is_not_retried(self):
        status, calls, sleeps, out = self.run_corpus_with(
            [corpus_result(2, "\U0001f4a5 9522100-8 failed in 10ms\n")])
        self.assertEqual((2, 1, 0), (status, calls, sleeps))
        self.assertNotIn("rerunning", out)

    def test_marker_after_failed_stage_is_not_retried(self):
        status, calls, _, _ = self.run_corpus_with(
            [corpus_result(1, f"\U0001f4a5 9522100-8 failed in 10ms\n{MARKER_OUT}")])
        self.assertEqual((1, 1), (status, calls))

    def test_clean_run_does_not_retry(self):
        status, calls, sleeps, _ = self.run_corpus_with([corpus_result(0, "ok\n")])
        self.assertEqual((0, 1, 0), (status, calls, sleeps))

    def test_zero_exit_with_failed_stage_fails(self):
        status, calls, sleeps, _ = self.run_corpus_with(
            [corpus_result(0, "\U0001f4a5 9522100-8 failed in 10ms\n")])
        self.assertEqual((1, 1, 0), (status, calls, sleeps))

    def test_rerun_with_failed_stage_and_zero_exit_fails(self):
        status, calls, sleeps, _ = self.run_corpus_with(
            [corpus_result(1, MARKER_OUT),
             corpus_result(0, "\U0001f4a5 9522100-8 failed in 10ms\n")])
        self.assertEqual((1, 2, 1), (status, calls, sleeps))

    def test_relative_paths_are_resolved(self):
        with (patch("run_regression.subprocess.run",
                    side_effect=[corpus_result(0, "ok\n")]) as runner,
              redirect_stdout(io.StringIO())):
            run_corpus(Path("./ftw"), Path("config"), Path("tests/security"))
        command = runner.call_args.args[0]
        self.assertEqual(str(Path("./ftw").resolve()), command[0])
        self.assertEqual(str(Path("tests/security").resolve()),
                         command[command.index("-d") + 1])
        self.assertEqual(str(Path("config").resolve()),
                         command[command.index("--config") + 1])


if __name__ == "__main__":
    unittest.main()
