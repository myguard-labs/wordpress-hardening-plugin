"""Run go-ftw with fresh public client identities for persistent IP tests."""

import argparse
import re
import secrets
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITES = ROOT / "tests/regression"
CONFIG = ROOT / "tests/integration/.ftw.yml"
# The resolver uses XFF as client_ip and the limiter persists by that key.
# Preserve each fixture's shared identity across its stages while rotating it
# between full-suite invocations. Private-address exemption fixtures stay fixed.
RATE_LIMIT_IDENTITIES = {
    "9522410.yaml": ("8.8.8.8", "203.0.113.50"),
    "9522412.yaml": ("203.0.113.77", "198.51.100.23"),
    "9522510.yaml": ("203.0.113.7",),
}
# Apache writes the Serial audit log after it sends the response, and it can
# hold a batch of entries for a few hundred milliseconds. go-ftw sends its
# marker retries back to back, with no pause, so it can give up before the
# marker reaches the log (go-ftw#473). That aborts the whole run with this
# message. It is a harness race, not a rule result, so rerun the suite once
# with fresh identities. A real fault repeats and still fails the job.
MARKER_RACE = "can't find log marker"
FAILED_STAGE = re.compile(r"(?m)^💥 .+ failed in ")
MARKER_RETRY_PAUSE = 5.0


def is_marker_race(output: str) -> bool:
    """True only when the lost marker is the sole failure in go-ftw output."""
    return MARKER_RACE in output and not FAILED_STAGE.search(output)


def fresh_addresses(count: int) -> list[str]:
    """Allocate distinct IPv4 addresses in the non-private benchmark range."""
    addresses: set[str] = set()
    while len(addresses) < count:
        number = secrets.randbelow(1 << 17)
        addresses.add(f"198.{18 + (number >> 16)}.{(number >> 8) & 255}.{number & 255}")
    return sorted(addresses)


def prepare_suites(source: Path, target: Path, addresses: list[str]) -> None:
    if len(addresses) != sum(map(len, RATE_LIMIT_IDENTITIES.values())):
        raise ValueError("one fresh address is required per rate-limit identity")
    originals = sorted(source.rglob("*.yaml"))
    fixture_counts = Counter(path.name for path in originals
                             if path.name in RATE_LIMIT_IDENTITIES)
    for name in RATE_LIMIT_IDENTITIES:
        if fixture_counts[name] == 0:
            raise ValueError(f"missing rate-limit fixture: {name}")
        if fixture_counts[name] != 1:
            raise ValueError(f"duplicate rate-limit fixture: {name}")
    mapping = iter(addresses)
    for original in originals:
        relative = original.relative_to(source)
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        body = original.read_text(encoding="utf-8")
        if original.name in RATE_LIMIT_IDENTITIES:
            for old in RATE_LIMIT_IDENTITIES[original.name]:
                pattern = re.compile(rf"(?m)^(\s*X-Forwarded-For: ['\"]?){re.escape(old)}(['\"]?)$")
                # Keep all occurrences of an identity equal, including the
                # threshold fixture's five POST stages.
                next_address = next(mapping)
                body, hits = pattern.subn(rf"\g<1>{next_address}\g<2>", body)
                if not hits:
                    raise ValueError(f"missing X-Forwarded-For {old} in {original}")
        destination.write_text(body, encoding="utf-8")


def run_ftw(ftw: Path, config: Path, suites: Path) -> None:
    for action in ("check", "run"):
        command = [str(ftw.resolve()), action, "-d", str(suites),
                   "--config", str(config.resolve())]
        if action == "run":
            command.append("--show-failures-only")
        try:
            result = subprocess.run(command, check=True, cwd=ROOT, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError as exc:
            sys.stdout.write(exc.stdout or "")
            sys.stdout.flush()
            raise
        sys.stdout.write(result.stdout)
        # go-ftw 2.1.0 can print failed stages, then exit zero and report the
        # multi-stage test successful because its final stage passed.
        if action == "run" and FAILED_STAGE.search(result.stdout):
            raise RuntimeError("go-ftw reported failed stages")


def run_suite_once(ftw: Path, config: Path) -> None:
    addresses = fresh_addresses(sum(map(len, RATE_LIMIT_IDENTITIES.values())))
    print(f"rate-limit fixture identities: {', '.join(addresses)}", flush=True)
    with tempfile.TemporaryDirectory(prefix="wphard-ftw-") as directory:
        suites = Path(directory)
        prepare_suites(SUITES, suites, addresses)
        run_ftw(ftw, config, suites)


def run_suite(ftw: Path, config: Path, pause: float = MARKER_RETRY_PAUSE) -> None:
    try:
        run_suite_once(ftw, config)
    except subprocess.CalledProcessError as exc:
        output = exc.stdout or ""
        # Retry only when the marker race is the sole failure; an earlier
        # failed stage must still fail the suite.
        if not is_marker_race(output):
            raise
        print(f"go-ftw lost a log marker; rerunning the suite once in {pause:g}s",
              flush=True)
        time.sleep(pause)
        run_suite_once(ftw, config)


def run_corpus(ftw: Path, config: Path, directory: Path,
               pause: float = MARKER_RETRY_PAUSE) -> int:
    """Run go-ftw on a fixed corpus; rerun once only on the marker race.

    Returns go-ftw's exit status. Any other failure, and a second marker
    failure, keeps its original status.
    """
    # go-ftw runs from ROOT, so resolve caller-relative paths first.
    command = [str(ftw.resolve()), "run", "-d", str(directory.resolve()),
               "--config", str(config.resolve()), "--show-failures-only"]
    for attempt in (1, 2):
        result = subprocess.run(command, check=False, cwd=ROOT, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sys.stdout.write(result.stdout or "")
        sys.stdout.flush()
        if result.returncode == 0:
            # go-ftw 2.1.0 can print failed stages and still exit zero.
            if FAILED_STAGE.search(result.stdout or ""):
                print("go-ftw reported failed stages", flush=True)
                return 1
            return 0
        if attempt == 1 and is_marker_race(result.stdout or ""):
            print(f"go-ftw lost a log marker; rerunning the corpus once in {pause:g}s",
                  flush=True)
            time.sleep(pause)
            continue
        return result.returncode
    return 1  # pragma: no cover


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, metavar="DIR",
                        help="run go-ftw once on DIR (marker-race retry only)")
    parser.add_argument("--ftw", type=Path, default=ROOT / "ftw")
    parser.add_argument("--config", type=Path, default=CONFIG)
    args = parser.parse_args()
    if args.corpus:
        sys.exit(run_corpus(args.ftw, args.config, args.corpus))
    run_suite(args.ftw, args.config)


if __name__ == "__main__":
    main()
