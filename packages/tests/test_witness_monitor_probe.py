# SPDX-License-Identifier: Apache-2.0
"""ci/witness-monitor/probe.py: when the hosted-witness monitor calls the witness unhealthy (#109)."""

from __future__ import annotations

import importlib.util
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[2] / "ci" / "witness-monitor" / "probe.py"
_spec = importlib.util.spec_from_file_location("witness_monitor_probe", _PATH)
probe = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = probe  # dataclasses look their module up there
_spec.loader.exec_module(probe)

S = probe.Sample


def run(samples, capsys, *args):
    """main() over canned samples; returns (exit code, printed lines, gaps slept)."""
    it, slept = iter(samples), []
    code = probe.main(["--samples", str(len(samples)), *args], get=lambda url, t: next(it),
                      sleep=slept.append)
    return code, capsys.readouterr().out.splitlines(), slept


@pytest.mark.parametrize("samples,ok", [
    ([S(200, 0.2), S(200, 0.3), S(200, 0.1)], True),  # all fast
    ([S(200, 9.0), S(200, 0.3), S(200, 0.1)], True),  # one slow of three
    ([S(200, 9.0), S(200, 6.0), S(200, 0.1)], False),  # two slow
    ([S(200, 5.0), S(200, 5.0), S(200, 5.0)], True),  # exactly the limit is not slow
    ([S(200, 5.01), S(200, 5.01), S(200, 0.1)], False),  # just over it
    ([S(200, 0.2), S(500, 0.3), S(200, 0.1)], False),  # an error status
    ([S(200, 0.2), S(None, 30.0, "TimeoutError: timed out"), S(200, 0.1)], False),  # a timeout
    ([S(None, 0.1, "SSLError: bad cert"), S(200, 0.3), S(200, 0.1)], False),  # TLS or connection
])
def test_verdict_and_one_line_per_sample(samples, ok, capsys):
    code, lines, slept = run(samples, capsys)
    assert code == (0 if ok else 1)
    assert len(lines) == 4  # every sample is printed, then the verdict
    assert lines[-1].startswith("healthy: " if ok else "UNHEALTHY: ")
    assert slept == [10.0, 10.0]


def test_limit_zero_fails_a_healthy_witness(capsys):
    """workflow_dispatch's limit 0 is the monitor's test alert: any answer is slow."""
    code, lines, _ = run([S(200, 0.01)] * 3, capsys, "--limit", "0")
    assert code == 1 and "longer than 0 s" in lines[-1]


def test_no_response_line_names_the_error(capsys):
    _, lines, _ = run([S(None, 30.0, "TimeoutError: timed out")], capsys)
    assert lines[0] == "probe 1: no response (TimeoutError: timed out) in 30.00 s"


@pytest.mark.parametrize("sizes,ok", [
    ([54_011, 54_012, 54_013], True),
    ([99_999, 99_999, 99_999], True),
    ([99_999, 100_000, 100_000], False),  # reaching the tripwire fails the run
    ([None, None, None], True),  # a body without tree_size never fails an answering witness
    ([None, 120_000, None], False),
])
def test_tree_size_tripwire(sizes, ok, capsys):
    samples = [S(200, 0.1, tree_size=n) for n in sizes]
    code, lines, _ = run(samples, capsys, "--max-tree-size", "100000")
    assert code == (0 if ok else 1)
    assert lines[-1].startswith("healthy: " if ok else "UNHEALTHY: ")
    if not ok:
        assert "tripwire 100000" in lines[-1] and "capsule-anchor/issues/132" in lines[-1]


def test_tree_size_is_ignored_without_the_flag(capsys):
    code, lines, _ = run([S(200, 0.1, tree_size=10**9)] * 3, capsys)
    assert code == 0
    assert lines[0] == "probe 1: 200 in 0.10 s, tree_size 1000000000"


def test_bad_counts_are_refused():
    with pytest.raises(SystemExit):
        probe.main(["--samples", "0"])


class _Handler(BaseHTTPRequestHandler):
    status, delay, mode, body = 200, 0.0, "ok", b"{}"

    def do_GET(self):  # noqa: N802
        if self.path == "/landing":
            self.send_response(200)
            self.end_headers()
            return
        time.sleep(self.delay)
        if self.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "/landing")
            self.end_headers()
        elif self.mode == "trickle":  # a byte every 0.1 s, each within the socket timeout
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            for _ in range(100):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.1)
        elif self.mode == "slow-headers":  # each header line within the socket timeout, all of them past the limit
            self.send_response(200)
            for i in range(15):
                self.send_header(f"X-Slow-{i}", "1")
                self.flush_headers()
                time.sleep(0.1)
            self.end_headers()
            self.wfile.write(b"{}")
        elif self.mode == "truncated":  # closes before the declared length
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"{}")
            self.close_connection = True
        else:
            self.send_response(self.status)
            self.end_headers()
            self.wfile.write(self.body)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()
    _Handler.status, _Handler.delay, _Handler.mode, _Handler.body = 200, 0.0, "ok", b"{}"


def _url(srv):
    return f"http://127.0.0.1:{srv.server_address[1]}/health"


def test_fetch_ok_and_error_status(server):
    assert probe.fetch(_url(server), 5).status == 200
    _Handler.status = 503
    assert probe.fetch(_url(server), 5).status == 503


def test_fetch_timeout(server):
    _Handler.delay = 1.0
    s = probe.fetch(_url(server), 0.2)
    assert s.status is None and s.error


def test_fetch_connection_refused():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    s = probe.fetch(f"http://127.0.0.1:{port}/health", 2)
    assert s.status is None and s.error


def test_fetch_does_not_follow_a_redirect(server):
    """A /health that redirects to a page answering 200 is not healthy."""
    _Handler.mode = "redirect"
    assert probe.fetch(_url(server), 5).status == 302


def test_fetch_bounds_the_whole_answer(server):
    """A body trickled in under the socket timeout still ends the sample at the overall limit."""
    _Handler.mode = "trickle"
    s = probe.fetch(_url(server), 1.0)
    assert s.status is None and "no full answer" in s.error and s.seconds < 3


def test_fetch_truncated_answer_is_a_failed_sample(server):
    _Handler.mode = "truncated"
    s = probe.fetch(_url(server), 5)
    assert s.status is None and "IncompleteRead" in s.error


def test_fetch_bounds_trickled_headers(server):
    _Handler.mode = "slow-headers"
    s = probe.fetch(_url(server), 1.0)
    assert s.status is None and "no full answer" in s.error and s.seconds < 2


@pytest.mark.parametrize("body,size", [
    (b'{"status": "ok", "tree_size": 54011, "storage": "postgres"}', 54011),
    (b"{}", None),
    (b'{"tree_size": "54011"}', None),  # not an integer
    (b'{"tree_size": true}', None),
    (b"[1, 2]", None),  # not an object
    (b"not json", None),
    (b'{"tree_size": ' + b"[" * 20000 + b"]" * 20000 + b"}", None),  # nested past the recursion limit
])
def test_fetch_reads_tree_size_from_a_200(server, body, size):
    _Handler.body = body
    s = probe.fetch(_url(server), 5)
    assert s.status == 200 and s.tree_size == size


def test_fetch_reads_no_tree_size_from_an_error_answer(server):
    _Handler.status, _Handler.body = 503, b'{"tree_size": 54011}'
    s = probe.fetch(_url(server), 5)
    assert s.status == 503 and s.tree_size is None


def run_retest(samples, retests, capsys, *args):
    """main() with --retest-for: the canned retests follow the first samples; returns (exit code, lines, gaps slept)."""
    it, slept = iter([*samples, *retests]), []
    code = probe.main(["--samples", str(len(samples)), *args], get=lambda url, t: next(it),
                      sleep=slept.append)
    return code, capsys.readouterr().out.splitlines(), slept


DOWN = S(503, 0.2)


def test_retest_is_off_by_default(capsys):
    code, lines, _ = run([DOWN, DOWN, DOWN], capsys)
    assert code == 1 and not any(line.startswith("retest") for line in lines)


def test_a_short_outage_is_not_reported(capsys):
    """About 90 s down: three failed samples, then three retests, the third answers 200."""
    code, lines, slept = run_retest([DOWN] * 3, [DOWN, DOWN, S(200, 0.3)], capsys,
                                    "--retest-for", "300")
    assert code == 0
    assert lines[-1].startswith("healthy: answered 200 again")
    assert slept == [10.0, 10.0, 30.0, 30.0, 30.0]


def test_a_lasting_outage_is_reported_after_the_retest_window(capsys):
    retests = [DOWN] * 20
    code, lines, slept = run_retest([DOWN] * 3, retests, capsys, "--retest-for", "300")
    assert code == 1
    assert lines[-1] == "UNHEALTHY: no 200 in 300 s of retests after the first samples failed"
    assert sum(slept[2:]) + 0.2 * (len(slept) - 2) >= 300  # the window is spent before failing
    assert len([line for line in lines if line.startswith("retest")]) == len(slept) - 2


def test_a_hanging_witness_cannot_stretch_the_window(capsys):
    """Each retest times out at 30 s: the window counts the sample time, not only the sleeps."""
    hang = S(None, 30.0, "TimeoutError: timed out")
    code, _, slept = run_retest([hang] * 3, [hang] * 20, capsys, "--retest-for", "300")
    assert code == 1 and len(slept) - 2 == 5  # 5 retests of 30 s gap + 30 s sample = 300 s


def test_slow_answers_are_never_retested(capsys):
    """Two slow samples fail the run at once: retesting would hide a slow witness behind a later fast answer."""
    code, lines, slept = run_retest([S(200, 9.0), S(200, 6.0), S(200, 0.1)], [S(200, 0.1)], capsys,
                                    "--retest-for", "300")
    assert code == 1 and slept == [10.0, 10.0]
    assert not any(line.startswith("retest") for line in lines)


def test_a_recovered_witness_past_the_tree_size_tripwire_still_fails(capsys):
    code, lines, _ = run_retest([DOWN] * 3, [S(200, 0.1, tree_size=2_000_000)], capsys,
                                "--retest-for", "300", "--max-tree-size", "1000000")
    assert code == 1 and "tripwire" in lines[-1]


def test_retest_arguments_are_checked():
    with pytest.raises(SystemExit):
        probe.main(["--retest-for", "-1"], get=lambda u, t: S(200, 0.1), sleep=lambda s: None)
    with pytest.raises(SystemExit):
        probe.main(["--retest-gap", "0"], get=lambda u, t: S(200, 0.1), sleep=lambda s: None)


def test_a_tree_size_over_the_tripwire_among_the_first_samples_is_not_hidden_by_a_retest(capsys):
    code, lines, slept = run_retest([DOWN, S(200, 0.1, tree_size=2_000_000), S(200, 0.1)], [S(200, 0.1)],
                                    capsys, "--retest-for", "300", "--max-tree-size", "1000000")
    assert code == 1 and "tripwire" in lines[-1] and slept == [10.0, 10.0]


def test_two_slow_answers_among_the_first_samples_are_not_hidden_by_a_retest(capsys):
    code, lines, slept = run_retest([DOWN, S(200, 9.0), S(200, 9.0)], [S(200, 0.1)], capsys, "--retest-for", "300")
    assert code == 1 and "took longer" in lines[-1] and slept == [10.0, 10.0]


def test_a_slow_recovery_answer_ends_the_outage_without_a_slow_verdict(capsys):
    """One slow 200 is below --slow-count 2: the retest counts only that the witness answers."""
    code, lines, _ = run_retest([DOWN] * 3, [S(200, 9.0)], capsys, "--retest-for", "300")
    assert code == 0 and lines[-1].startswith("healthy: answered 200 again")


def test_each_retest_request_is_cut_to_the_time_left_in_the_window():
    timeouts, slept = [], []
    hang = S(None, 30.0, "TimeoutError: timed out")

    def get(url, timeout):
        timeouts.append(timeout)
        return hang

    code = probe.main(["--samples", "1", "--retest-for", "100"], get=get, sleep=slept.append)
    assert code == 1
    # window 100 s: retest 1 waits 30 s and may take 30 s; retest 2 waits 30 s, only 10 s are left for its request.
    assert timeouts == [30.0, 30.0, 10.0] and slept == [30.0, 30.0]


@pytest.mark.parametrize("arg", ["--retest-for", "--retest-gap"])
@pytest.mark.parametrize("value", ["nan", "inf"])
def test_retest_arguments_must_be_finite(arg, value):
    with pytest.raises(SystemExit):
        probe.main([arg, value], get=lambda u, t: S(200, 0.1), sleep=lambda s: None)


def test_the_last_retest_starts_at_the_window_end_and_its_answer_counts(capsys):
    """Five 30 s waits spend the 150 s window; the request that starts then still decides."""
    instant = S(503, 0.0)
    code, lines, slept = run_retest([instant] * 3, [instant] * 4 + [S(200, 0.4)], capsys,
                                    "--retest-for", "150")
    assert code == 0 and slept[2:] == [30.0] * 5 and lines[-1].startswith("healthy: answered 200 again")
