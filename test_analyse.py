from analyse import analyse_path, flag_ips, find_success_after_failures, build_report
import pytest


# test_analyse.py
# Tests for analyse.py, using fake logs written to a temporary file
# Run with: pytest -v


def test_count_failures(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from 1.1.1.1 port 22 ssh2\nAccepted password for alice from 2.2.2.2 port 22 ssh2\nFailed password for bob from 1.1.1.1 port 22 ssh2\nFailed password for carol from 3.3.3.3 port 22 ssh2")
    total, counts = analyse_path(log)
    assert total == 3
    assert counts == {"1.1.1.1": 2, "3.3.3.3": 1}


def test_line_with_no_readable_ip(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from unknown port 22 ssh2\nFailed password for bob from 1.1.1.1 port 22 ssh2")
    total, counts = analyse_path(log)
    assert total == 2
    assert counts == {"1.1.1.1": 1}


'''
`caplog` - works like `tmp_path`
It is a built-in pytest tool, and you get it by putting its name in the brackets of your test function.
Where `tmp_path` hands you a temporary folder, `caplog` hands you a recorder that listens to everything the code logs
while the test runs. Afterwards, you can check what it heard.

Why is it useful?
The tool has a warning for lines it cannot read. Tests 1 & 2 check the numbers, but nothing checks that the warning appears.
If someone deleted the `logging.warning` line accidentally, every test would still pass, and the tool would go back to silently
skipping odd lines. `caplog` lets you lock the warning in.
'''


def test_warns_on_unreadable_line(tmp_path, caplog):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from unknown port 22 ssh2\n")

    analyse_path(log)

    assert len(caplog.records) == 1
    assert caplog.records[0].levelname == "WARNING"



def test_flag_ips_threshold():
    counts = {"a": 5, "b": 4, "c": 6}
    result = flag_ips(counts, threshold=5)

    assert result == [("c", 6), ("a", 5)]


def test_flag_ips_nothing_flagged():
    counts = {"a": 5, "b": 4, "c": 6}
    result = flag_ips(counts, threshold=20)

    assert result == []


def test_missing_file_raises(tmp_path):
    log = tmp_path / "nope.log"

    with pytest.raises(FileNotFoundError):
        analyse_path(log)


def test_empty_file(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("")
    total, counts = analyse_path(log)

    assert total == 0
    assert counts == {}


# Boundary case: exactly 5 failures before a success must be flagged (>=, not >)
def test_success_after_failures_is_flagged(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from 1.1.1.1 port ssh2\n" * 5
                   + "Accepted password for root from 1.1.1.1 port 22 ssh2\n")
    result = find_success_after_failures(log, threshold=5)
    assert result == [("1.1.1.1", "root", 5)]


# A login that comes BEFORE the failures is not a compromise
def test_success_before_failures_not_flagged(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Accepted password for root from 1.1.1.1 port 22 ssh2\n"
                   + "Failed password for root from 1.1.1.1 port 22 ssh2\n" * 5)
    result = find_success_after_failures(log, threshold=5)
    assert result == []

    # Safeguard for proving that all 5 failures were read, so the empty list
    # comes from the ordering rule and not from unreadable data
    total, counts = analyse_path(log)
    assert counts == {"1.1.1.1": 5}


def test_success_below_threshold_not_flagged(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from 1.1.1.1 port 22 ssh2\n" * 2
                   + "Accepted password for root from 1.1.1.1 port 22 ssh2\n")
    result = find_success_after_failures(log, threshold=5)
    assert result == []


def test_build_report_normal():
    # Fake inputs to test
    counts = {"1.1.1.1": 5, "2.2.2.2": 1}
    flagged = [("1.1.1.1", 5)]
    compromises = [("1.1.1.1", "root", 5)]

    # Call the build function
    report = build_report("fake.log", 5, 6, counts, flagged, compromises)

    # Check the result
    assert report == {
        "logfile": "fake.log",
        "threshold": 5,
        "total_failed_logins": 6,
        "failures_per_ip": {"1.1.1.1": 5, "2.2.2.2": 1},
        "flagged_ips": [{"ip": "1.1.1.1", "failures": 5}],

        # Each tuple is reshaped into a dictionary with three labels
        "successful_logins_after_failures": [
            {"ip": "1.1.1.1", "user": "root", "failures_before": 5}
        ],
    }


# An empty log (nothing found) must still produce a complete, valid report
def test_build_report_empty():
    counts = {}
    flagged = []
    compromises = []

    report = build_report("fake.log", 5, 0, counts, flagged, compromises)

    assert report == {
        "logfile": "fake.log",
        "threshold": 5,
        "total_failed_logins": 0,
        "failures_per_ip": {},
        "flagged_ips": [],
        "successful_logins_after_failures": []
    }


