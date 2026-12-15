from analyse import analyse_path, flag_ips
import pytest


def test_count_failures(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from 1.1.1.1\nAccepted password for alice from 2.2.2.2\nFailed password for bob from 1.1.1.1\nFailed password for carol from 3.3.3.3")
    lines = log.read_text().splitlines()
    total, counts = analyse_path(log)
    assert total == 3
    assert counts == {"1.1.1.1": 2, "3.3.3.3": 1}


def test_line_with_no_readable_ip(tmp_path):
    log = tmp_path / "fake.log"
    log.write_text("Failed password for root from 2001:db8::1 port 22 ssh2\nFailed password for bob from 1.1.1.1")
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
    log.write_text("Failed password for root from 2001:db8::1 port 22 ssh2\n")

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


