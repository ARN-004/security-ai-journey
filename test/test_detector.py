
from bruteforce_detector.bruteforce_detector import parse_failed, parse_accepted, parse_timestamp, analyze, find_suspicious_logins, main
import pytest
import sys

# --- تست‌های parse_failed ---
def test_parse_failed_valid_line():
    '''parse_failed should return the correct groups for matching lines'''
    line = "Failed password for invalid user root from 192.168.1.1 port 22"
    assert parse_failed(line) == ("root", "192.168.1.1", "22")

def test_parse_failed_invalid_line():
    '''parse_failed should return None for lines that don't match the regex'''
    line = "Accepted publickey for developer from 172.16.0.44 port 51400"
    assert parse_failed(line) is None

    line2 = "hello"
    assert parse_failed(line2) is None

# --- تست‌های parse_accepted ---
def test_parse_accepted_valid_line():
    '''parse_accepted should return the correct groups for matching lines'''
    line = "Accepted publickey for developer from 172.16.0.44 port 51400 ssh2: RSA SHA256:d8kLm2"
    assert parse_accepted(line) == ("developer", "172.16.0.44", "51400")

def test_parse_accepted_invalid_line():
    '''parse_accepted should return None for lines that don't match the regex'''
    line = "Failed password for invalid user root from 192.168.1.1 port 22"
    assert parse_accepted(line) is None

# --- تست‌های parse_timestamp ---
def test_parse_timestamp_iso_format():
    '''parse_timestamp should return the correct ISO timestamp for matching lines'''
    line = "2024-01-01T12:34:56 server sshd[12345]: Accepted publickey for developer from 172.16.0.44 port 51400"
    assert parse_timestamp(line) == "2024-01-01T12:34:56"

def test_parse_timestamp_syslog_format():
    '''parse_timestamp should return the correct syslog timestamp for matching lines'''
    line = "Jan  1 12:34:56 server sshd[12345]: Failed password for invalid user root from 192.168.1.1 port 22"
    assert parse_timestamp(line) == "Jan  1 12:34:56"
    line2 = "Nov 15 11:25:01 vm sshd[1]: x"
    assert parse_timestamp(line2) == "Nov 15 11:25:01"

# --- تست‌های analyze & find_suspicious_logins ---
def test_analyze_accept_login_middle():
    '''analyze should return currect suspicious IPs and find_suspicious_logins should detect and alert login by entering the middle of the failures'''
    line1 = "Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line2 = "Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line3 = "Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line4 = "Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line5 = "Nov  5 10:35:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    list_of_lines = [line1, line2, line3, line4, line5]
    threshold = 3
    # assert "192.168.1.50" in analyze(list_of_lines, threashold).list_of_suspicious_ips
    result = analyze(list_of_lines, threshold)
    assert "192.168.1.50" in result.list_of_suspicious_ips
    # assert "192.168.1.50" not in find_suspicious_logins(result.list_of_accepted, result.list_of_failed, result.list_of_suspicious_ips)
    find_result = find_suspicious_logins(result.list_of_accepted, result.list_of_failed, result.list_of_suspicious_ips)
    assert len(find_result) == 1
    event = find_result[0]
    assert "192.168.1.50" == event.ip_addr
    assert "ubuntu" == event.user
    assert 3 == event.failed_count
    assert event.first_failed_timestamp == "Nov  5 10:11:04"
    assert event.last_failed_timestamp == "Nov  5 10:15:02"

def test_analyze_accept_login_before():
    '''analyze should return currect suspicious IPs and find_suspicious_logins shouldn't alert login by entering the before of the failures'''
    line1 = "Nov  5 10:01:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line2 = "Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line3 = "Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line4 = "Nov  5 10:20:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line5 = "Nov  5 10:28:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    list_of_lines = [line1, line2, line3, line4, line5]
    threshold = 3

    result = analyze(list_of_lines, threshold)
    assert "192.168.1.50" in result.list_of_suspicious_ips

    find_result = find_suspicious_logins(result.list_of_accepted, result.list_of_failed, result.list_of_suspicious_ips)
    assert len(find_result) == 0
    
def test_analyze_smalller_than_threshold():
    '''analyze should return currect suspicious IPs and find_suspicious_logins shouldn't alert accepted login by threshold < 5'''
    line4 = "Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line2 = "Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line3 = "Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line1 = "Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line5 = "Nov  5 10:32:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    list_of_lines = [line1, line2, line3, line4, line5]
    threshold = 5
    assert "192.168.1.50" not in analyze(list_of_lines, threshold).list_of_suspicious_ips

def test_the_logic_line_number_prev_in_find_suspicious_logins():
    '''find_suspicious_logins should return two alerts for an IP with two successful logins with a failure recorded between them.'''
    line1 = "Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line2 = "Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line3 = "Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line4 = "Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line5 = "Nov  5 10:32:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    line6 = "Nov  5 10:35:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line7 = "Nov  5 10:40:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line8 = "Nov  5 10:41:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line9 = "Nov  5 10:41:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line10 = "Nov  5 10:45:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    list_of_lines = [line1, line2, line3, line4, line5, line6, line7, line8, line9, line10]
    threshold = 3
    result = analyze(list_of_lines, threshold)
    find_result = find_suspicious_logins(result.list_of_accepted, result.list_of_failed, result.list_of_suspicious_ips)
    assert len(find_result) == 2
    assert [e.failed_count for e in find_result] == [3, 4]

    threshold = 4
    result = analyze(list_of_lines, threshold)
    find_result = find_suspicious_logins(result.list_of_accepted, result.list_of_failed, result.list_of_suspicious_ips)
    assert len(find_result) == 2
    assert [e.failed_count for e in find_result] == [3, 4]

def test_ip_count_and_user_count_in_analyze():
    '''analyze should calculate ip_count anf user_count correctly.'''
    line1 = "Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2"
    line2 = "Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2"
    line3 = "Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2"
    line4 = "Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2"
    line5 = "Nov  5 10:35:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2"
    list_of_lines = [line1, line2, line3, line4, line5]
    threshold = 3
    result = analyze(list_of_lines, threshold)
    assert result.ip_count == {'192.168.1.50': 4}
    assert result.user_count == {'ubuntu': 2, 'admin': 1, 'debian': 1}

# --- تست‌های main ---
# tmp_path: پوشه‌ی موقت برای فایل آزمایشی
# monkeypatch: آرگومان‌های خط فرمان را جعل می‌کند
# capsys: خروجی print را می‌گیرد
def test_main_default_output(monkeypatch, capsys, tmp_path):
    log = tmp_path / "a.log"
    log.write_text("Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2\n\
                    Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2\n\
                    Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2\n\
                    Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2\n\
                    Nov  5 10:35:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2")
    monkeypatch.setattr(sys, "argv", ["prog", "--logfile", str(log), "--failed-threshold", "4"])
    main()
    out = capsys.readouterr().out
    lines = out.splitlines()

    assert "192.168.1.50" in lines[0]
    assert "'ubuntu', 2" in lines[1] and "'admin', 1" in lines[1] and "'debian', 1" in lines[1]
    assert "192.168.1.50" in lines[3]
    assert "'ubuntu', 'Nov  5 10:31:05'" in lines[6]
    assert "details" not in out
    assert "No suspicious successful logins found." not in out

def test_main_verbose_output(monkeypatch, capsys, tmp_path):
    log = tmp_path / "a.log"
    log.write_text("Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2\n\
                    Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2\n\
                    Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2\n\
                    Nov  5 10:31:05 server sshd[12325]: Accepted password for ubuntu from 192.168.1.50 port 55012 ssh2\n\
                    Nov  5 10:35:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2")
    monkeypatch.setattr(sys, "argv", ["prog", "--logfile", str(log), "--failed-threshold", "4", "--verbose"])
    main()
    out = capsys.readouterr().out
    lines = out.splitlines()

    assert "details" in out

    # accepted login not in failed logins
    for i in range(1,5) :
        assert "Nov  5 10:31:05" not in lines[i]

    # check the top attacking ips
    assert "192.168.1.50" in lines[5]

    # check the top targeted username
    assert "'ubuntu', 2" in lines[6] and "'admin', 1" in lines[6] and "'debian', 1" in lines[6]

    # check suspicious ips
    assert "192.168.1.50" in lines[8]

    # check suspicious ips with accepted login
    assert "Nov  5 10:11:04 and Nov  5 10:15:02" in lines[11]

    assert "No suspicious successful logins found." not in out

def test_main_without_suspicious_successful_login(monkeypatch, capsys, tmp_path):
    log = tmp_path / "a.log"
    log.write_text("Nov  5 10:11:04 server sshd[12001]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2\n\
                    Nov  5 10:14:50 server sshd[12085]: Failed password for ubuntu from 192.168.1.50 port 52100 ssh2\n\
                    Nov  5 10:15:02 server sshd[12091]: Failed password for ubuntu from 192.168.1.50 port 52104 ssh2\n\
                    Nov  5 10:35:45 server sshd[12301]: Failed password for debian from 192.168.1.50 port 54990 ssh2")
    monkeypatch.setattr(sys, "argv", ["prog", "--logfile", str(log), "--failed-threshold", "4"])
    main()
    out = capsys.readouterr().out
    assert "No suspicious successful logins found." in out
    assert "192.168.1.50" in out

def test_main_not_found_log_file(monkeypatch, capsys, tmp_path):
    log = tmp_path / "a" / "a.log"
    monkeypatch.setattr(sys, "argv", ["prog", "--logfile", str(log), "--failed-threshold", "4"])

    with pytest.raises(SystemExit) as exc_info:
        main()

    out = capsys.readouterr().err
    assert exc_info.value.code == 2
    assert f"Log file '{str(log)}' not found." in out