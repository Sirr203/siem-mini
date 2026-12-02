from matcher import compile_rules, match_rules

ROWS = [
    (1, "Path traversal", r"\.\./", "CRITICAL", 1, 0),
    (2, "SQL injection", r"(?i)union\s+select", "CRITICAL", 1, 0),
    (3, "Login failed",
     r"(?i)(failed password|login failed|authentication failure)", "HIGH", 10, 300),
    (4, "404 burst", r"\s404(\s|$)", "MEDIUM", 15, 60),
]


def names(text):
    return [r.name for r in match_rules(compile_rules(ROWS), text)]


def test_path_traversal_matches():
    assert "Path traversal" in names("GET /../../etc/passwd")


def test_sql_injection_is_case_insensitive():
    assert "SQL injection" in names("id=1 UNION SELECT password FROM users")
    assert "SQL injection" in names("id=1 union   select 1")


def test_login_failed_matches():
    assert names("Failed password for root") == ["Login failed"]


def test_404_matches_standalone_status():
    assert names("GET /x 404") == ["404 burst"]


def test_404_does_not_match_inside_other_numbers():
    assert names("order id 4040 created") == []


def test_normal_log_matches_nothing():
    assert names("user opened homepage") == []


def test_one_log_can_match_several_rules():
    assert set(names("GET /../etc/passwd 404")) == {"Path traversal", "404 burst"}


def test_threshold_and_window_are_loaded():
    rules = {r.name: r for r in compile_rules(ROWS)}
    assert rules["Login failed"].threshold == 10
    assert rules["Login failed"].window_seconds == 300
    assert rules["Path traversal"].threshold == 1


def test_invalid_regex_is_skipped_not_crash():
    bad = ROWS + [(99, "Broken", "([unclosed", "LOW", 1, 0)]
    compiled = compile_rules(bad)
    assert len(compiled) == 4
    assert all(r.name != "Broken" for r in compiled)