from sast.rules.pattern_rules import scan_lines


def test_hardcoded_api_key_detected():
    src = 'const apiKey = "sk_live_51Hxyz9AbCdEfGhIjKlMnOpQrStUvWxYz";'
    findings = scan_lines(src, "test.js")
    assert any(f.rule_id == "pattern.hardcoded_secret.generic" for f in findings)


def test_aws_key_detected():
    src = 'const key = "AKIAABCDEFGHIJKLMNOP";'
    findings = scan_lines(src, "test.js")
    assert any(f.rule_id == "pattern.hardcoded_secret.aws_key" for f in findings)


def test_math_random_flagged():
    src = "const token = Math.random().toString(36);"
    findings = scan_lines(src, "test.js")
    assert any(f.rule_id == "pattern.insecure_randomness" for f in findings)


def test_clean_code_not_flagged():
    src = "const greeting = 'hello world';\nconsole.log(greeting);"
    findings = scan_lines(src, "test.js")
    assert findings == []
