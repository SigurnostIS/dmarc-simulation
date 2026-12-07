from dmarclab import auth_results


def test_parse_header_with_multiple_methods_and_comments():
    header = auth_results.parse_header(
        "mail.primatelj.test 1; spf=pass (sender IP is 192.168.50.10) smtp.mailfrom=tvrtka.test;"
        ' dkim=pass (2048-bit key; secure) header.d=tvrtka.test header.s=mail header.b="AbC=";'
        " dmarc=pass (p=none dis=none) header.from=tvrtka.test"
    )
    assert header.authserv_id == "mail.primatelj.test"
    assert [(r.method, r.result) for r in header.results] == [("spf", "pass"), ("dkim", "pass"), ("dmarc", "pass")]
    assert header.results[0].properties == {"smtp.mailfrom": "tvrtka.test"}
    assert header.results[1].properties["header.s"] == "mail"
    assert header.results[1].properties["header.b"] == "AbC="


def test_parse_header_none_and_reason():
    assert auth_results.parse_header("mail.primatelj.test; none").results == ()
    header = auth_results.parse_header('mail.primatelj.test; dkim=fail reason="signature verification failed" header.d=tvrtka.test')
    assert header.results[0].reason == "signature verification failed"
    assert header.results[0].properties == {"header.d": "tvrtka.test"}

