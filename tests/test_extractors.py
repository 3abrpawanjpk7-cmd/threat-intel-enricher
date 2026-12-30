from src.extractors import classify_ioc, defang_and_normalize, is_private_or_reserved_ip
from src.models import IoCType


def test_defang_and_classify_ipv4() -> None:
    normalized = defang_and_normalize("hxxp://185[.]220[.]101[.]4/login")
    assert normalized == "185.220.101.4"
    assert classify_ioc(normalized) == IoCType.IPV4


def test_private_ip_detection() -> None:
    assert is_private_or_reserved_ip("192.168.1.10") is True
    assert is_private_or_reserved_ip("185.220.101.4") is False


def test_hash_classification() -> None:
    assert classify_ioc("44d88612fea8a8f36de82e1278abb02f") == IoCType.MD5
    assert classify_ioc("da39a3ee5e6b4b0d3255bfef95601890afd80709") == IoCType.SHA1
