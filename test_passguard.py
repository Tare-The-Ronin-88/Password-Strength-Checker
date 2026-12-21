from passguard import (
has_uppercase,
has_lowercase,
has_digit,
has_special_character,
estimate_entropy,
is_common_password,
detect_patterns,
calculate_score,
split_hash,
check_password_breach
)


def test_uppercase():
    assert has_uppercase("Hello") is True


def test_lowercase():
    assert has_lowercase("hello") is True


def test_digit():
    assert has_digit("Hello123") is True


def test_special_character():
    assert has_special_character("Hello!") is True


def test_entropy():
    assert estimate_entropy("Hello123!") > 0


def test_common_password():
    assert is_common_password("password") is True


def test_year_pattern():
    assert "Year pattern detected" in detect_patterns("Password2024!")


def test_score_range():
    score = calculate_score("Mango!7Tree")
    assert 0 <= score <= 6

def test_common_password_with_symbols():
    assert is_common_password("Password2024!") is True



