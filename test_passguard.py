
import requests
from unittest.mock import patch, Mock
from passguard import get_pwned_password_range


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

def test_common_password_with_symbols():
    assert is_common_password("Password2024!") is True

@patch("passguard.requests.get")
def test_get_pwned_password_range(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.text = "ABCDEF:5\nGHIJKL:2"
    mock_get.return_value = mock_response

    status_code, response_text = get_pwned_password_range("ABCDEF")
    assert status_code == 200
    assert "ABCDEF:5" in response_text
    mock_get.assert_called_once()

    # Verify only the 5-character prefix was sent
    requested_url = mock_get.call_args[0][0]
    assert requested_url.endswith("ABCDEF")

@patch(
    "passguard.requests.get", 
    side_effect=requests.exceptions.ConnectionError
    )
def test_connection_error(mock_get):
    status_code, response_text = get_pwned_password_range("ABCDEF")
    assert status_code is None
    assert "Unable to connect" in response_text
    mock_get.assert_called_once()

@patch(
    "passguard.requests.get", side_effect=requests.exceptions.Timeout
    )
def test_timeout_error(mock_get):
    status_code, response_text = get_pwned_password_range("ABCDEF")
    assert status_code is None
    assert "Request timed out" in response_text
    mock_get.assert_called_once()

@patch("passguard.requests.get")
def test_http_error(mock_get):
    mock_response = Mock()
    mock_response.status_code = 500
    mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError
    mock_get.return_value = mock_response

    status_code, response_text = get_pwned_password_range("ABCDEF")
    assert status_code is None
    assert "unavailable" in response_text
    mock_get.assert_called_once()