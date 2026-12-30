
import math
import getpass
from pathlib import Path
import re
import hashlib
import requests



def hash_password(pw):
    """Convert a password into an uppercase SHA-1 hash."""
    password_hash = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    return password_hash

def split_hash(hashed_pw):
    """Split a SHA-1 hash into a prefix and suffix."""
    prefix = hashed_pw[:5]
    suffix = hashed_pw[5:]
    return prefix, suffix

def get_pwned_password_range(prefix):
    """Retrieve matching password hash suffixes from HIBP."""

    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    headers = {
"User-Agent": "Password Strength Checker",
"Add-Padding": "true"
}

    try:
        response = requests.get(
url,
headers=headers,
timeout=10
)

        response.raise_for_status()

        return response.status_code, response.text

    except requests.exceptions.ConnectionError:
        return None, "Unable to connect. Check your internet connection."

    except requests.exceptions.Timeout:
        return None, "Request timed out. Please try again."

    except requests.exceptions.RequestException:
        return None, "Password breach service is currently unavailable."




def check_password_breach(prefix, suffix):
    """Check if a password has been breached using HIBP."""
    status_code, response_text = get_pwned_password_range(prefix)

    # Handle unavaible API or internet connection
    if status_code != 200 or not response_text:
        return None
    
    for line in response_text.splitlines():
        hash_suffix, count = line.split(":", 1)
        if hash_suffix == suffix.upper():
            return int(count)
    return 0


def check_length(pw):
    if len(pw) >= 12:
        return 2
    elif len(pw) >= 8:
        return 1
    else:
        return 0

def has_uppercase(pw):
    return any(c.isupper() for c in pw)

def has_lowercase(pw):
    return any(c.islower() for c in pw)

def has_digit(pw):
    return any(c.isdigit() for c in pw)

def has_special_character(pw):
    special_characters = "!@#$%^&*()-+"
    return any(c in special_characters for c in pw)


def calculate_score(pw):
    score = check_length(pw)

    if has_uppercase(pw):
        score += 1

    if has_lowercase(pw):
        score += 1

    if has_digit(pw):
        score += 1

    if has_special_character(pw):
        score += 1

    # Penalise common passwords
    if is_common_password(pw):
        score -= 2

    # Penalise predictable patterns
    patterns = detect_patterns(pw)
    score -= len(patterns)

    # Keep score between 0 and 6 
    return max(0, min(score, 6))



def evaluate_password_strength(pw):
    score = calculate_score(pw)
    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Moderate"
    else:
        return "Strong"


def give_tips(pw):
        tips = []
        if len(pw) < 12:
            tips.append("Use at least 12 characters.")
        if not has_lowercase(pw):
            tips.append("Add at least one lowercase letter.")
        if not has_uppercase(pw):
            tips.append("Add at least one uppercase letter.")
        if not has_digit(pw):
            tips.append("Add at least one digit.")
        if not has_special_character(pw):
            tips.append("Add at least one special character.")
        return tips

def estimate_entropy(pw):
    pool_size = 0
    if any(c.islower() for c in pw):
        pool_size += 26
    if any(c.isupper() for c in pw):
        pool_size += 26
    if any(c.isdigit() for c in pw):
        pool_size += 10
    if any(c in "!@#$%^&*()-+" for c in pw):
        pool_size += 11
    entropy = len(pw) * math.log2(pool_size)

    return round(entropy, 2)

def is_common_password(pw):
    common_file_path = Path(__file__).with_name("common.txt")
    if not common_file_path.exists():
        return False

    # Normalize the password
    normalized_pw = re.sub(r"[^a-z0-9]", "", pw.lower())

    with open(common_file_path, "r", encoding="utf-8") as f:
        common_passwords = [
            re.sub(r"[^a-z0-9]", "", line.strip().lower())
            for line in f
            if line.strip()
        ]

    return normalized_pw in common_passwords



def detect_patterns(pw):
    patterns = []
    password = pw.lower()

    # Check for keyboard sequences
    keyboard_sequences = [
        r"qwerty",
        r"asdf",
        r"zxcv"
        r"1234",
        r"abcd"
    ]
    for sequence in keyboard_sequences:
        if sequence in password:
            patterns.append("Keyboard sequence detected")

    # Check for repeated characters
    if re.search(r"(.)\1{2,}", password):
        patterns.append("Repeated characters detected")

    # Check years between 1900 and 2099
    if re.search(r"(19|20)\d{2}", password):
        patterns.append("Year pattern detected")
 
    return patterns

#Main program

def main():
    password = getpass.getpass("Enter your test password: ")
    print("Password strength:", evaluate_password_strength(password))
    print("Password Entropy:", estimate_entropy(password), "bits")
    print("Password Score:", calculate_score(password), "/ 6")
    tips = give_tips(password)
    if tips:
        print("Tips to improve your password:")
        for tip in tips:
         print("-", tip)
    else:
        print("You have a strong password!")





if __name__ == "__main__":
    main()
 

#Testing the functions
#print(check_length("PassGuard789!"))
#print(check_length("Pass12"))
#print(check_length("abc123"))
#print("Length:", check_length(password))
#print("Score:", calculate_score(password))
#print("Has uppercase:", has_uppercase(password))
#print("Has lowercase:", has_lowercase(password))
#print("Has digit:", has_digit(password))
#print("Has special character:", has_special_character(password))
#print("Password strength:", evaluate_password_strength(password))
#print("Password Score:", calculate_score(password), "/ 6")