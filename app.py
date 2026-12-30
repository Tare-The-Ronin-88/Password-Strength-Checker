import streamlit as st
import secrets
import hashlib

from passguard import (
calculate_score,
evaluate_password_strength,
estimate_entropy,
give_tips,
split_hash,
check_password_breach
)

# Page configuration
st.set_page_config(
page_title="PassGuard",
page_icon="🔐",
layout="centered"
)

# Application heading
st.title("🔐 PassGuard")
st.subheader("Password Strength & Breach Checker")

st.write(
"Evaluate password strength, estimate entropy, "
"check known breaches and generate secure passphrases."
)

st.divider()

# Secure passphrase word list
WORDS = [
"River", "Mountain", "Thunder", "Forest",
"Silver", "Rocket", "Window", "Planet",
"Garden", "Shadow", "Crystal", "Falcon",
"Ocean", "Golden", "Bridge", "Sunrise",
"Velvet", "Phoenix", "Meadow", "Lantern"
]


def generate_passphrase(number_of_words, separator):
    """Generate a cryptographically secure passphrase."""
    return separator.join(
    secrets.choice(WORDS)
    for _ in range(number_of_words)
)


def check_breach(password):
    """Check a password using the HIBP k-anonymity API."""

    password_hash = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix, suffix = split_hash(password_hash)

    return check_password_breach(prefix, suffix)


# Password strength checker
st.header("1. Password Strength Checker")

password = st.text_input(
    "Enter a password",
    type="password",
    placeholder="Enter your password here"
)

if st.button("Analyse Password"):

    if not password:
        st.warning("Please enter a password.")

    else:
        score = calculate_score(password)
        strength = evaluate_password_strength(password)
        entropy = estimate_entropy(password)

        st.subheader("Analysis Results")

        st.metric("Password Strength", strength)
        st.metric("Password Score", f"{score}/6")
        st.metric("Estimated Entropy", f"{entropy} bits")

        tips = give_tips(password)

        if tips:
            st.write("**Recommendations:**")
            for tip in tips:
                st.write(f"- {tip}")
        else:
           st.success("Your password meets the strength checks!")

        st.write("**Breach Check**")

        with st.spinner("Checking known password breaches..."):
            try:
                 breach_count = check_breach(password)

                 if breach_count is None:
                     st.warning(
                         "Breach check unavailable. "
                         "Check your internet connection and try again."
                     )
                 elif breach_count > 0:
                     st.error(
                         f"This password appeared in "
                         f"{breach_count:,} known breaches."
                     )
                 else:
                    st.success(
                        "No matching breach found in the checked database."
                     )

            except Exception:
                st.warning(
                    "Breach check could not be completed."
                )

st.divider()

# Passphrase generator
st.header("2. Secure Passphrase Generator")

word_count = st.slider(
    "Number of words",
    min_value=3,
    max_value=8,
    value=4
)

separator = st.selectbox(
    "Choose a separator",
    ["-", "_", ".", " "]
)

if st.button("Generate Secure Passphrase"):

    generated = generate_passphrase(word_count, separator)

    st.session_state.generated_passphrase = generated

if "generated_passphrase" in st.session_state:

    generated = st.session_state.generated_passphrase

    st.success("Your generated passphrase:")

    st.code(generated)

    st.write(
        f"**Strength:** {evaluate_password_strength(generated)}"
    )

    st.write(
        f"**Entropy:** {estimate_entropy(generated)} bits"
    )

    st.caption(
    "Generated locally using Python's secrets module."
    )

st.divider()

st.caption(
"PassGuard | Password security and privacy awareness"
)

