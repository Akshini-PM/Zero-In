
import re
import string


# Small local list of commonly used passwords
COMMON_PASSWORDS = {
    "password",
    "password123",
    "12345678",
    "qwerty123",
    "admin123",
    "letmein",
    "welcome123"
}

# Common predictable sequences
SEQUENTIAL_PATTERNS = [
    "1234",
    "abcd",
    "qwerty",
    "asdf",
    "password"
]


def evaluate_password(password):

    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty.")

    score = 0
    feedback = []

    # 1. Length assessment
    length = len(password)

    if length >= 16:
        score += 40
    elif length >= 12:
        score += 32
    elif length >= 8:
        score += 20
    else:
        score += 5
        feedback.append("Increase the password length.")

    # 2. Character diversity
    checks = {
        "Lowercase letters": any(c.islower() for c in password),
        "Uppercase letters": any(c.isupper() for c in password),
        "Numbers": any(c.isdigit() for c in password),
        "Special characters": any(c in string.punctuation for c in password)
    }

    diversity_score = sum(checks.values()) * 10
    score += diversity_score

    for category, present in checks.items():
        if not present:
            feedback.append(f"Consider including {category.lower()}.")

    # 3. Common password detection
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("This password appears in the common password list.")

    # 4. Repeated character detection
    if re.search(r"(.)\1{2,}", password):
        score -= 15
        feedback.append("Avoid excessive repeated characters.")

    # 5. Sequential pattern detection
    if any(pattern in password.lower()
           for pattern in SEQUENTIAL_PATTERNS):
        score -= 15
        feedback.append("Avoid predictable character sequences.")

    # 6. Normalise score
    score = max(0, min(score, 100))

    # 7. Determine strength category
    if score >= 80:
        strength = "Very Strong"
    elif score >= 60:
        strength = "Strong"
    elif score >= 40:
        strength = "Moderate"
    else:
        strength = "Weak"

    if not feedback:
        feedback.append(
            "No obvious weaknesses detected by these basic checks."
        )

    return {
        "score": score,
        "strength": strength,
        "length": length,
        "character_checks": checks,
        "feedback": feedback
    }


# -------------------------------
# STREAMLIT INTERFACE
# -------------------------------

def render_password_tool():

    import streamlit as st

    st.header("Password Strength Estimator")

    st.write(
        "Evaluate password characteristics using local checks."
    )

    password = st.text_input(
        "Enter a password to evaluate",
        type="password"
    )

    if st.button("Evaluate Password"):

        if not password:
            st.warning("Please enter a password.")

        else:
            try:
                result = evaluate_password(password)

                st.subheader("Assessment Results")

                st.metric(
                    "Strength Score",
                    f"{result['score']}/100"
                )

                st.progress(result["score"] / 100)

                st.write(
                    f"**Strength:** {result['strength']}"
                )

                st.write(
                    f"**Length:** {result['length']} characters"
                )

                st.subheader("Character Diversity")

                for category, present in result[
                    "character_checks"
                ].items():

                    if present:
                        st.write(f"✓ {category}")
                    else:
                        st.write(f"✗ {category}")

                st.subheader("Recommendations")

                for message in result["feedback"]:
                    st.write(f"• {message}")

                st.caption(
                    "This is an educational heuristic, not a "
                    "guarantee of password security. Your input "
                    "is not intentionally stored by this module."
                )

            except ValueError as error:
                st.error(str(error))
