import streamlit as st
import hashlib
import time
import requests
from datetime import datetime


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="PrivacyGuard",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# CUSTOM DESIGN
# ============================================================

st.markdown("""
<style>

.stApp {
    background: linear-gradient(135deg, #07111f, #0b1930);
}

h1, h2, h3 {
    color: white !important;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# SESSION STATE
# ============================================================

if "scan_history" not in st.session_state:
    st.session_state["scan_history"] = []


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def check_email_domain(email):
    """
    Checks whether the email domain has MX records.

    This does NOT prove that the specific email account exists.
    """

    try:

        domain = email.strip().lower().split("@")[1]

        url = "https://dns.google/resolve"

        response = requests.get(
            url,
            params={
                "name": domain,
                "type": "MX"
            },
            timeout=8
        )

        if response.status_code != 200:
            return False, "DNS service could not be reached."

        data = response.json()

        answers = data.get("Answer", [])

        if len(answers) > 0:

            return True, (
                "Email domain has active mail-server records."
            )

        return False, (
            "No MX mail-server record was found."
        )

    except Exception as error:

        return False, (
            f"Domain check failed: {error}"
        )


def check_password_pwned(password):
    """
    Checks password exposure using the
    Have I Been Pwned Pwned Passwords service.

    The complete password is never sent.
    """

    try:

        sha1_hash = hashlib.sha1(
            password.encode("utf-8")
        ).hexdigest().upper()

        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        url = (
            "https://api.pwnedpasswords.com/range/"
            + prefix
        )

        response = requests.get(
            url,
            headers={
                "Add-Padding": "true"
            },
            timeout=10
        )

        if response.status_code != 200:

            return -1, (
                "Password security service unavailable."
            )

        for line in response.text.splitlines():

            parts = line.split(":")

            if len(parts) != 2:
                continue

            returned_suffix = (
                parts[0].strip().upper()
            )

            try:

                count = int(
                    parts[1].strip()
                )

            except ValueError:

                continue

            if returned_suffix == suffix:

                return count, (
                    "This password has appeared in "
                    "known data exposures."
                )

        return 0, (
            "This password was not found in the "
            "Pwned Passwords database."
        )

    except Exception as error:

        return -1, (
            f"Password check failed: {error}"
        )


def calculate_score(
    domain_valid,
    password_count
):

    score = 100

    if not domain_valid:

        score -= 15

    if password_count > 0:

        if password_count >= 100000:

            score -= 45

        elif password_count >= 10000:

            score -= 40

        elif password_count >= 1000:

            score -= 35

        elif password_count >= 100:

            score -= 30

        elif password_count >= 10:

            score -= 25

        else:

            score -= 20

    score = max(
        0,
        min(100, score)
    )

    return score


def get_risk(score):

    if score >= 80:

        return "LOW RISK 🟢"

    elif score >= 60:

        return "MEDIUM RISK 🟡"

    elif score >= 40:

        return "HIGH RISK 🔴"

    else:

        return "CRITICAL RISK 🚨"


# ============================================================
# TITLE
# ============================================================

st.title("🛡️ PrivacyGuard")

st.subheader(
    "AI Personal Data Exposure Monitor"
)

st.write(
    "Check your email domain and password exposure "
    "using real-world security services."
)

st.divider()


# ============================================================
# EMAIL INPUT
# ============================================================

email = st.text_input(
    "📧 Enter your email address",
    placeholder="example@gmail.com"
)


# ============================================================
# PASSWORD INPUT
# ============================================================

password = st.text_input(
    "🔐 Enter a password to check its exposure",
    type="password",
    help=(
        "For safety, do not enter an important password "
        "that you currently use. Use a test password."
    )
)

st.caption(
    "🔒 Your password is hashed locally. "
    "The complete password is not sent to the "
    "password-checking service."
)


# ============================================================
# SCAN BUTTON
# ============================================================

scan_button = st.button(
    "🔍 Scan My Data",
    use_container_width=True
)


# ============================================================
# RUN SCAN
# ============================================================

if scan_button:

    if not email:

        st.error(
            "❌ Please enter your email address."
        )

    elif "@" not in email or "." not in email:

        st.error(
            "❌ Please enter a valid email address."
        )

    elif not password:

        st.error(
            "❌ Please enter a test password to check."
        )

    else:

        with st.spinner(
            "🔎 Performing real-world security checks..."
        ):

            time.sleep(0.5)

            # ------------------------------------------------
            # REAL EMAIL DOMAIN CHECK
            # ------------------------------------------------

            domain_valid, domain_message = (
                check_email_domain(email)
            )

            # ------------------------------------------------
            # REAL PASSWORD EXPOSURE CHECK
            # ------------------------------------------------

            password_count, password_message = (
                check_password_pwned(password)
            )

            # ------------------------------------------------
            # PRIVACY SCORE
            # ------------------------------------------------

            score = calculate_score(
                domain_valid,
                password_count
            )

            risk = get_risk(score)

            # ------------------------------------------------
            # SAVE CURRENT RESULTS
            # ------------------------------------------------

            st.session_state["scanned"] = True

            st.session_state["score"] = score

            st.session_state["risk"] = risk

            st.session_state["domain_valid"] = (
                domain_valid
            )

            st.session_state["domain_message"] = (
                domain_message
            )

            st.session_state["password_count"] = (
                password_count
            )

            st.session_state["password_message"] = (
                password_message
            )

            # ------------------------------------------------
            # ADD SCAN TO HISTORY
            # ------------------------------------------------

            scan_time = datetime.now().strftime(
                "%d %b %Y, %I:%M %p"
            )

            history_item = {
                "time": scan_time,
                "score": score,
                "risk": risk,
                "domain": (
                    "Valid"
                    if domain_valid
                    else "Issue"
                ),
                "password": (
                    "Exposed"
                    if password_count > 0
                    else "Not Found"
                    if password_count == 0
                    else "Check Error"
                )
            }

            st.session_state[
                "scan_history"
            ].insert(
                0,
                history_item
            )

        st.success(
            "✅ Real-world security scan completed successfully."
        )


# ============================================================
# RESULTS
# ============================================================

if st.session_state.get(
    "scanned",
    False
):

    score = st.session_state["score"]

    risk = st.session_state["risk"]

    domain_valid = st.session_state[
        "domain_valid"
    ]

    domain_message = st.session_state[
        "domain_message"
    ]

    password_count = st.session_state[
        "password_count"
    ]

    password_message = st.session_state[
        "password_message"
    ]


    # ========================================================
    # PRIVACY SCORE
    # ========================================================

    st.subheader(
        "🛡️ Your Privacy Score"
    )

    st.progress(
        score / 100,
        text=f"Privacy Score: {score}/100"
    )


    left, middle, right = st.columns(
        [1, 2, 1]
    )

    with middle:

        with st.container(border=True):

            st.markdown(
                "### 🛡️ YOUR PRIVACY SCORE"
            )

            st.markdown(
                f"# {score}/100"
            )

            st.markdown(
                f"## {risk}"
            )


    # ========================================================
    # SECURITY OVERVIEW
    # ========================================================

    st.subheader(
        "📈 Security Overview"
    )

    password_exposed_value = (
        1 if password_count > 0 else 0
    )

    domain_problem_value = (
        0 if domain_valid else 1
    )

    chart_data = {
        "Password Exposure": password_exposed_value,
        "Domain Issue": domain_problem_value,
        "Security Checks": 2
    }

    st.bar_chart(
        chart_data
    )


    # ========================================================
    # EXPOSURE SUMMARY
    # ========================================================

    st.subheader(
        "📊 Exposure Summary"
    )

    col1, col2, col3, col4 = st.columns(4)


    with col1:

        st.metric(
            "🌐 Email Domain",
            "Valid" if domain_valid else "Issue"
        )


    with col2:

        if password_count == 0:

            st.metric(
                "🔐 Password Exposure",
                "0"
            )

        elif password_count > 0:

            st.metric(
                "🔐 Password Matches",
                f"{password_count:,}"
            )

        else:

            st.metric(
                "🔐 Password Check",
                "Error"
            )


    with col3:

        st.metric(
            "🛡️ Privacy Score",
            f"{score}/100"
        )


    with col4:

        st.metric(
            "⚠️ Risk Level",
            risk.split(" ")[0]
        )


    st.divider()


    # ========================================================
    # REAL-WORLD CHECK RESULTS
    # ========================================================

    st.subheader(
        "🌐 Real-World Security Checks"
    )


    # --------------------------------------------------------
    # EMAIL DOMAIN RESULT
    # --------------------------------------------------------

    with st.container(border=True):

        st.markdown(
            "### 📧 Email Domain Check"
        )

        if domain_valid:

            st.success(
                "✅ Email domain appears to have "
                "active mail-server records."
            )

        else:

            st.warning(
                "⚠️ The email domain could not be "
                "verified through its MX records."
            )

        st.write(
            domain_message
        )

        st.caption(
            "This checks the email domain's mail-server "
            "configuration. It does NOT prove that the "
            "specific email account exists."
        )


    # --------------------------------------------------------
    # PASSWORD RESULT
    # --------------------------------------------------------

    with st.container(border=True):

        st.markdown(
            "### 🔐 Password Exposure Check"
        )

        if password_count == 0:

            st.success(
                "✅ This password was not found in "
                "the Pwned Passwords database."
            )

            st.write(
                password_message
            )

        elif password_count > 0:

            st.error(
                "🔴 WARNING — This password has appeared "
                "in known data exposures."
            )

            st.write(
                f"This password was found approximately "
                f"{password_count:,} time(s) in the "
                "Pwned Passwords dataset."
            )

            st.write(
                "**Recommended action:** Do not use this "
                "password. Choose a new unique password."
            )

        else:

            st.warning(
                "⚠️ The password security service "
                "could not be reached."
            )

            st.write(
                password_message
            )


    # ========================================================
    # IMPORTANT LIMITATION
    # ========================================================

    st.subheader(
        "ℹ️ What This Scan Checks"
    )

    with st.container(border=True):

        st.write(
            "✅ Email domain configuration"
        )

        st.write(
            "✅ Password exposure against the "
            "Pwned Passwords database"
        )

        st.write(
            "❌ This free version does NOT claim that "
            "your email address itself was found in a breach."
        )

        st.write(
            "The direct email-breach search requires "
            "authenticated HIBP API access."
        )


    # ========================================================
    # RISK ANALYSIS
    # ========================================================

    st.subheader(
        "⚠️ Risk Analysis"
    )

    with st.container(border=True):

        if password_count > 0:

            st.markdown(
                "### 🔴 Password Exposure Detected"
            )

            st.write(
                "The checked password has appeared in "
                "known exposed-password datasets."
            )

            st.write(
                "**Action:** Replace this password with "
                "a unique password."
            )

        else:

            st.markdown(
                "### 🟢 Password Exposure Not Detected"
            )

            st.write(
                "The checked password was not found in "
                "the Pwned Passwords database."
            )


        if domain_valid:

            st.markdown(
                "### 🟢 Email Domain Check Passed"
            )

            st.write(
                "The domain has MX records indicating "
                "that it is configured to receive email."
            )

        else:

            st.markdown(
                "### 🟠 Email Domain Check Needs Attention"
            )

            st.write(
                "The domain could not be verified through "
                "its mail-server records."
            )


    # ========================================================
    # AI PRIVACY ADVISOR
    # ========================================================

    st.subheader(
        "🤖 AI Privacy Advisor"
    )

    if password_count > 0:

        advice = (
            "Your checked password has appeared in known "
            "data exposures. Stop using that password and "
            "replace it with a unique password. Enable "
            "Two-Factor Authentication on important accounts."
        )

    elif not domain_valid:

        advice = (
            "Your password was not found in the checked "
            "database, but the email domain could not be "
            "verified. Double-check the email address and "
            "domain configuration."
        )

    elif score >= 80:

        advice = (
            "Your current checks look good. Continue using "
            "unique passwords, enable Two-Factor "
            "Authentication, and avoid password reuse."
        )

    elif score >= 60:

        advice = (
            "Your privacy posture is moderate. Use unique "
            "passwords, enable Two-Factor Authentication, "
            "and regularly review account security."
        )

    elif score >= 40:

        advice = (
            "Your privacy posture needs attention. Replace "
            "exposed passwords, enable Two-Factor "
            "Authentication, and review important accounts."
        )

    else:

        advice = (
            "Your privacy posture is currently high risk. "
            "Prioritize changing exposed passwords and "
            "securing important accounts immediately."
        )


    with st.container(border=True):

        st.markdown(
            "### 🧠 Personalized Privacy Advice"
        )

        st.write(
            advice
        )


    # ========================================================
    # ACTION PLAN
    # ========================================================

    st.subheader(
        "🛡️ Recommended Action Plan"
    )

    actions = []


    if password_count > 0:

        actions.append(
            "🔴 Stop using the exposed password."
        )

        actions.append(
            "🔴 Change it on every account where it was reused."
        )


    actions.append(
        "🟠 Enable Two-Factor Authentication (2FA)."
    )

    actions.append(
        "🟠 Never reuse the same password across important accounts."
    )

    actions.append(
        "🟢 Use a password manager to generate unique passwords."
    )

    actions.append(
        "🟢 Review important accounts for suspicious activity."
    )


    for action in actions:

        with st.container(border=True):

            st.write(action)


    # ========================================================
    # SCAN HISTORY
    # ========================================================

    st.subheader(
        "📋 Scan History"
    )

    st.write(
        "Your recent PrivacyGuard scans are shown below."
    )


    history = st.session_state.get(
        "scan_history",
        []
    )


    if len(history) == 0:

        st.info(
            "No scan history available yet."
        )

    else:

        for index, item in enumerate(history):

            with st.container(border=True):

                st.markdown(
                    f"### 🔎 Scan #{len(history) - index}"
                )

                history_col1, history_col2, history_col3 = (
                    st.columns(3)
                )

                with history_col1:

                    st.write(
                        f"🕒 **Date:** {item['time']}"
                    )

                with history_col2:

                    st.write(
                        f"🛡️ **Score:** {item['score']}/100"
                    )

                with history_col3:

                    st.write(
                        f"⚠️ **Risk:** {item['risk']}"
                    )

                st.write(
                    f"🌐 **Email Domain:** {item['domain']}"
                )

                st.write(
                    f"🔐 **Password Exposure:** "
                    f"{item['password']}"
                )


        if st.button(
            "🗑️ Clear Scan History"
        ):

            st.session_state["scan_history"] = []

            st.success(
                "✅ Scan history cleared."
            )

            st.rerun()


    # ========================================================
    # PRIVACY NOTICE
    # ========================================================

    st.subheader(
        "🔒 Privacy Notice"
    )

    with st.container(border=True):

        st.write(
            "PrivacyGuard does not store your password."
        )

        st.write(
            "The password is converted into a SHA-1 hash "
            "locally before the Pwned Passwords check."
        )

        st.write(
            "Only a small hash prefix is used for the "
            "remote password-exposure lookup."
        )

        st.write(
            "Scan history is stored only in the current "
            "Streamlit session and is cleared when the "
            "session is reset."
        )


# ============================================================
# BEFORE SCAN
# ============================================================

else:

    st.info(
        "👆 Enter your email address and a test password, "
        "then click 'Scan My Data' to begin the real-world scan."
    )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.caption(
    "PrivacyGuard • Prototype • Your privacy. Your control."
)