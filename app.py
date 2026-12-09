
import streamlit as st

from modules.url_analyser import analyze_url
from modules.encoding import render_encoding_tool
from modules.file_hash import render_file_hash_tool
from modules.password_checker import render_password_tool
from modules.log_analyser import render_log_analyser


# ==========================================
# 1. PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Zero In",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# 2. CUSTOM STYLING
# ==========================================

st.markdown("""
<style>
    .main-title {
        font-size: 40px;
        font-weight: 750;
        margin-bottom: 0;
    }

    .subtitle {
        color: #9CA3AF;
        font-size: 16px;
        margin-top: 5px;
    }

    .stMetric {
        border: 1px solid rgba(128,128,128,0.2);
        padding: 15px;
        border-radius: 12px;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================
# 3. SIDEBAR NAVIGATION
# ==========================================
def navigate_to(page_name):
    st.session_state["navigation"] = page_name

st.sidebar.title("🛡️ ZERO IN")
st.sidebar.caption("Cybersecurity Analysis Toolkit")

st.sidebar.divider()

pages = [
    "Dashboard",
    "URL Analyser",
    "Encoding Tools",
    "File Hash Generator",
    "Password Checker",
    "Log Analyser"
]

page = st.sidebar.radio(
    "Navigation",
    pages,
    key="navigation"
)

st.sidebar.divider()

st.sidebar.caption("Version 1.0")
st.sidebar.caption("Local Security Analysis")


# ==========================================
# 4. DASHBOARD
# ==========================================

if page == "Dashboard":

    st.title("🛡️ ZERO IN")

    st.caption(
        "Your Cybersecurity Analysis Workspace"
    )

    st.divider()

    st.subheader("Available Security Tools")

    col1, col2 = st.columns(2)

    with col1:

        with st.container(border=True):
            st.subheader("🔗 URL Analyser")
            st.write("Inspect URLs and identify suspicious indicators.")

            st.button(
                "Open URL Analyser",
                key="url_button",
                use_container_width=True,
                on_click=navigate_to,
                args=("URL Analyser",)
            )

        with st.container(border=True):
            st.subheader("🔤 Encoding Tools")
            st.write("Encode and decode text.")

            st.button(
                "Open Encoding Tools",
                key="encoding_button",
                use_container_width=True,
                on_click=navigate_to,
                args=("Encoding Tools",)
            )

        with st.container(border=True):
            st.subheader("📁 File Hash Generator")
            st.write("Generate and compare file hashes.")

            st.button(
                "Open File Hash Generator",
                key="hash_button",
                use_container_width=True,
                on_click=navigate_to,
                args=("File Hash Generator",)
            )

    with col2:

        with st.container(border=True):
            st.subheader("🔐 Password Checker")
            st.write("Evaluate password characteristics.")

            st.button(
                "Open Password Checker",
                key="password_button",
                use_container_width=True,
                on_click=navigate_to,
                args=("Password Checker",)
            )

        with st.container(border=True):
            st.subheader("📋 Log Analyser")
            st.write("Identify suspicious patterns in log files.")

            st.button(
                "Open Log Analyser",
                key="log_button",
                use_container_width=True,
                on_click=navigate_to,
                args=("Log Analyser",)
            )

    st.divider()

    st.info(
        "Choose a tool from the sidebar to begin your analysis."
    )


# ==========================================
# 5. URL ANALYSER
# ==========================================

elif page == "URL Analyser":

    st.title("🔗 URL Structure Analyser")

    st.write(
        "Examine URL components and identify "
        "potential security indicators."
    )

    url = st.text_input(
        "Enter a URL",
        placeholder="https://example.com"
    )

    if st.button("Analyse URL", type="primary"):

        if not url.strip():
            st.warning("Please enter a URL.")

        else:

            try:
                result = analyze_url(url)

                st.subheader("Analysis Results")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Protocol",
                    result["protocol"].upper()
                )

                col2.metric(
                    "Risk Indicators",
                    result["indicator_count"]
                )

                col3.metric(
                    "Risk Level",
                    result["risk_level"]
                )

                st.divider()

                st.subheader("URL Components")

                st.write("**Domain:**", result["domain"])
                st.write(
                    "**Port:**",
                    result["port"] or "Default"
                )
                st.write("**Path:**", result["path"])
                st.write("**Query Parameters:**", result["query"])
                st.write(
                    "**Fragment:**",
                    result["fragment"] or "None"
                )

                st.subheader("Security Indicators")

                if result["indicators"]:

                    for indicator in result["indicators"]:
                        st.warning(indicator)

                else:
                    st.success(
                        "No suspicious indicators detected "
                        "by the current checks."
                    )

                st.caption(
                    "This is a heuristic URL analysis, "
                    "not a guarantee that a website is safe."
                )

            except ValueError as error:
                st.error(f"Analysis error: {error}")


# ==========================================
# 6. ENCODING AND DECODING
# ==========================================

elif page == "Encoding Tools":

    render_encoding_tool()


# ==========================================
# 7. FILE HASH GENERATOR
# ==========================================

elif page == "File Hash Generator":

    render_file_hash_tool()


# ==========================================
# 8. PASSWORD CHECKER
# ==========================================

elif page == "Password Checker":

    render_password_tool()


# ==========================================
# 9. LOG ANALYSER
# ==========================================

elif page == "Log Analyser":

    render_log_analyser()


# ==========================================
# 10. REPORTS
# ==========================================

elif page == "Reports":

    st.title("📊 Analysis Reports")

    st.write(
        "This section will provide a central location "
        "for reviewing and exporting analysis results."
    )

    st.info(
        "Report generation and analysis history "
        "are planned for the next development stage."
    )

    st.subheader("Planned Features")

    st.write("- Analysis history")
    st.write("- Downloadable reports")
    st.write("- Summary of detected security indicators")
    st.write("- Exportable analysis results")


# ==========================================
# 11. FOOTER
# ==========================================

st.divider()

st.caption(
    "ZERO IN | Educational Cybersecurity Toolkit | Version 1.0"
)








