
import re
from collections import Counter, defaultdict
from datetime import datetime


# Supported log levels
LOG_LEVELS = {
    "DEBUG", "INFO", "WARNING", "WARN",
    "ERROR", "CRITICAL", "FATAL"
}

# Detect common failed-login messages
FAILED_LOGIN_PATTERN = re.compile(
    r"failed\s+(?:password|login|authentication)"
    r"|login\s+failed"
    r"|authentication\s+failure"
    r"|invalid credentials",
    re.IGNORECASE
)

# Detect potentially suspicious messages
SUSPICIOUS_KEYWORDS = [
    "unauthorized",
    "permission denied",
    "access denied",
    "privilege escalation",
    "malware",
    "sql injection",
    "suspicious activity"
]

# Expected format:
# 2026-12-06 10:15:00 ERROR Something happened
# [2026-12-06 10:15:00] [ERROR] Something happened
LOG_PATTERN = re.compile(
    r"^\[?(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\]?"
    r"\s+\[?(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?"
    r"\s*[:|-]?\s*(?P<message>.*)$",
    re.IGNORECASE
)


def parse_log_line(line, line_number):
    """Extract the timestamp, severity and message from one log line."""

    match = LOG_PATTERN.match(line.strip())

    if not match:
        return {
            "line_number": line_number,
            "timestamp": None,
            "level": "UNKNOWN",
            "message": line.strip(),
            "parsed": False
        }

    try:
        timestamp = datetime.fromisoformat(
            match.group("timestamp").replace(" ", "T")
        )
    except ValueError:
        timestamp = None

    level = match.group("level").upper()

    if level == "WARN":
        level = "WARNING"

    return {
        "line_number": line_number,
        "timestamp": timestamp,
        "level": level,
        "message": match.group("message").strip(),
        "parsed": timestamp is not None
    }


def analyse_log_text(
    log_text,
    failed_login_threshold=3,
    error_spike_threshold=5
):
    """
    Analyse log entries and identify potentially suspicious patterns.

    Thresholds:
    - failed_login_threshold: failed login messages within the file
    - error_spike_threshold: errors within the same minute
    """

    if not isinstance(log_text, str):
        raise ValueError("Log content must be text.")

    if failed_login_threshold < 1 or error_spike_threshold < 1:
        raise ValueError("Detection thresholds must be positive.")

    lines = log_text.splitlines()

    entries = [
        parse_log_line(line, number)
        for number, line in enumerate(lines, start=1)
        if line.strip()
    ]

    severity_counts = Counter(
        entry["level"] for entry in entries
    )

    alerts = []
    failed_logins = []
    errors_by_minute = defaultdict(list)

    for entry in entries:
        message = entry["message"].lower()

        # Identify failed login attempts
        if FAILED_LOGIN_PATTERN.search(message):
            failed_logins.append(entry)

        # Identify suspicious keywords
        matched_keywords = [
            keyword for keyword in SUSPICIOUS_KEYWORDS
            if keyword in message
        ]

        if matched_keywords:
            alerts.append({
                "line_number": entry["line_number"],
                "timestamp": entry["timestamp"],
                "severity": "Warning",
                "message": entry["message"],
                "reason": "Suspicious keywords: "
                          + ", ".join(matched_keywords)
            })

        # Group errors by minute to identify spikes
        if (
            entry["level"] in {"ERROR", "CRITICAL", "FATAL"}
            and entry["timestamp"] is not None
        ):
            minute = entry["timestamp"].replace(
                second=0, microsecond=0
            )
            errors_by_minute[minute].append(entry)

    # Flag repeated failed logins
    if len(failed_logins) >= failed_login_threshold:
        for entry in failed_logins:
            alerts.append({
                "line_number": entry["line_number"],
                "timestamp": entry["timestamp"],
                "severity": "High",
                "message": entry["message"],
                "reason": (
                    f"Repeated failed login messages detected "
                    f"({len(failed_logins)} occurrences)"
                )
            })

    # Flag unusually high error counts in a single minute
    for minute, error_entries in errors_by_minute.items():
        if len(error_entries) >= error_spike_threshold:
            for entry in error_entries:
                alerts.append({
                    "line_number": entry["line_number"],
                    "timestamp": entry["timestamp"],
                    "severity": "High",
                    "message": entry["message"],
                    "reason": (
                        f"Error spike: {len(error_entries)} "
                        f"errors recorded within one minute"
                    )
                })

    parsed_count = sum(entry["parsed"] for entry in entries)

    return {
        "total_entries": len(entries),
        "parsed_entries": parsed_count,
        "unparsed_entries": len(entries) - parsed_count,
        "severity_counts": dict(severity_counts),
        "failed_login_count": len(failed_logins),
        "alert_count": len(alerts),
        "alerts": alerts,
        "entries": entries
    }


def render_log_analyser():
    """Display the log analyser in the Streamlit interface."""

    import streamlit as st

    st.header("Log File Analyser")
    st.write(
        "Upload a log file to identify errors and potentially "
        "suspicious activity."
    )

    uploaded_file = st.file_uploader(
        "Upload a log file",
        type=["log", "txt"]
    )

    failed_threshold = st.number_input(
        "Failed login detection threshold",
        min_value=1,
        max_value=100,
        value=3
    )

    error_threshold = st.number_input(
        "Error spike threshold (per minute)",
        min_value=1,
        max_value=100,
        value=5
    )

    if uploaded_file is not None:
        if st.button("Analyse Log File"):
            try:
                log_text = uploaded_file.getvalue().decode(
                    "utf-8",
                    errors="replace"
                )

                result = analyse_log_text(
                    log_text,
                    failed_login_threshold=failed_threshold,
                    error_spike_threshold=error_threshold
                )

                st.subheader("Analysis Summary")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Total Entries",
                    result["total_entries"]
                )
                col2.metric(
                    "Parsed Entries",
                    result["parsed_entries"]
                )
                col3.metric(
                    "Alerts",
                    result["alert_count"]
                )

                st.write(
                    "**Failed login messages:**",
                    result["failed_login_count"]
                )

                st.write(
                    "**Unparsed entries:**",
                    result["unparsed_entries"]
                )

                st.subheader("Severity Breakdown")

                if result["severity_counts"]:
                    st.bar_chart(result["severity_counts"])
                else:
                    st.info("No log entries were found.")

                st.subheader("Detected Alerts")

                if result["alerts"]:
                    st.dataframe(
                        result["alerts"],
                        use_container_width=True
                    )
                else:
                    st.success(
                        "No suspicious patterns were detected "
                        "by the configured checks."
                    )

                st.subheader("All Log Entries")

                st.dataframe(
                    result["entries"],
                    use_container_width=True
                )

                st.caption(
                    "This analyser uses basic pattern-based checks. "
                    "An alert is an indicator for review, not proof "
                    "of malicious activity."
                )

            except (ValueError, UnicodeDecodeError) as error:
                st.error(f"Analysis error: {error}")
