"""User-flow inference from Android activity transitions and log keywords."""

from __future__ import annotations

import re
from collections import defaultdict

from logviper.models import LogEntry

ACTIVITY_HINT_RE = re.compile(
    r"(?i)(?:Displayed\s+[A-Za-z0-9._]+/\.?([A-Za-z0-9_.$]+)|cmp=[A-Za-z0-9._]+/\.?([A-Za-z0-9_.$]+))"
)

FLOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "otp",
        re.compile(
            r"(?i)(?:/otp\b|\b(?:OtpActivity|VerifyOtp|OtpVerify|TwoFactor|2fa|verification_?code|verify_?otp)\b)"
        ),
    ),
    (
        "payment",
        re.compile(
            r"(?i)(?:/pay\b|/checkout\b|\b(?:PaymentActivity|CheckoutActivity|UpiActivity|Razorpay|Stripe|PayPal|checkout|make_?payment|upi_?pin)\b)"
        ),
    ),
    (
        "kyc",
        re.compile(
            r"(?i)(?:/kyc\b|\b(?:KycActivity|EkycActivity|DocumentScan|aadhaar|uidai|ekyc|identity_?verif)\b)"
        ),
    ),
    (
        "reset",
        re.compile(
            r"(?i)(?:/reset\b|\b(?:ResetPassword|ForgotPassword|PasswordReset|reset_?password|forgot_?password)\b)"
        ),
    ),
    (
        "register",
        re.compile(
            r"(?i)(?:/register\b|/signup\b|\b(?:RegisterActivity|SignUpActivity|SignupActivity|OnboardingActivity|create_?account)\b)"
        ),
    ),
    (
        "logout",
        re.compile(
            r"(?i)(?:/logout\b|\b(?:LogoutActivity|SignOut|logout|sign_?out|clear_?session)\b)"
        ),
    ),
    (
        "login",
        re.compile(
            r"(?i)(?:/login\b|/signin\b|\b(?:LoginActivity|SignInActivity|AuthActivity|BiometricPrompt|authenticate_?user|user_?login)\b)"
        ),
    ),
    (
        "profile",
        re.compile(
            r"(?i)(?:/profile\b|/account\b|\b(?:ProfileActivity|AccountSettings|EditProfile|UserProfile)\b)"
        ),
    ),
)


_ANY_FLOW_HINT_RE = re.compile(
    r"(?i)(?:/(?:otp|pay|checkout|kyc|reset|register|signup|logout|login|signin|profile|account)\b"
    r"|\b(?:OtpActivity|VerifyOtp|OtpVerify|TwoFactor|2fa|verification_?code|verify_?otp"
    r"|PaymentActivity|CheckoutActivity|UpiActivity|Razorpay|Stripe|PayPal|checkout|make_?payment|upi_?pin"
    r"|KycActivity|EkycActivity|DocumentScan|aadhaar|uidai|ekyc|identity_?verif"
    r"|ResetPassword|ForgotPassword|PasswordReset|reset_?password|forgot_?password"
    r"|RegisterActivity|SignUpActivity|SignupActivity|OnboardingActivity|create_?account"
    r"|LogoutActivity|SignOut|logout|sign_?out|clear_?session"
    r"|LoginActivity|SignInActivity|AuthActivity|BiometricPrompt|authenticate_?user|user_?login"
    r"|ProfileActivity|AccountSettings|EditProfile|UserProfile)\b)"
)


def infer_flow_from_text(text: str) -> str | None:
    """Infer a canonical user flow name from activity names or log keywords."""
    if _ANY_FLOW_HINT_RE.search(text) is None:
        return None
    act_m = ACTIVITY_HINT_RE.search(text)
    search_target = text
    if act_m:
        act_name = act_m.group(1) or act_m.group(2) or ""
        search_target = f"{act_name} {text}"

    for flow_name, pattern in FLOW_PATTERNS:
        if pattern.search(search_target):
            return flow_name
    return None


class FlowTagger:
    """Tracks the active application user flow per source and PID across streaming entries."""

    def __init__(self) -> None:
        self._pid_flow: dict[tuple[str, int], str] = {}
        self._source_flow: dict[str, str] = {}
        self._transitions_by_source: dict[str, list[tuple[int, int | None, str]]] = defaultdict(list)

    def observe(self, entry: LogEntry) -> str | None:
        """Infer or recall the active user flow for `entry`."""
        src = entry.source_file
        inferred = infer_flow_from_text(f"{entry.tag} {entry.message}")
        if inferred is not None:
            if entry.pid is not None:
                self._pid_flow[(src, entry.pid)] = inferred
            self._source_flow[src] = inferred
            self._transitions_by_source[src].append((entry.line_no, entry.pid, inferred))
            return inferred

        if entry.pid is not None and (src, entry.pid) in self._pid_flow:
            return self._pid_flow[(src, entry.pid)]
        return self._source_flow.get(src)

    def flow_at(
        self,
        line_no: int,
        pid: int | None = None,
        source_file: str = "<stdin>",
    ) -> str | None:
        """Look up the active flow at `line_no` within `source_file`."""
        transitions = self._transitions_by_source.get(source_file, [])
        global_match: str | None = None
        pid_match: str | None = None
        for t_line, t_pid, flow in transitions:
            if t_line > line_no:
                break
            global_match = flow
            if pid is not None and t_pid == pid:
                pid_match = flow
        return pid_match if pid_match is not None else global_match
