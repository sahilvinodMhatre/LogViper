"""Synthetic Android logcat generator for LogViper demos, acceptance tests, and benchmarks."""

from __future__ import annotations

import argparse
import base64
import json
from datetime import datetime, timedelta
from pathlib import Path


def _synthetic_jwt() -> str:
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "user-42", "role": "admin", "exp": 1893456000}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"{header}.{payload}.syntheticSignatureSegmentForTestingOnly"


def generate_vulnerable_lines(package: str = "com.acme.fintech") -> list[str]:
    """Return realistic synthetic Android threadtime logcat lines covering all Section 5 categories."""
    jwt_tok = _synthetic_jwt()
    basic_b64 = base64.b64encode(b"demo_user:FakePass!2026").decode("ascii")
    t0 = datetime(2026, 12, 13, 10, 0, 0)

    def ts(sec: int, ms: int = 100) -> str:
        dt = t0 + timedelta(seconds=sec, milliseconds=ms)
        return dt.strftime("%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"

    return [
        "--------- beginning of main",
        f"{ts(0)}   900   900 I ActivityManager: Start proc 4500:{package}/u0a201 for activity {{{package}/.LoginActivity}}",
        f"{ts(1)}   900   900 I ActivityTaskManager: Displayed {package}/.LoginActivity: +110ms",
        # 5.1 Authentication & Session + 5.4 Network
        f"{ts(2)}  4500  4512 D OkHttp  : --> POST https://api.acme-demo.local/v1/auth/token",
        f'{ts(2, 250)}  4500  4512 D AuthMgr : {{"username":"alice_demo","password":"FakeLoginPass!99"}}',
        f"{ts(3)}  4500  4512 D AuthMgr : access_token={jwt_tok} refresh_token=rtok_SyntheticRefreshToken987654",
        f"{ts(4)}  4500  4512 D OkHttp  : Authorization: Bearer {jwt_tok}",
        f"{ts(4, 500)}  4500  4512 D OkHttp  : Authorization: Basic {basic_b64}",
        f"{ts(5)}  4500  4512 D OkHttp  : Set-Cookie: JSESSIONID=SESS_ABC1234567890XYZ; Path=/",
        # OTP flow + 5.1 OTP + Chain 002
        f"{ts(6)}   900   900 I ActivityTaskManager: Displayed {package}/.OtpActivity: +75ms",
        f"{ts(7)}  4500  4512 D OtpMgr  : otp=482910 mpin=7391",
        f"{ts(8)}  4500  4512 D OkHttp  : --> POST https://uat-api.acme-demo.com/otp/verify",
        # Payment & KYC flow + 5.2 PII & Financial (Luhn synthetic Visa 4111...)
        f"{ts(9)}   900   900 I ActivityTaskManager: Displayed {package}/.PaymentActivity: +95ms",
        f"{ts(10)}  4500  4512 I PayMgr  : card=4111111111111111 cvv=999 expiry=12/29 upi=alice@okhdfcbank ifsc=HDFC0001234",
        f"{ts(11)}  4500  4512 I KycMgr  : email=alice.demo@example.org phone=+919876543210 pan=ABCPD1234F iban=GB82WEST12345698765432",
        f"{ts(12)}  4500  4512 I LocSvc  : gps_lat=37.7749, lng=-122.4194 imei=490154203237518",
        # 5.3 Cryptographic & Secrets (synthetic test formats)
        f"{ts(13)}  4500  4512 D Crypto  : aes_key=00112233445566778899aabbccddeeff aes_iv=aabbccddeeff00112233445566778899",
        f"{ts(14)}  4500  4512 D Crypto  : Cipher.getInstance(\"AES/ECB/PKCS5Padding\") doFinal plaintext=SensitiveWireTransfer1000",
        f"{ts(15)}  4500  4512 D Cloud   : aws_key=AKIA1234567890ABCDEF firebase_key=AIzaSyDummyFakeGoogleApiKey12345678901",
        # 5.4 TLS / Pinning failure -> Cleartext fallback (Chain 003)
        f"{ts(16)}  4500  4512 W Pinning : Certificate pinning failure! Pin verification failed for api.acme-demo.com",
        f"{ts(17)}  4500  4512 D OkHttp  : --> GET http://192.168.10.25:8080/api/fallback?api_key=FakeQueryKey998877",
        # 5.5 Internals & Debug Leakage
        f"{ts(18)}  4500  4512 D DbHelper: SELECT id, pin_hash FROM users WHERE account='alice' /data/data/{package}/databases/wallet.db",
        f"{ts(19)}  4500  4512 W SecCheck: RootBeer: isRooted=true /system/xbin/su frida-agent detected BuildConfig.DEBUG=true",
        f"{ts(20)}  4500  4512 D Storage : Writing receipt to /sdcard/Download/receipt_1001.pdf",
        # 5.6 IPC & WebView
        f"{ts(21)}   900   900 W ActivityManager: Permission Denial: opening provider com.acme.fintech.SecretProvider from ProcessRecord",
        f"{ts(22)}  4500  4512 D WebView : loadUrl(file:///data/data/{package}/files/checkout.html) addJavascriptInterface(NativeBridge)",
        f"{ts(23)}  4500  4512 I chromium: [INFO:CONSOLE(12)] \"Bridge session initialized\"",
        # 5.7 Crash / Exception Leakage
        "--------- beginning of crash",
        f"{ts(24)}  4500  4512 E AndroidRuntime: FATAL EXCEPTION: main",
        f"Process: {package}, PID: 4500",
        "org.json.JSONException: Value {\"balance\":9500,\"status\":\"OK\"} cannot be converted to JSONArray",
        f"\tat {package}.ui.PaymentActivity.parseResponse(PaymentActivity.java:88)",
        # 5.8 Third-Party SDK Leakage
        "--------- beginning of main",
        f"{ts(25)}  4500  4512 D FCM     : fcm_token=cXaBcDeFgHiJkLmNoPqR:APA91bFakeFcmTokenForLogViperTesting123456",
        f"{ts(26)}  4500  4512 D CleverTap: CleverTapAPI setDebugLevel=3 accountId=TEST-ACCOUNT-123",
        # 5.9 Business Logic Hints
        f"{ts(27)}  4500  4512 I Checkout: final_price=499.00 discount_amount=100.00 coupon_code=VIP50 is_admin=false",
        f"{ts(28)}  4500  4512 I Orders  : order_id=100450",
        f"{ts(29)}  4500  4512 I Orders  : order_id=100451",
        # 5.10 System & Device-level
        f"{ts(30)}  4500  4512 W StrictMode: StrictMode policy violation: android.os.strictmode.CleartextNetworkViolation",
        f"{ts(31)}   512   512 W auditd  : type=1400 audit(0.0:99): avc: denied {{ read }} for comm=\"fintech\" scontext=u:r:untrusted_app:s0",
    ]


def generate_false_positive_lines() -> list[str]:
    """Return harmless logcat lines with placeholders, UUIDs, masked text, and versions."""
    return [
        "12-13 11:00:00.100  1200  1201 I AppInit : app_version=2.14.3 build=10402",
        "12-13 11:00:00.200  1200  1201 D Request : request_id=550e8400-e29b-41d4-a716-446655440000",
        "12-13 11:00:00.300  1200  1201 D Auth    : password=<password>",
        "12-13 11:00:00.400  1200  1201 D Auth    : password=********",
        '12-13 11:00:00.500  1200  1201 D Auth    : {"password":"null","token":"[REDACTED]"}',
        "12-13 11:00:00.600  1200  1201 I Pay     : card_ref=4111111111111112",  # fails Luhn
        "12-13 11:00:00.700  1200  1201 I ExampleTag: contact=user@example.com",  # allowlisted ExampleTag
        "12-13 11:00:00.800  1200  1201 I Lifecycle: onResume completed cleanly",
    ]


def generate_benchmark_lines(count: int = 100_000) -> list[str]:
    """Generate `count` realistic threadtime lines (mix of normal traffic and occasional leaks)."""
    templates = [
        "12-13 12:00:00.{ms:03d}  2100  2105 I Choreographer: Skipped 1 frames on main thread",
        "12-13 12:00:00.{ms:03d}  2100  2110 D ViewRootImpl: ViewPostIme pointer 0 event handled",
        "12-13 12:00:00.{ms:03d}  2100  2112 I RecyclerView: Layout pass completed in 2ms",
        "12-13 12:00:00.{ms:03d}  2100  2115 V NetworkCache: Cache hit for /v2/catalog/items",
        "12-13 12:00:00.{ms:03d}  2100  2120 I Metrics  : Frame render timing=8ms",
        "12-13 12:00:00.{ms:03d}  2100  2125 D AuthMgr  : password=BenchSyntheticSecret{i}",
    ]
    lines: list[str] = []
    for i in range(count):
        # 1% leak density, 99% normal telemetry
        tpl = templates[5] if (i % 100 == 0) else templates[i % 5]
        lines.append(tpl.format(ms=i % 1000, i=i))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic Android logcat files for LogViper.")
    parser.add_argument("--out", default="sample_vuln.log", help="Output path for vulnerable sample log.")
    parser.add_argument("--fp-out", default=None, help="Optional output path for false-positive test log.")
    parser.add_argument("--package", default="com.acme.fintech", help="Synthetic package name.")
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.write_text("\n".join(generate_vulnerable_lines(args.package)) + "\n", encoding="utf-8")
    print(f"Wrote vulnerable sample log ({out_path})")

    if args.fp_out:
        fp_path = Path(args.fp_out)
        fp_path.write_text("\n".join(generate_false_positive_lines()) + "\n", encoding="utf-8")
        print(f"Wrote false-positive sample log ({fp_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
