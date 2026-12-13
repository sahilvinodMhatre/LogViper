"""Regression tests for real-world Android logcat false positives and target scoping."""

from __future__ import annotations

from logviper.config import LogViperConfig
from logviper.parsing.parser import LogcatParser
from logviper.pipeline import AnalysisPipeline


def test_realworld_aosp_false_positives_suppressed() -> None:
    lines = [
        "12-13 16:30:00.001   606   606 I BiometricService/Sensor: updateStrength: Before(ID(4), oemStrength: 15, modality 8, state: 0, cookie: 0) After(ID(4), oemStrength: 15, modality 8, state: 0, cookie: 0)",
        "12-13 16:30:00.002   606   606 I BiometricScheduler/FaceProvider: [Added] {[0] FaceInternalCleanupClient, proto=7, owner=android, cookie=0, requestId=-1, userId=0}, new queue size: 1",
        "12-13 16:30:00.003   606   606 D SystemServerTimingAsync: ssm.onCompletedEventUser-0_{|Unlocked|}_com.android.server.credentials.CredentialManagerService",
        "12-13 16:30:00.004  4536  4536 D InputMethodManager: showSoftInput() view=com.google.android.material.textfield.TextInputEditText{6f9fc5a} reason=SHOW_SOFT_INPUT token=android.os.BinderProxy",
        "12-13 16:30:00.005   502   502 I wificond: 5Ghz DFS frequencies: 5180 5200 5220 5240 5260 5280 5300 5320",
        "12-13 16:30:00.006  4536  4536 I jank_cuj_events_begin_request: [69,1797154481717471000,161934854400,1@0@infosecadventures.allsafe]",
        "12-13 16:30:00.007   300   300 I apexd   : Successfully mounted package /data/apex/decompressed/com.android.resolv@340818080.decompressed.apex",
        "12-13 16:30:00.008  1454  1454 F DEBUG   :     rax 0000000000000000  rbx 00007cd5c3040eb8  rcx 00007cd8c9072610",
        "12-13 16:30:00.009  4536  4536 W InteractionJankMonitor: java.lang.IllegalArgumentException: Must pass in a valid surface control if only instrument surface; ",
        "12-13 16:30:00.010  4536  4536 W InteractionJankMonitor: \tat com.android.internal.jank.InteractionJankMonitor.begin(InteractionJankMonitor.java:611)",
        "12-13 16:30:00.011  1002  1002 D NetworkMonitor/100: PROBE_HTTP http://connectivitycheck.gstatic.com/generate_204",
        "12-13 16:30:00.012  1002  1002 D NetworkMonitor/100: PROBE_FALLBACK http://play.googleapis.com/generate_204",
        "12-13 16:30:00.013  5530  5530 I ndroid.settings: Not starting debugger since process cannot load the jdwp agent.",
        "12-13 16:30:00.014   606   606 I DisplayDeviceRepository: Display device added: DisplayDeviceInfo{FLAG_SECURE=false}",
        "12-13 16:30:00.015   606   606 I ContextImpl: Calling a method in the system process without a qualified user: android.app.ContextImpl.sendBroadcastMultiplePermissions",
        "12-13 16:30:00.016   400   400 I HealthServiceWrapperAidl: health: HealthServiceWrapper listening to AIDL HAL",
    ]
    entries = list(LogcatParser(default_year=2026).parse_lines(lines))
    res = AnalysisPipeline(config=LogViperConfig(include_all_processes=True)).run(entries)
    assert res.findings == []


def test_target_package_scoping_ignores_unrelated_apps_and_keeps_target() -> None:
    lines = [
        "12-13 16:35:00.001   900   900 I ActivityManager: Start proc 4536:infosecadventures.allsafe/u0a210 for activity {infosecadventures.allsafe/.MainActivity}",
        "12-13 16:35:00.002   900   900 I ActivityManager: Start proc 2934:com.google.android.tts/u0a111 for service {com.google.android.tts/.TtsService}",
        "12-13 16:35:00.003   867   867 I WindowManagerShell: Transition requested: Intent { act=android.intent.action.MAIN cat=[android.intent.category.LAUNCHER] flg=0x10200000 cmp=infosecadventures.allsafe/.MainActivity }",
        "12-13 16:35:00.004  2934  2942 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0xd in tid 2942, pid 2934 (gle.android.tts)",
        "12-13 16:35:00.005  4536  4536 D AllsafeAuth: password=RealTargetSecret88",
    ]
    entries = list(LogcatParser(default_year=2026).parse_lines(lines))
    res = AnalysisPipeline(
        config=LogViperConfig(),
        target_package="infosecadventures.allsafe",
    ).run(entries)

    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "LH-AUTH-001"
    assert res.findings[0].matched_value == "RealTargetSecret88"


def test_user_entered_secret_kv_detected() -> None:
    line = "12-13 18:05:46.262  8513  8513 D ALLSAFE : User entered secret: pass123"
    entries = list(LogcatParser(default_year=2026).parse_lines([line]))
    res = AnalysisPipeline(config=LogViperConfig(), target_package="infosecadventures.allsafe").run(entries)
    assert any(f.rule_id == "LH-AUTH-001" and f.matched_value == "pass123" for f in res.findings)


def test_full_cache_and_user_de_path_captured() -> None:
    line = "12-13 19:25:14.805  9652  9652 W ziparchive: Unable to open '/data/user_de/0/ebfrqd.bdisic.nm/cache/main.dm': No such file or directory"
    entries = list(LogcatParser(default_year=2026).parse_lines([line]))
    res = AnalysisPipeline(
        config=LogViperConfig(min_severity="info"),
        target_package="ebfrqd.bdisic.nm",
    ).run(entries)
    cache_hits = [f for f in res.findings if f.rule_id == "LH-INT-016"]
    assert cache_hits
    assert cache_hits[0].matched_value == "/data/user_de/0/ebfrqd.bdisic.nm/cache/main.dm"
    assert any(
        f.rule_id == "LH-INT-005" and f.matched_value == "/data/user_de/0/ebfrqd.bdisic.nm/cache/main.dm"
        for f in res.findings
    )
