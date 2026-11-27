#!/usr/bin/env python3
"""Self-test for the DNSSEC ZSK rollover demo.

Two modes:
  python scripts/selftest.py unit
  python scripts/selftest.py e2e

The e2e mode starts real auth/admin/client Python processes on localhost ports,
uses real UDP DNS queries, persistent temporary volumes, HTTP fault injection,
SIGKILL, restart reconciliation, cache TTL checks and size checks.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import requests  # noqa: E402

from shared.config import (  # noqa: E402
    PHASE_DS_RETIRED,
    PHASE_DS_TRANSITION,
    STRATEGY_DOUBLE,
    STRATEGY_SINGLE,
    ZSK_FLAGS,
)
from shared.dnssec import (  # noqa: E402
    fixed_ksk,
    generate_key,
    key_tag,
    trust_anchor_rdata,
    verify_rrsig,
)
from shared.schedule import (  # noqa: E402
    assess_next_action,
    double_sign_schedule,
    evaluate_strategies,
    initial_timing_check,
    single_sign_schedule,
)
from shared.zone_builder import build_phase_bundle  # noqa: E402
from client_resolver.resolver import ProbeService  # noqa: E402
import dns.message  # noqa: E402
import dns.rdatatype  # noqa: E402

PASS = "PASS"
FAIL = "FAIL"
results: list[tuple[str, str, str]] = []


def check(name: str, condition: bool, detail: Any = "") -> None:
    if condition:
        results.append((PASS, name, str(detail)))
        print(f"  ✓ {name} {detail}")
    else:
        results.append((FAIL, name, str(detail)))
        print(f"  ✗ {name} {detail}")


def section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def free_port(udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def wait_http(url: str, proc: subprocess.Popen | None = None, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early code={proc.returncode}; see temp log")
        try:
            r = requests.get(url, timeout=0.8)
            if r.ok:
                return
        except Exception as exc:
            last = exc
        time.sleep(0.2)
    raise TimeoutError(f"timeout waiting for {url}: {last}")


def start_process(name: str, tmp: Path, port: int, env_extra: dict[str, str]) -> subprocess.Popen:
    log_path = tmp / f"{name}.log"
    log = open(log_path, "ab", buffering=0)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env.update(env_extra)
    proc = subprocess.Popen(
        [sys.executable, "-m", name],
        cwd=str(REPO),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    proc._log_path = str(log_path)  # type: ignore[attr-defined]
    proc._log_handle = log  # type: ignore[attr-defined]
    return proc


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=4)
    try:
        proc._log_handle.close()  # type: ignore[attr-defined]
    except Exception:
        pass


def get_json(url: str) -> Any:
    r = requests.get(url, timeout=5)
    r.raise_for_status()
    return r.json()


def post_json(url: str, payload: dict[str, Any] | None = None, timeout: float = 8) -> Any:
    r = requests.post(url, json=payload or {}, timeout=timeout)
    try:
        data = r.json()
    except ValueError:
        data = {"text": r.text}
    data["_status"] = r.status_code
    return data


def unit_tests() -> None:
    section("UNIT: DNSSEC wire sizes, signatures, schedule (both strategies)")
    keys = {
        "ksk": fixed_ksk(),
        "zsk_old": generate_key(ZSK_FLAGS),
        "zsk_new": generate_key(ZSK_FLAGS),
    }
    sign_time = 1795000000
    cap = 512
    all_ok = True
    max_single = 0
    max_double = 0
    bundles = {}
    all_phases = (
        "original",
        "prepublished",
        "swapped",
        "retired",
        PHASE_DS_TRANSITION,
        PHASE_DS_RETIRED,
    )
    for phase in all_phases:
        b = build_phase_bundle(
            phase, dnskey_ttl=30, a_ttl=15, keys=keys, sign_time=sign_time
        )
        bundles[phase] = b
        if phase == PHASE_DS_TRANSITION:
            max_double = max(max_double, b.dnskey_size, b.a_size)
        else:
            max_single = max(max_single, b.dnskey_size, b.a_size)
        dmsg = dns.message.from_wire(b.dnskey_wire)
        amsg = dns.message.from_wire(b.a_wire)
        dnskey_rrset = next(r for r in dmsg.answer if r.rdtype == dns.rdatatype.DNSKEY)
        dns_sig = next(
            sig
            for rr in dmsg.answer
            if rr.rdtype == dns.rdatatype.RRSIG
            for sig in rr
            if sig.type_covered == dns.rdatatype.DNSKEY
        )
        a_rrset = next(r for r in amsg.answer if r.rdtype == dns.rdatatype.A)
        a_sigs = [
            sig
            for rr in amsg.answer
            if rr.rdtype == dns.rdatatype.RRSIG
            for sig in rr
            if sig.type_covered == dns.rdatatype.A
        ]
        ok_d, detail_d = verify_rrsig(dnskey_rrset, dns_sig, trust_anchor_rdata(), sign_time + 10)
        # Every A RRSIG must verify against the matching cached DNSKEY.
        a_sig_ok = True
        for a_sig in a_sigs:
            zsk_rdata = next(r for r in dnskey_rrset if key_tag(r) == int(a_sig.key_tag))
            ok_a, detail_a = verify_rrsig(a_rrset, a_sig, zsk_rdata, sign_time + 10)
            a_sig_ok &= ok_a
        size_ok = b.dnskey_size <= 600 and b.a_size <= 600
        all_ok &= ok_d and a_sig_ok and size_ok and len(a_rrset) == 20
        print(
            f"    {phase}: KEY={b.dnskey_size}B A={b.a_size}B rrsigs={len(a_sigs)} "
            f"dnskey={ok_d} a={a_sig_ok} ({detail_a})"
        )
    check("all six phases sign/verify with fixed KSK and rotate ZSK", all_ok)
    check("single-sign max response stays 456 bytes", max_single == 456, f"max={max_single}")
    check("double-sign transition response is 561 bytes (extra Ed25519 RRSIG)", max_double == 561, f"max={max_double}")
    check("default cap 512 admits single-sign but rejects double-sign",
          max_single <= cap < max_double, (max_single, cap, max_double))
    check("double transition carries exactly two A RRSIGs", len(bundles[PHASE_DS_TRANSITION].a_rrsig_rrset) == 2)
    check("double retired returns to one A RRSIG", len(bundles[PHASE_DS_RETIRED].a_rrsig_rrset) == 1)

    # Single-sign cross-phase cache matrix. The False corners are the pairs that
    # TTL waiting makes non-coexistent while both buckets are unexpired.
    single_phases = ("original", "prepublished", "swapped", "retired")
    matrix_ok = True
    matrix_lines = []
    for key_phase in single_phases:
        kb = bundles[key_phase]
        for a_phase in single_phases:
            ab = bundles[a_phase]
            dns_entry = {"wire_b64": base64.b64encode(kb.dnskey_wire).decode()}
            a_entry = {"wire_b64": base64.b64encode(ab.a_wire).decode()}
            verdict = ProbeService.verify_combination(dns_entry, a_entry, sign_time + 10)
            if key_phase == "original":
                expected = a_phase in ("original", "prepublished")
            elif key_phase in ("prepublished", "swapped"):
                expected = True
            else:
                expected = a_phase in ("swapped", "retired")
            matrix_ok &= bool(verdict["ok"]) == expected
            if bool(verdict["ok"]) != expected:
                matrix_lines.append(f"{key_phase}+{a_phase}: got {verdict['ok']} expected {expected}")
    check("single-sign DNSKEY/A cache matrix matches TTL rollover invariants", matrix_ok, "; ".join(matrix_lines))

    # Double-sign matrix: the transition A RRset is signed by BOTH ZSKs, so it
    # validates against old-only, double and new-only DNSKEY caches alike. The
    # only impossible pair is new-only DNSKEY with an OLD-only-signed A RRset,
    # which cannot coexist after retirement because of the cache waits.
    ds_matrix_ok = True
    ds_lines = []
    dnskey_choices = {
        "old-only": bundles["original"],
        "double": bundles[PHASE_DS_TRANSITION],
        "new-only": bundles[PHASE_DS_RETIRED],
    }
    a_choices = {
        "old-signed": bundles["original"],
        "double-signed": bundles[PHASE_DS_TRANSITION],
        "new-signed": bundles[PHASE_DS_RETIRED],
    }
    expected_ds = {
        ("old-only", "old-signed"): True,
        ("old-only", "double-signed"): True,   # old RRSIG present
        ("old-only", "new-signed"): False,
        ("double", "old-signed"): True,
        ("double", "double-signed"): True,
        ("double", "new-signed"): True,
        ("new-only", "old-signed"): False,    # the cryptographically impossible corner
        ("new-only", "double-signed"): True,  # new RRSIG present
        ("new-only", "new-signed"): True,
    }
    for (kn, kb), (an, ab) in [( (kn, kb), (an, ab)) for kn, kb in dnskey_choices.items() for an, ab in a_choices.items()]:
        verdict = ProbeService.verify_combination(
            {"wire_b64": base64.b64encode(kb.dnskey_wire).decode()},
            {"wire_b64": base64.b64encode(ab.a_wire).decode()},
            sign_time + 10,
        )
        got = bool(verdict["ok"])
        if got != expected_ds[(kn, an)]:
            ds_matrix_ok = False
            ds_lines.append(f"{kn} x {an}: got {got} expected {expected_ds[(kn, an)]}")
    check("double-sign 3x3 cross validation matrix (both cross combos must really verify)",
          ds_matrix_ok, "; ".join(ds_lines))

    # Scheduling: no legacy cache.
    sched_s = single_sign_schedule(1000, 30, 15, None)
    sched_d = double_sign_schedule(1000, 30, 15, None)
    check("single-sign needs DNSKEY TTL + A TTL + 2 margins when no legacy cache",
          sched_s["required_seconds"] == 47 and sched_s["swap_earliest_at"] == 1031,
          sched_s)
    check("double-sign needs max(TTL)+margin when no legacy cache (31s)",
          sched_d["required_seconds"] == 31 and sched_d["retire_earliest_at"] == 1031, sched_d)

    # Scheduling with a pre-drill legacy cache expiring on its ORIGINAL fetched TTL.
    legacy = {
        "dnskey": {"fetched_at": 990, "ttl": 40, "expires_at": 1030},
        "a": {"fetched_at": 995, "ttl": 25, "expires_at": 1020},
    }
    sched_s2 = single_sign_schedule(1000, 8, 5, legacy)
    sched_d2 = double_sign_schedule(1000, 8, 5, legacy)
    check("single-sign swap waits for legacy DNSKEY expiry (1030+1), not just new TTL",
          sched_s2["swap_earliest_at"] == 1031, sched_s2)
    check("single-sign retire covers legacy A expiry too",
          sched_s2["retire_earliest_at"] >= 1021, sched_s2)
    check("double-sign retire waits for the longer legacy bucket",
          sched_d2["retire_earliest_at"] == 1031, sched_d2)

    # Strategy evaluation under cap/deadline.
    sizes = {p: {"dnskey": bundles[p].dnskey_size, "a": bundles[p].a_size} for p in all_phases}
    ev = evaluate_strategies(1000, 30, 15, 180, 512, sizes, None)
    check("cap 512: single feasible, double over cap, auto picks single",
          ev["chosen"] == STRATEGY_SINGLE and ev[STRATEGY_SINGLE]["feasible"]
          and not ev[STRATEGY_DOUBLE]["size_ok"], ev["chosen"])
    ev2 = evaluate_strategies(1000, 30, 15, 180, 600, sizes, None)
    check("cap 600: both fit, auto still prefers single", ev2["chosen"] == STRATEGY_SINGLE)
    ev3 = evaluate_strategies(1000, 30, 15, 20, 600, sizes, None)
    check("tight deadline: single fails timing, double (31s) also fails -> no strategy",
          ev3["chosen"] is None and not ev3[STRATEGY_SINGLE]["time_ok"]
          and not ev3[STRATEGY_DOUBLE]["time_ok"], ev3["chosen"])
    # Deadline 40s: single needs 47 (fail), double needs 31 (ok) -> auto picks double.
    ev4 = evaluate_strategies(1000, 30, 15, 40, 600, sizes, None)
    check("deadline 40s + cap 600: single infeasible, double feasible, auto picks double",
          ev4["chosen"] == STRATEGY_DOUBLE, (ev4[STRATEGY_SINGLE]["reason"], ev4[STRATEGY_DOUBLE]["reason"]))

    bad_deadline = initial_timing_check(1000, 30, 15, 40)
    check("legacy timing helper rejects deadline shorter than single-sign wait", not bad_deadline["feasible"], bad_deadline["reason"])
    good_deadline = initial_timing_check(1000, 8, 5, 300)
    check("generous deadline is feasible (legacy helper)", good_deadline["feasible"], {k: good_deadline[k] for k in ("required_seconds", "deadline_at", "retire_earliest_at")})

    wait = assess_next_action("prepublished", 1005, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("prepublish waits DNSKEY TTL+margin", wait["action"] == "wait" and wait["earliest_at"] == 1009, wait)
    publish = assess_next_action("prepublished", 1009, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("swap is allowed after DNSKEY TTL+margin", publish["action"] == "publish" and publish["publish_phase"] == "swapped", publish)
    hold = assess_next_action("prepublished", 1295, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("late prepublish holds current phase when A wait would miss deadline", hold["action"] == "hold_deadline", hold.get("hold_reason"))
    swapped_hold = assess_next_action("swapped", 1041, {"swapped": 1020}, {"dnskey_ttl": 4, "a_ttl": 20, "deadline_drill": 1030})
    check("actual late swapped phase holds old ZSK instead of unsafe retire", swapped_hold["action"] == "hold_deadline", swapped_hold.get("hold_reason"))

    # Double-sign orchestration assessment.
    ds_wait = assess_next_action(
        PHASE_DS_TRANSITION, 1005,
        {PHASE_DS_TRANSITION: 1000},
        {"strategy": STRATEGY_DOUBLE, "dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300, "legacy": {}},
    )
    check("double transition waits max TTL+margin before retire",
          ds_wait["action"] == "wait" and ds_wait["earliest_at"] == 1009, ds_wait)
    ds_go = assess_next_action(
        PHASE_DS_TRANSITION, 1009,
        {PHASE_DS_TRANSITION: 1000},
        {"strategy": STRATEGY_DOUBLE, "dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300, "legacy": {}},
    )
    check("double transition publishes ds_retired once waits elapse",
          ds_go["action"] == "publish" and ds_go["publish_phase"] == PHASE_DS_RETIRED, ds_go)
    ds_done = assess_next_action(
        PHASE_DS_RETIRED, 1010,
        {PHASE_DS_RETIRED: 1009},
        {"strategy": STRATEGY_DOUBLE, "dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300, "legacy": {}},
    )
    check("double retired phase reports complete", ds_done["action"] == "complete", ds_done)


def e2e_tests() -> None:
    section("E2E: starting real auth/admin/client processes")
    tmp = Path(tempfile.mkdtemp(prefix="dnsroll-selftest-"))
    auth_dir, admin_dir, client_dir = tmp / "auth", tmp / "admin", tmp / "client"
    for d in (auth_dir, admin_dir, client_dir):
        d.mkdir()
    auth_http = free_port()
    admin_http = free_port()
    client_http = free_port()
    dns_port = free_port(udp=True)
    auth_url = f"http://127.0.0.1:{auth_http}"
    admin_url = f"http://127.0.0.1:{admin_http}"
    client_url = f"http://127.0.0.1:{client_http}"

    auth_proc = start_process(
        "auth_dns.app", tmp, auth_http,
        {
            "AUTH_DATA_DIR": str(auth_dir), "AUTH_HTTP_HOST": "127.0.0.1",
            "AUTH_HTTP_PORT": str(auth_http), "DNS_BIND_HOST": "127.0.0.1",
            "DNS_PORT": str(dns_port),
        },
    )
    admin_proc = start_process(
        "admin_web.app", tmp, admin_http,
        {
            "ADMIN_DATA_DIR": str(admin_dir), "ADMIN_HOST": "127.0.0.1",
            "ADMIN_PORT": str(admin_http), "AUTH_HTTP_URL": auth_url,
            "CLIENT_HTTP_URL": client_url,
        },
    )
    client_proc = start_process(
        "client_resolver.app", tmp, client_http,
        {
            "CLIENT_DATA_DIR": str(client_dir), "CLIENT_HOST": "127.0.0.1",
            "CLIENT_PORT": str(client_http), "AUTH_HTTP_URL": auth_url,
            "DNS_SERVER": "127.0.0.1", "DNS_PORT": str(dns_port),
        },
    )
    try:
        wait_http(f"{auth_url}/health", auth_proc)
        wait_http(f"{client_url}/health", client_proc)
        wait_http(f"{admin_url}/health", admin_proc)
        time.sleep(0.8)  # let startup reconciliation finish

        section("E2E: initial infeasible parameters preserve original zone and cache")
        # Prime the real client cache from the original zone first; every later
        # feasibility/start attempt must leave these buckets untouched.
        primed0 = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("client primes original DNSKEY+A over real UDP", primed0.get("ok"), primed0.get("error"))
        cache_before = get_json(f"{client_url}/api/cache")
        check("original cache buckets recorded with fetched TTLs",
              cache_before["dnskey"]["ttl"] == 30 and cache_before["a"]["ttl"] == 15,
              (cache_before["dnskey"]["ttl"], cache_before["a"]["ttl"]))

        bad_cap = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 400, "retire_seconds": 300, "strategy": "auto",
        })
        check("cap=400 is rejected with measured-size reason (both strategies over cap)",
              bad_cap.get("ok") is False and "456" in json.dumps(bad_cap, ensure_ascii=False),
              bad_cap.get("error") or bad_cap)
        auth = get_json(f"{auth_url}/state")
        check("authority remains original and has no plan after cap failure", auth["phase"] == "original" and auth["plan"] is None, auth["phase"])
        cache_after_fail = get_json(f"{client_url}/api/cache")
        check("client cache is NOT cleared by a rejected start",
              cache_after_fail["dnskey"]["expires_at"] == cache_before["dnskey"]["expires_at"]
              and cache_after_fail["a"]["expires_at"] == cache_before["a"]["expires_at"])

        bad_deadline = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 30, "a_ttl": 15, "udp_cap": 600, "retire_seconds": 20, "strategy": "auto",
        })
        check("too-short deadline rejects both strategies", bad_deadline.get("ok") is False and "不可行" in json.dumps(bad_deadline, ensure_ascii=False))
        auth = get_json(f"{auth_url}/state")
        check("authority still original after deadline failure", auth["phase"] == "original" and auth["plan"] is None)

        cap455 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 455, "retire_seconds": 300, "strategy": "auto",
        })
        check("cap=455 rejects exact 456-byte single-sign A response",
              cap455.get("feasible") is False and cap455["timing"]["single_sign"]["size_max"] == 456)
        cap456 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 456, "retire_seconds": 300, "strategy": "auto",
        })
        check("cap=456 fits single-sign maximum (double still over cap)",
              cap456.get("feasible") is True and cap456.get("strategy") == "single_sign"
              and cap456["timing"]["double_sign"]["size_ok"] is False)
        cap561 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 561, "retire_seconds": 300, "strategy": "double_sign",
        })
        check("cap=561 admits explicit double-sign transition",
              cap561.get("feasible") is True and cap561.get("strategy") == "double_sign"
              and cap561["sizes"]["ds_transition"]["a"] == 561)
        cap560 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 560, "retire_seconds": 300, "strategy": "double_sign",
        })
        check("cap=560 still rejects double-sign while single remains possible",
              cap560.get("feasible") is False and cap560["timing"]["double_sign"]["size_max"] == 561)

        section("E2E: starting a rollover never clears the client cache")
        started = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 512, "retire_seconds": 300, "strategy": "single_sign",
        })
        check("feasible single-sign rollover starts and publishes prepublished",
              started.get("ok") and started["auth"]["phase"] == "prepublished", started.get("error", ""))
        cache_after_start = get_json(f"{client_url}/api/cache")
        check("pre-drill cache buckets survive rollover start with original fetched TTL",
              cache_after_start["dnskey"]["expires_at"] == cache_before["dnskey"]["expires_at"]
              and cache_after_start["a"]["expires_at"] == cache_before["a"]["expires_at"]
              and cache_after_start["dnskey"]["ttl"] == 30 and cache_after_start["a"]["ttl"] == 15)
        plan = get_json(f"{auth_url}/state")["plan"]
        check("authority plan records legacy cache expiries from fetched TTLs",
              plan["legacy"]["dnskey"] == cache_before["dnskey"]["expires_at"]
              and plan["legacy"]["a"] == cache_before["a"]["expires_at"], plan.get("legacy"))

        section("E2E: single-sign cache combinations, TTL expiry and UDP limit")
        t1 = int(started["auth"]["now"])

        r = post_json(f"{client_url}/api/probe", {})
        check("prepublished: original cached DNSKEY+A still verify (no forced refresh)",
              r.get("ok") and r["sources"] == {"dnskey": "cache", "a": "cache"}, r["sources"])
        check("20 A records received", r["verification"]["address_count"] == 20)
        check("response sizes within cap", r["size_ok"] and r["wire_sizes"]["a"] == 456 and r["wire_sizes"]["dnskey"] in (228, 276), r["wire_sizes"])

        # Force a full refresh inside prepublished to exercise the new-ZSK DNSKEY
        # and old-ZSK-signed A over real UDP.
        fresh = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("prepublished fresh DNSKEY+A verify", fresh["ok"] and fresh["wire_sizes"]["dnskey"] == 276, fresh["wire_sizes"])

        # Prime both caches shortly before swap; these RRsets remain valid after swap.
        post_json(f"{auth_url}/clock/advance", {"seconds": 6})
        primed = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("prime caches at T+6 while still prepublished", primed["auth_phase"] == "prepublished", primed["cache"])
        d_fetch = primed["cache"]["dnskey"]["fetched_at"]
        a_fetch = primed["cache"]["a"]["fetched_at"]
        # A plain probe while both buckets are unexpired must be served entirely
        # from cache (no early invalidation, no new TTL overriding fetched TTL).
        cached_combo = post_json(f"{client_url}/api/probe", {})
        check("unexpired prepub DNSKEY + old A/RRSIG served from cache and verify",
              cached_combo["ok"] and cached_combo["sources"] == {"dnskey": "cache", "a": "cache"},
              cached_combo["sources"])

        # The pre-drill DNSKEY cache was fetched under the original zone TTL of
        # 30s, so the swap must wait for that legacy expiry (plus margin), not
        # merely the new 8s DNSKEY TTL. Advance to that real boundary.
        legacy_dnskey_expiry = plan["legacy"]["dnskey"]
        now_before_swap = get_json(f"{auth_url}/state")["now"]
        advance_to_swap = (legacy_dnskey_expiry + 1) - now_before_swap
        adv = post_json(f"{admin_url}/api/clock/advance", {"seconds": max(advance_to_swap, 0)})
        check("admin publishes swapped only after legacy DNSKEY cache expires",
              adv["auth"]["phase"] == "swapped", adv.get("assessment"))

        combo_oldkey_newa = post_json(f"{client_url}/api/probe", {"force": "a"})
        check("cached/fresh double DNSKEY + freshly swapped new-ZSK A verifies",
              combo_oldkey_newa["ok"] and combo_oldkey_newa["sources"]["a"] == "udp")

        combo_newkey_newa = post_json(f"{client_url}/api/probe", {"force": "dnskey"})
        check("fresh swapped DNSKEY + current A verifies", combo_newkey_newa["ok"] and combo_newkey_newa["sources"]["dnskey"] == "udp")
        swap_dns_fetch = combo_newkey_newa["cache"]["dnskey"]["fetched_at"]
        swap_time = int(get_json(f"{auth_url}/state")["first_effective"]["swapped"])

        # Mid-way: both swap-time buckets still unexpired (A TTL=5, DNSKEY TTL=8).
        mid_now = get_json(f"{auth_url}/state")["now"]
        mid_advance = (swap_time + 3) - mid_now
        if mid_advance > 0:
            post_json(f"{auth_url}/clock/advance", {"seconds": mid_advance})
        mid_cache = post_json(f"{client_url}/api/probe", {})
        check("three seconds after swap both swap-time caches remain valid",
              mid_cache["sources"] == {"dnskey": "cache", "a": "cache"}, mid_cache["sources"])

        # Reach A_TTL after swap while DNSKEY TTL=8 still has time left.
        now2 = get_json(f"{auth_url}/state")["now"]
        to_a_expiry = (swap_time + 5) - now2
        if to_a_expiry > 0:
            post_json(f"{auth_url}/clock/advance", {"seconds": to_a_expiry})
        expiry_probe = post_json(f"{client_url}/api/probe", {})
        check("at A TTL boundary A refreshes while DNSKEY keeps its fetch timestamp",
              expiry_probe["sources"] == {"dnskey": "cache", "a": "udp"} and
              expiry_probe["cache"]["dnskey"]["fetched_at"] == swap_dns_fetch,
              {"sources": expiry_probe["sources"], "dns": expiry_probe["cache"]["dnskey"]})

        pre_retire = expiry_probe
        check("A refresh occurs while authority is still swapped", pre_retire["auth_phase"] == "swapped")
        # Retirement needs A TTL+margin after the actual swap effective time.
        now3 = get_json(f"{auth_url}/state")["now"]
        to_retire = (swap_time + 5 + 1) - now3
        if to_retire > 0:
            post_json(f"{auth_url}/clock/advance", {"seconds": to_retire})
        adv_retire = post_json(f"{admin_url}/api/reconcile", {})
        check("admin retires old ZSK after A TTL+margin from actual swap time",
              adv_retire["auth"]["phase"] == "retired", adv_retire.get("assessment"))

        retire_combo = post_json(f"{client_url}/api/probe", {})
        check("unexpired old double-DNSKEY cache + swapped A cache verifies after retire",
              retire_combo["ok"] and retire_combo["sources"] == {"dnskey": "cache", "a": "cache"}, retire_combo["sources"])
        fresh_dnskey = post_json(f"{client_url}/api/probe", {"force": "dnskey"})
        check("fresh retired DNSKEY + unexpired A cache verifies", fresh_dnskey["ok"] and fresh_dnskey["sources"]["dnskey"] == "udp" and fresh_dnskey["sources"]["a"] == "cache")

        section("E2E: double-sign strategy end to end over real UDP")
        # Explicit reset is the only path that returns authority to original;
        # it also clears the client cache deliberately for a clean second drill.
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        check("after explicit reset authority is original again", get_json(f"{auth_url}/state")["phase"] == "original")
        ds_prime = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("re-prime original zone before double-sign drill", ds_prime["ok"] and ds_prime["wire_sizes"]["a"] == 456)
        ds_started = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 600, "retire_seconds": 300, "strategy": "double_sign",
        })
        check("double-sign rollover starts into ds_transition",
              ds_started.get("ok") and ds_started["auth"]["phase"] == "ds_transition", ds_started.get("error"))
        ds_plan = get_json(f"{auth_url}/state")["plan"]
        check("persisted plan strategy is double_sign", ds_plan["strategy"] == "double_sign")
        check("double-start also preserves pre-drill cache",
              get_json(f"{client_url}/api/cache")["a"]["expires_at"] == ds_prime["cache"]["a"]["expires_at"])

        # The four coexistent combos during the transition.
        c1 = post_json(f"{client_url}/api/probe", {})
        check("DS: old cached DNSKEY x old cached A verifies", c1["ok"] and c1["sources"] == {"dnskey": "cache", "a": "cache"}, c1["sources"])
        c2 = post_json(f"{client_url}/api/probe", {"force": "dnskey"})
        check("DS: fresh double DNSKEY x old cached A verifies", c2["ok"] and c2["sources"]["dnskey"] == "udp" and c2["sources"]["a"] == "cache")
        c3 = post_json(f"{client_url}/api/probe", {"force": "a"})
        check("DS: cached double DNSKEY x fresh double-RRSIG A verifies (real cross validation)",
              c3["ok"] and c3["sources"]["a"] == "udp", c3.get("verification", {}).get("checks"))
        check("DS transition A response is exactly 561 bytes with two RRSIGs",
              c3["wire_sizes"]["a"] == 561 and c3["size_ok"], c3["wire_sizes"])
        c4 = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("DS: fresh double DNSKEY x fresh double A verifies", c4["ok"] and c4["sources"] == {"dnskey": "udp", "a": "udp"})

        # Advance beyond both TTLs plus the legacy-bucket wait; orchestrator retires.
        auth_state = get_json(f"{auth_url}/state")
        earliest_retire = ds_plan["schedule"]["retire_earliest_at"]
        now0 = auth_state["now"]
        if earliest_retire > now0:
            post_json(f"{auth_url}/clock/advance", {"seconds": earliest_retire - now0})
        ds_adv = post_json(f"{admin_url}/api/reconcile", {})
        check("admin publishes ds_retired after all old caches expire",
              ds_adv["auth"]["phase"] == "ds_retired", ds_adv.get("assessment"))
        ds_done = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("ds_retired fresh answer verifies and shrinks back to 456B single RRSIG",
              ds_done["ok"] and ds_done["wire_sizes"]["a"] == 456, ds_done["wire_sizes"])

        section("E2E: auto strategy falls back to double when single misses deadline")
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        post_json(f"{client_url}/api/probe", {"force": "both"})
        # Single needs D+A+2 = 47s; double needs max(D,A)+1 = 31s. Deadline 40s
        # rejects single but admits double; cap 600 allows the 561B response.
        auto = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 30, "a_ttl": 15, "udp_cap": 600, "retire_seconds": 40, "strategy": "auto",
        })
        check("auto selects double_sign when single is too slow",
              auto.get("ok") and auto["auth"]["phase"] == "ds_transition"
              and auto["evaluation"]["strategy"] == "double_sign", auto.get("evaluation"))
        auto_under_512 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 30, "a_ttl": 15, "udp_cap": 512, "retire_seconds": 40, "strategy": "auto",
        })
        check("with cap 512 the same deadline leaves neither strategy feasible",
              auto_under_512.get("feasible") is False, auto_under_512.get("errors"))
        # A pure /plan/check must not mutate the running drill at all.
        check("plan/check does not mutate the authority phase",
              get_json(f"{auth_url}/state")["phase"] == "ds_transition")

        section("E2E: injected phase-not-effective then recovery")
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        params = {"dnskey_ttl": 4, "a_ttl": 3, "udp_cap": 512, "retire_seconds": 300, "strategy": "single_sign"}
        started2 = post_json(f"{admin_url}/api/rollover/start", params)
        check("fault-scenario rollover starts", started2.get("ok") and started2["auth"]["phase"] == "prepublished")
        t_fault = int(started2["auth"]["now"])
        post_json(f"{admin_url}/api/fault", {"mode": "reject", "phase": "swapped"})
        rejected = post_json(f"{admin_url}/api/clock/advance", {"seconds": 5})
        auth = get_json(f"{auth_url}/state")
        check("reject fault leaves authority in prepublished", auth["phase"] == "prepublished", rejected.get("assessment"))
        check("admin ledger records no-effect failure", any(e["kind"] == "publish_failed_or_unknown" and "未使阶段生效" in e["message"] for e in rejected["view"]["ledger"]))
        post_json(f"{admin_url}/api/fault", {"mode": "none"})
        recovered = post_json(f"{admin_url}/api/reconcile", {})
        check("after clearing fault, reconciliation publishes swapped at actual later time", recovered["auth"]["phase"] == "swapped", recovered.get("assessment"))
        t_swap_actual = int(recovered["auth"]["first_effective"]["swapped"])
        check("swapped first-effective is actual publish time, not backdated", t_swap_actual >= t_fault + 5, t_swap_actual)

        section("E2E: effective-but-receipt-lost, admin SIGKILL, downtime cache expiry")
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 4, "a_ttl": 3, "udp_cap": 512, "retire_seconds": 300, "strategy": "single_sign",
        })
        post_json(f"{admin_url}/api/clock/advance", {"seconds": 5})
        post_json(f"{admin_url}/api/fault", {"mode": "drop_once", "phase": "retired"})
        dropped = post_json(f"{admin_url}/api/clock/advance", {"seconds": 4})
        auth = get_json(f"{auth_url}/state")
        check("authority committed retired despite lost HTTP receipt", auth["phase"] == "retired", auth["phase"])
        check("admin ledger records uncertain/lost receipt", any("回执/传输丢失" in e.get("message", "") for e in dropped["view"]["ledger"]), "")
        first_retired = auth["first_effective"]["retired"]
        effective_retired_events = [c for c in auth["publish_calls"] if c.get("phase") == "retired" and c.get("result") == "effective"]
        check("retired phase has exactly one effective commit event", len(effective_retired_events) == 1, len(effective_retired_events))

        primed_down = post_json(f"{client_url}/api/probe", {"force": "both"})
        down_fetch = int(primed_down["drill_now"])
        check("cache primed before admin abort", primed_down["ok"])

        abort = post_json(f"{admin_url}/api/admin/abort", {})
        check("abort endpoint acknowledges SIGKILL", abort.get("ok") is True, abort)
        try:
            admin_proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            admin_proc.kill()
            raise
        check("admin process is dead from SIGKILL", admin_proc.returncode == -9, admin_proc.returncode)
        admin_down = False
        try:
            get_json(f"{admin_url}/health")
        except Exception:
            admin_down = True
        check("admin HTTP is unavailable", admin_down)

        auth_during_down = get_json(f"{auth_url}/state")
        check("authority still answers/control and remains retired", auth_during_down["phase"] == "retired")
        udp_during_down = post_json(f"{client_url}/api/probe", {})
        check("UDP trial/validation still works with admin down", udp_during_down["ok"] and udp_during_down["auth_phase"] == "retired")

        # A TTL=3: at +3 A expires; DNSKEY TTL=4 remains valid until +4.
        get_json  # noop
        post_json(f"{auth_url}/clock/advance", {"seconds": 3})
        after_a_ttl = post_json(f"{client_url}/api/probe", {})
        check("with admin down, A expires on original timestamp but DNSKEY remains cached",
              after_a_ttl["sources"] == {"dnskey": "cache", "a": "udp"} and
              after_a_ttl["cache"]["dnskey"]["fetched_at"] == down_fetch and
              after_a_ttl["cache"]["dnskey"]["remaining"] == 1,
              after_a_ttl["cache"])
        post_json(f"{auth_url}/clock/advance", {"seconds": 1})
        after_dns_ttl = post_json(f"{client_url}/api/probe", {})
        check("one second later DNSKEY also expires and is refetched over UDP",
              after_dns_ttl["sources"]["dnskey"] == "udp" and after_dns_ttl["ok"], after_dns_ttl["sources"])

        section("E2E: restart admin and reconcile from authority actual phase/time")
        # Close old log handle before spawning a replacement on the same port.
        try:
            admin_proc._log_handle.close()  # type: ignore[attr-defined]
        except Exception:
            pass
        admin_proc = start_process(
            "admin_web.app", tmp, admin_http,
            {
                "ADMIN_DATA_DIR": str(admin_dir), "ADMIN_HOST": "127.0.0.1",
                "ADMIN_PORT": str(admin_http), "AUTH_HTTP_URL": auth_url,
                "CLIENT_HTTP_URL": client_url,
            },
        )
        wait_http(f"{admin_url}/health", admin_proc)
        deadline_poll = time.time() + 10
        reconciled = None
        while time.time() < deadline_poll:
            reconciled = get_json(f"{admin_url}/api/state")
            if reconciled.get("live_auth", {}).get("phase") == "retired":
                break
            time.sleep(0.25)
        check("restarted admin adopts authority phase retired", reconciled and reconciled["live_auth"]["phase"] == "retired")
        check("restarted admin retained persistent ledger", len(reconciled["view"]["ledger"]) > 0)
        post_json(f"{admin_url}/api/reconcile", {})
        auth_after = get_json(f"{auth_url}/state")
        check("first-effective retired timestamp is unchanged after restart", auth_after["first_effective"]["retired"] == first_retired)
        events_after = [c for c in auth_after["publish_calls"] if c.get("phase") == "retired" and c.get("result") == "effective"]
        check("restart/reconcile does not apply already-effective phase twice", len(events_after) == 1, len(events_after))

        section("E2E: restart authoritative process from its persistent volume")
        auth_env = {
            "AUTH_DATA_DIR": str(auth_dir), "AUTH_HTTP_HOST": "127.0.0.1",
            "AUTH_HTTP_PORT": str(auth_http), "DNS_BIND_HOST": "127.0.0.1",
            "DNS_PORT": str(dns_port),
        }
        stop_process(auth_proc)
        auth_proc = start_process("auth_dns.app", tmp, auth_http, auth_env)
        wait_http(f"{auth_url}/health", auth_proc)
        auth_restarted = get_json(f"{auth_url}/state")
        check("restarted authority restores actual retired phase", auth_restarted["phase"] == "retired")
        check("restarted authority restores original first-effective time",
              auth_restarted["first_effective"]["retired"] == first_retired)
        post_json(f"{admin_url}/api/reconcile", {})
        auth_udp_after_restart = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("UDP validation succeeds after authority restart", auth_udp_after_restart["ok"], auth_udp_after_restart.get("error", ""))

        section("E2E: late delay makes safe retirement impossible; hold current phase")
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        hold_started = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 4, "a_ttl": 4, "udp_cap": 512, "retire_seconds": 30, "strategy": "single_sign",
        })
        check("deadline-hold scenario starts feasibly", hold_started.get("ok"))
        held = post_json(f"{admin_url}/api/clock/advance", {"seconds": 40})
        auth_held = get_json(f"{auth_url}/state")
        check("late clock holds prepublished and does not skip into unsafe swap/retire",
              auth_held["phase"] == "prepublished" and held["assessment"]["action"] == "hold_deadline",
              held.get("assessment", {}).get("hold_reason"))

        section("E2E: double-sign late delay holds ds_transition instead of unsafe retire")
        post_json(f"{admin_url}/api/reset", {})
        time.sleep(0.3)
        post_json(f"{client_url}/api/probe", {"force": "both"})
        # Generous enough to start despite the pre-drill legacy cache; a large
        # clock jump afterwards makes the deadline unreachable.
        ds_hold_start = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 4, "a_ttl": 4, "udp_cap": 600, "retire_seconds": 120, "strategy": "double_sign",
        })
        check("double-sign hold scenario starts feasibly", ds_hold_start.get("ok"), ds_hold_start.get("error"))
        ds_held = post_json(f"{admin_url}/api/clock/advance", {"seconds": 200})
        auth_ds_held = get_json(f"{auth_url}/state")
        check("late clock holds ds_transition and never publishes unsafe ds_retired",
              auth_ds_held["phase"] == "ds_transition" and ds_held["assessment"]["action"] == "hold_deadline",
              ds_held.get("assessment", {}).get("hold_reason"))
        held_probe = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("held double-transition answers still validate (double RRSIG retained)",
              held_probe["ok"] and held_probe["wire_sizes"]["a"] == 561, held_probe.get("error"))

        print(f"\nLogs and persistent volumes retained at: {tmp}")
        print("Files:", "\n  ".join(str(p) for p in tmp.iterdir()))
        return tmp
    finally:
        # Leave processes up if an assertion unexpectedly raises? The script exits
        # and temp logs are useful; always clean child processes.
        stop_process(admin_proc)
        stop_process(client_proc)
        stop_process(auth_proc)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode in ("unit", "all"):
        unit_tests()
    if mode in ("e2e", "all"):
        e2e_tests()
    failed = [r for r in results if r[0] == FAIL]
    section(f"SELFTEST SUMMARY: {len(results) - len(failed)} passed, {len(failed)} failed")
    for status, name, detail in results:
        if status == FAIL:
            print(f"FAIL: {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
