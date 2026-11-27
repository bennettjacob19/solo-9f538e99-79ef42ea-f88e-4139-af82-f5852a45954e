from __future__ import annotations

import os
import socket
import struct
import time
from typing import Any

from flask import Flask, jsonify, request

from shared.config import (
    DEFAULT_A_TTL,
    DEFAULT_DNSKEY_TTL,
    DEFAULT_RETIRE_SECONDS,
    DEFAULT_UDP_CAP,
    NEXT_PHASE,
    PHASE_DS_TRANSITION,
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    STRATEGY_AUTO,
    STRATEGY_DOUBLE,
    STRATEGY_SINGLE,
    STRATEGIES,
    ZSK_FLAGS,
)
from shared.dnssec import ds_sha256_text, generate_key
from shared.schedule import evaluate_strategies, initial_timing_check, legacy_expiries
from shared.zone_builder import all_phase_sizes

from .state import AuthState


def _int_field(body: dict[str, Any], name: str, default: int | None = None) -> int:
    value = body.get(name, default)
    if value is None:
        raise ValueError(f"缺少参数 {name}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"参数 {name} 必须是整数") from exc


def _candidate_keys(state: AuthState) -> dict[str, dict]:
    keys = state.snapshot()["keys"]
    if not keys.get("zsk_new"):
        # Ephemeral key for size/feasibility preview; not persisted by /check.
        keys = dict(keys)
        keys["zsk_new"] = generate_key(ZSK_FLAGS)
    return keys


def _sanitize_cache_snapshot(body: dict[str, Any], now: int) -> dict[str, Any] | None:
    """Accept the client cache snapshot carried by the admin, keeping only
    unexpired buckets and trusting the client-recorded fetched TTL/expiry.

    The authority cannot inspect the client volume directly. It treats the
    snapshot as untrusted input by clamping it to the current drill clock:
    expired/malformed buckets are dropped, so an admin can only make the wait
    longer, never shorter.
    """
    raw = body.get("cache_snapshot")
    if not isinstance(raw, dict):
        return None
    clean: dict[str, Any] = {}
    for kind in ("dnskey", "a"):
        entry = raw.get(kind)
        if not isinstance(entry, dict):
            continue
        try:
            fetched_at = int(entry["fetched_at"])
            ttl = int(entry["ttl"])
            expires_at = int(entry["expires_at"])
        except (KeyError, TypeError, ValueError):
            continue
        if ttl < 0 or fetched_at > now or expires_at <= now:
            continue
        # Reject an inconsistent snapshot rather than silently trusting it.
        if expires_at != fetched_at + ttl:
            continue
        clean[kind] = {
            "fetched_at": fetched_at,
            "ttl": ttl,
            "expires_at": expires_at,
        }
    return clean or None


def evaluate_parameters(body: dict[str, Any], state: AuthState) -> dict[str, Any]:
    dnskey_ttl = _int_field(body, "dnskey_ttl", DEFAULT_DNSKEY_TTL)
    a_ttl = _int_field(body, "a_ttl", DEFAULT_A_TTL)
    udp_cap = _int_field(body, "udp_cap", DEFAULT_UDP_CAP)
    retire_seconds = _int_field(body, "retire_seconds", DEFAULT_RETIRE_SECONDS)
    requested_strategy = body.get("strategy", STRATEGY_AUTO)
    if requested_strategy not in STRATEGIES + [STRATEGY_AUTO]:
        raise ValueError(f"未知策略：{requested_strategy}")

    errors: list[str] = []
    if not (1 <= dnskey_ttl <= 7 * 86400):
        errors.append("DNSKEY TTL 必须在 1..604800 秒之间")
    if not (1 <= a_ttl <= 7 * 86400):
        errors.append("A TTL 必须在 1..604800 秒之间")
    if not (64 <= udp_cap <= 65535):
        errors.append("完整 UDP 应答上限必须在 64..65535 字节之间")
    if not (2 <= retire_seconds <= 366 * 86400):
        errors.append("撤旧期限必须在 2..31622400 秒之间")

    now = int(state.state["now"])
    cache_snapshot = _sanitize_cache_snapshot(body, now)

    # Exact wire sizes (including the double-RRSIG transition) only make sense
    # once the numeric parameters are in range. The global max is reported for
    # information; feasibility is decided per strategy below because only the
    # double-sign transition reaches 561B while single-sign stays at 456B.
    sizes: dict[str, dict[str, int]] = {}
    max_size = 0
    if not errors:
        sizes = all_phase_sizes(
            dnskey_ttl=dnskey_ttl,
            a_ttl=a_ttl,
            keys=_candidate_keys(state),
            sign_time=now,
        )
        max_size = max(max(values.values()) for values in sizes.values())

    timing: dict[str, Any] | None = None
    if not errors:
        timing = evaluate_strategies(
            now,
            dnskey_ttl,
            a_ttl,
            retire_seconds,
            udp_cap,
            sizes,
            cache_snapshot=cache_snapshot,
        )
        auto_chosen = timing["chosen"]
        if requested_strategy == STRATEGY_AUTO:
            chosen = auto_chosen
        else:
            chosen = requested_strategy if timing[requested_strategy]["feasible"] else None
        timing["selected_strategy"] = chosen
        timing["requested_strategy"] = requested_strategy
        if chosen is None:
            parts = []
            for name, label in ((STRATEGY_SINGLE, "单签等待"), (STRATEGY_DOUBLE, "A 双签过渡")):
                reason = timing[name]["reason"] or "未知原因"
                parts.append(f"{label}不可行：{reason}")
            errors.append(
                "两种换钥策略都不可行，原区与客户端缓存保持不变。" + "；".join(parts)
            )
    # Keep a legacy single-sign preview for older UI/tests that read this key.
    legacy_timing = initial_timing_check(now, dnskey_ttl, a_ttl, retire_seconds)

    return {
        "feasible": not errors,
        "errors": errors,
        "strategy": (timing or {}).get("selected_strategy"),
        "requested_strategy": requested_strategy,
        "dnskey_ttl": dnskey_ttl,
        "a_ttl": a_ttl,
        "udp_cap": udp_cap,
        "retire_seconds": retire_seconds,
        "timing": timing or legacy_timing,
        "legacy_timing": legacy_timing,
        "cache_snapshot": cache_snapshot,
        "sizes": sizes,
        "max_size": max_size,
        "udp_payload_with_8_byte_header_max": max_size + 8 if max_size else None,
    }


def _drop_response_like_lost_receipt() -> None:
    """Persist before calling this, then close the TCP connection with RST.

    This exercises the real "authority committed but HTTP receipt is lost"
    case under the Werkzeug server used by the demo/image.
    """
    sock = request.environ.get("werkzeug.socket")
    if sock is not None:
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
        except OSError:
            pass
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
    # Stop Flask/Werkzeug from writing a normal response on the closed conn.
    raise ConnectionAbortedError("simulated receipt loss after authoritative commit")


def create_app(state: AuthState | None = None) -> Flask:
    app = Flask(__name__)
    app.config["JSON_AS_ASCII"] = False
    auth_state = state or AuthState()
    app.extensions["auth_state"] = auth_state

    @app.get("/")
    def index() -> Any:
        return jsonify(
            service="dnssec-authoritative",
            endpoints=[
                "/health",
                "/state",
                "/trust-anchor",
                "/sizes",
                "/clock/advance",
                "/plan/check",
                "/rollover/start",
                "/publish",
                "/fault",
                "/reset",
            ],
        )

    @app.get("/health")
    def health() -> Any:
        return jsonify(ok=True, service="auth", pid=os.getpid(), time=int(time.time()))

    @app.get("/state")
    def get_state() -> Any:
        return jsonify(auth_state.public_snapshot())

    @app.get("/trust-anchor")
    def trust_anchor() -> Any:
        ksk = auth_state.snapshot()["keys"]["ksk"]
        from shared.dnssec import ZONE, dnskey_text, key_tag

        return jsonify(
            owner=ZONE.to_text(),
            algorithm=15,
            key_tag=key_tag(ksk),
            dnskey=dnskey_text(ksk),
            ds_sha256=ds_sha256_text(ksk),
            public_hex=ksk["public_hex"],
        )

    @app.get("/sizes")
    def sizes() -> Any:
        s = auth_state.snapshot()
        plan = s.get("plan") or {}
        result = all_phase_sizes(
            dnskey_ttl=int(plan.get("dnskey_ttl", DEFAULT_DNSKEY_TTL)),
            a_ttl=int(plan.get("a_ttl", DEFAULT_A_TTL)),
            keys=_candidate_keys(auth_state),
            sign_time=int(s["now"]),
        )
        return jsonify(sizes=result)

    @app.post("/clock/advance")
    def clock_advance() -> Any:
        body = request.get_json(silent=True) or {}
        seconds = _int_field(body, "seconds", 0)
        if seconds < 0:
            return jsonify(ok=False, error="seconds must be non-negative"), 400
        now = auth_state.advance_clock(seconds)
        return jsonify(ok=True, now=now, advanced=seconds)

    @app.post("/fault")
    def set_fault() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "none")
        phase = body.get("phase")
        if mode not in ("none", "reject", "drop_once"):
            return jsonify(ok=False, error="mode must be none/reject/drop_once"), 400
        with auth_state.lock:
            auth_state.state["fault_mode"] = mode
            auth_state.state["fault_armed_for"] = phase
            auth_state.save()
        return jsonify(ok=True, fault_mode=mode, fault_armed_for=phase)

    @app.post("/plan/check")
    def plan_check() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            result = evaluate_parameters(body, auth_state)
        except ValueError as exc:
            return jsonify(feasible=False, errors=[str(exc)]), 400
        return jsonify(result)

    @app.post("/rollover/start")
    def rollover_start() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            evaluation = evaluate_parameters(body, auth_state)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        if not evaluation["feasible"]:
            return jsonify(ok=False, error="；".join(evaluation["errors"]), evaluation=evaluation), 400

        with auth_state.lock:
            s = auth_state.state
            if s["phase"] != PHASE_ORIGINAL or s.get("plan"):
                return jsonify(ok=False, error="换钥计划已存在；如需重练请先 /reset"), 409

            strategy = evaluation["strategy"]
            first_phase = (
                PHASE_PREPUBLISHED if strategy == STRATEGY_SINGLE else PHASE_DS_TRANSITION
            )
            # Fault injection uses the same commit path as ordinary publishing.
            fault_mode = s.get("fault_mode", "none")
            armed_for = s.get("fault_armed_for")
            if fault_mode == "reject" and armed_for in (None, first_phase):
                s.setdefault("publish_calls", []).append(
                    {"phase": first_phase, "at_drill": s["now"], "result": "injected_no_effect"}
                )
                auth_state.save()
                return jsonify(ok=False, error="模拟故障：权威端未使该阶段生效"), 500

            if not s["keys"].get("zsk_new"):
                s["keys"]["zsk_new"] = generate_key(ZSK_FLAGS)
            params = evaluation
            now = int(s["now"])
            strategy_timing = params["timing"][strategy]
            s["plan"] = {
                "strategy": strategy,
                "dnskey_ttl": params["dnskey_ttl"],
                "a_ttl": params["a_ttl"],
                "udp_cap": params["udp_cap"],
                "retire_seconds": params["retire_seconds"],
                "started_at": now,
                "deadline_drill": params["timing"]["deadline_at"],
                "schedule": strategy_timing,
                "schedule_preview": params["timing"],
                "legacy": params["timing"].get("legacy"),
                "cache_snapshot": params.get("cache_snapshot"),
                "sizes": params["sizes"],
                "max_size": params["max_size"],
            }
            s["phase"] = first_phase
            s["first_effective"].setdefault(first_phase, now)
            s.setdefault("publish_calls", []).append(
                {"phase": first_phase, "at_drill": now, "result": "effective_start"}
            )
            drop = fault_mode == "drop_once" and armed_for in (None, first_phase)
            if drop:
                s["fault_mode"] = "none"
                s["fault_armed_for"] = None
            auth_state.save()

        if drop:
            _drop_response_like_lost_receipt()
        return jsonify(ok=True, phase=first_phase, strategy=strategy, state=auth_state.public_snapshot())

    @app.post("/publish")
    def publish() -> Any:
        body = request.get_json(silent=True) or {}
        target = body.get("phase")
        request_id = body.get("request_id")

        drop_after_commit = False
        with auth_state.lock:
            s = auth_state.state
            current = s["phase"]
            plan = s.get("plan") or {}
            strategy = plan.get("strategy", STRATEGY_SINGLE)
            valid_targets = set(NEXT_PHASE[strategy].keys()) | {
                p for p in NEXT_PHASE[strategy].values() if p
            }
            if target not in valid_targets:
                return jsonify(ok=False, error=f"无效阶段：{target}"), 400

            # Idempotent retry after a lost receipt or admin restart.
            if target == current:
                s.setdefault("publish_calls", []).append(
                    {
                        "phase": target,
                        "at_drill": s["now"],
                        "result": "duplicate_ack",
                        "request_id": request_id,
                    }
                )
                auth_state.save()
                return jsonify(
                    ok=True,
                    duplicate=True,
                    phase=current,
                    first_effective=s["first_effective"].get(target),
                    state=auth_state.public_snapshot(),
                )

            expected = NEXT_PHASE[strategy].get(current)
            if target != expected:
                return (
                    jsonify(
                        ok=False,
                        error=f"不能从 {current} 跳到 {target}；下一阶段应为 {expected}",
                        current=current,
                        expected=expected,
                    ),
                    409,
                )

            fault_mode = s.get("fault_mode", "none")
            armed_for = s.get("fault_armed_for")
            if fault_mode == "reject" and armed_for in (None, target):
                s.setdefault("publish_calls", []).append(
                    {
                        "phase": target,
                        "at_drill": s["now"],
                        "result": "injected_no_effect",
                        "request_id": request_id,
                    }
                )
                auth_state.save()
                return jsonify(ok=False, error="模拟故障：权威端收到请求但未使阶段生效"), 500

            now = int(s["now"])
            s["phase"] = target
            # setdefault is the "already effective phase counts once" guarantee.
            s["first_effective"].setdefault(target, now)
            s.setdefault("publish_calls", []).append(
                {
                    "phase": target,
                    "at_drill": now,
                    "result": "effective",
                    "request_id": request_id,
                }
            )

            if fault_mode == "drop_once" and armed_for in (None, target):
                # Disarm before the receipt is lost; the retry is then acknowledged.
                drop_after_commit = True
                s["fault_mode"] = "none"
                s["fault_armed_for"] = None
            auth_state.save()
            first_effective = s["first_effective"][target]

        if drop_after_commit:
            _drop_response_like_lost_receipt()

        return jsonify(
            ok=True,
            duplicate=False,
            phase=target,
            first_effective=first_effective,
            state=auth_state.public_snapshot(),
        )

    @app.post("/reset")
    def reset() -> Any:
        auth_state.reset()
        return jsonify(ok=True, state=auth_state.public_snapshot())

    return app
