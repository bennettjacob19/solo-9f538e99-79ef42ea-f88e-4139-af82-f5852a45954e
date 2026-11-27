from __future__ import annotations

from typing import Any

from .config import (
    NEXT_PHASE,
    PHASE_DS_RETIRED,
    PHASE_DS_TRANSITION,
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    PHASE_RETIRED,
    PHASE_SWAPPED,
    SAFETY_MARGIN,
    STRATEGY_DOUBLE,
    STRATEGY_SINGLE,
)


def _bucket_expiry(cache_snapshot: dict[str, Any] | None, kind: str, now: int) -> int | None:
    """Return the drill-time expiry of a still-unexpired cached bucket.

    A bucket that is absent or already expired returns None: there is no
    legacy cache that must be waited out.  Expiry comes from the TTL the record
    had when it was fetched -- never from the new form TTL -- and the client is
    not allowed to clear cache early.
    """
    if not cache_snapshot:
        return None
    entry = cache_snapshot.get(kind)
    if not entry:
        return None
    try:
        expires_at = int(entry["expires_at"])
    except (KeyError, TypeError, ValueError):
        return None
    return expires_at if expires_at > int(now) else None


def legacy_expiries(
    cache_snapshot: dict[str, Any] | None, now: int
) -> dict[str, int | None]:
    """Unexpired pre-drill cache expiries for DNSKEY and A/RRSIG buckets."""
    return {
        "dnskey": _bucket_expiry(cache_snapshot, "dnskey", now),
        "a": _bucket_expiry(cache_snapshot, "a", now),
    }


def single_sign_schedule(
    now: int,
    dnskey_ttl: int,
    a_ttl: int,
    cache_snapshot: dict[str, Any] | None = None,
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Timing for pre-publish single-sign rollover.

    Swap must wait until every DNSKEY cache that lacks the new ZSK is gone.
    That includes a pre-drill old-only DNSKEY bucket (expiring on its original
    fetched TTL) and any double-DNSKEY bucket fetched right after prepublish
    (expiring after the new DNSKEY TTL).
    Retirement must wait until every A/RRSIG cache signed only by the old ZSK
    is gone: pre-drill old A bucket plus buckets fetched before the swap.
    """
    legacy = legacy_expiries(cache_snapshot, now)
    swap_earliest = max(
        int(now),
        int(legacy["dnskey"] or 0) + margin,
        int(now) + int(dnskey_ttl) + margin,
    )
    retire_earliest = max(
        swap_earliest,
        int(legacy["a"] or 0) + margin,
        swap_earliest + int(a_ttl) + margin,
    )
    required = retire_earliest - int(now)
    return {
        "strategy": STRATEGY_SINGLE,
        "prepublish_at": int(now),
        "swap_earliest_at": swap_earliest,
        "retire_earliest_at": retire_earliest,
        "deadline_at": None,
        "required_seconds": required,
        "legacy": legacy,
    }


def double_sign_schedule(
    now: int,
    dnskey_ttl: int,
    a_ttl: int,
    cache_snapshot: dict[str, Any] | None = None,
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Timing for the A-double-RRSIG transition.

    The transition publishes both ZSKs and double-signs A immediately, so no
    swap wait is needed. Retirement removes the old DNSKEY and the old RRSIG
    together and is safe only once every pre-drill bucket has expired:
      * old-only DNSKEY caches (legacy DNSKEY expiry, or a fresh DNSKEY TTL),
      * old-signed A caches     (legacy A expiry, or a fresh A TTL).
    """
    legacy = legacy_expiries(cache_snapshot, now)
    transition_at = int(now)
    retire_earliest = max(
        transition_at,
        int(legacy["dnskey"] or 0) + margin,
        int(legacy["a"] or 0) + margin,
        transition_at + int(dnskey_ttl) + margin,
        transition_at + int(a_ttl) + margin,
    )
    required = retire_earliest - int(now)
    return {
        "strategy": STRATEGY_DOUBLE,
        "transition_at": transition_at,
        "retire_earliest_at": retire_earliest,
        "deadline_at": None,
        "required_seconds": required,
        "legacy": legacy,
    }


def evaluate_strategies(
    now: int,
    dnskey_ttl: int,
    a_ttl: int,
    retire_seconds: int,
    udp_cap: int,
    sizes: dict[str, dict[str, int]],
    cache_snapshot: dict[str, Any] | None = None,
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Decide which strategy (if any) is feasible under cap and deadline.

    Size feasibility is per strategy because only the double-sign transition
    carries two A RRSIGs. Timing feasibility uses the actual unexpired cache
    expiries recorded by the client, not the freshly submitted TTLs.
    """
    deadline = int(now) + int(retire_seconds)
    single = single_sign_schedule(now, dnskey_ttl, a_ttl, cache_snapshot, margin)
    double = double_sign_schedule(now, dnskey_ttl, a_ttl, cache_snapshot, margin)
    single["deadline_at"] = deadline
    double["deadline_at"] = deadline

    single_phases = (
        PHASE_ORIGINAL,
        PHASE_PREPUBLISHED,
        PHASE_SWAPPED,
        PHASE_RETIRED,
    )
    double_phases = (PHASE_ORIGINAL, PHASE_DS_TRANSITION, PHASE_DS_RETIRED)
    single_max = max(sizes[p]["dnskey"] for p in single_phases), max(
        sizes[p]["a"] for p in single_phases
    )
    double_max = max(sizes[p]["dnskey"] for p in double_phases), max(
        sizes[p]["a"] for p in double_phases
    )
    single_cap = max(single_max)
    double_cap = max(double_max)

    single_size_ok = single_cap <= int(udp_cap)
    double_size_ok = double_cap <= int(udp_cap)
    single_time_ok = single["retire_earliest_at"] <= deadline
    double_time_ok = double["retire_earliest_at"] <= deadline

    single["size_max"] = single_cap
    double["size_max"] = double_cap
    single["size_ok"] = single_size_ok
    double["size_ok"] = double_size_ok
    single["time_ok"] = single_time_ok
    double["time_ok"] = double_time_ok

    def reason(sched: dict[str, Any], size_ok: bool, label: str) -> str | None:
        problems = []
        if not size_ok:
            problems.append(
                f"{label}最大完整应答 {sched['size_max']}B 超过 UDP 上限 {udp_cap}B"
            )
        if not sched["time_ok"]:
            problems.append(
                f"安全撤旧最早 {sched['retire_earliest_at']} 晚于撤旧期限 {deadline}"
                f"（至少还需 {sched['required_seconds']}s）"
            )
        return "；".join(problems) if problems else None

    single["feasible"] = single_size_ok and single_time_ok
    double["feasible"] = double_size_ok and double_time_ok
    single["reason"] = reason(single, single_size_ok, "单签方案")
    double["reason"] = reason(double, double_size_ok, "双签方案")

    chosen = None
    if single["feasible"]:
        # Prefer single-sign: identical DNSKEY sizes, one A RRSIG only, so the
        # responses stay smaller.
        chosen = STRATEGY_SINGLE
    elif double["feasible"]:
        chosen = STRATEGY_DOUBLE

    return {
        "now": int(now),
        "deadline_at": deadline,
        STRATEGY_SINGLE: single,
        STRATEGY_DOUBLE: double,
        "chosen": chosen,
        "legacy": legacy_expiries(cache_snapshot, now),
    }


def minimum_rollover_seconds(dnskey_ttl: int, a_ttl: int, margin: int = SAFETY_MARGIN) -> int:
    """Minimum single-sign deadline budget when prepublish is effective immediately."""
    return int(dnskey_ttl) + int(a_ttl) + 2 * int(margin)


def initial_timing_check(
    now: int,
    dnskey_ttl: int,
    a_ttl: int,
    retire_seconds: int,
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Backwards-compatible single-sign timing preview (no legacy cache)."""
    required = minimum_rollover_seconds(dnskey_ttl, a_ttl, margin)
    deadline = int(now) + int(retire_seconds)
    schedule = {
        "strategy": STRATEGY_SINGLE,
        "prepublish_at": int(now),
        "swap_earliest_at": int(now) + int(dnskey_ttl) + margin,
        "retire_earliest_at": int(now) + int(dnskey_ttl) + int(a_ttl) + 2 * margin,
        "deadline_at": deadline,
        "required_seconds": required,
    }
    if int(retire_seconds) < required:
        schedule.update(
            feasible=False,
            reason=(
                f"撤旧期限 {retire_seconds}s 小于安全换钥所需 "
                f"DNSKEY TTL({dnskey_ttl}) + A TTL({a_ttl}) + 两个边界余量 "
                f"{2 * margin}s = {required}s；原区保持不变。"
            ),
        )
    else:
        schedule.update(feasible=True, reason=None)
    return schedule


def assess_next_action(
    phase: str,
    now: int,
    first_effective: dict[str, int],
    plan: dict[str, Any],
    margin: int = SAFETY_MARGIN,
) -> dict[str, Any]:
    """Return whether the orchestrator may publish the next phase.

    The calculation uses the authority's persisted *actual* first-effective
    drill time and the plan's chosen strategy. A phase that became effective
    once is never restarted.
    """
    strategy = plan.get("strategy", STRATEGY_SINGLE)
    next_map = NEXT_PHASE[strategy]
    dnskey_ttl = int(plan["dnskey_ttl"])
    a_ttl = int(plan["a_ttl"])
    deadline = int(plan["deadline_drill"])
    now = int(now)
    result: dict[str, Any] = {
        "phase": phase,
        "strategy": strategy,
        "next_phase": next_map.get(phase),
        "now": now,
        "deadline": deadline,
        "earliest_at": None,
        "may_publish": False,
        "action": "idle",
        "hold_reason": None,
        "waiting_reason": None,
        "late": False,
    }

    terminal = PHASE_RETIRED if strategy == STRATEGY_SINGLE else PHASE_DS_RETIRED
    if phase == terminal:
        result["action"] = "complete"
        return result

    if phase == PHASE_ORIGINAL:
        sched = plan.get("schedule") or {}
        required = int(
            sched.get("required_seconds")
            or minimum_rollover_seconds(dnskey_ttl, a_ttl, margin)
        )
        result["earliest_at"] = now
        if now + required > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"从当前演练时刻起完成安全撤旧至少还需 {required}s，"
                f"晚于撤旧期限 {deadline}；保持 {phase}，不再发布。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=next_map[phase])
        return result

    if strategy == STRATEGY_SINGLE:
        return _assess_single(phase, now, first_effective, plan, margin, result)
    return _assess_double(phase, now, first_effective, plan, margin, result)


def _assess_single(
    phase: str,
    now: int,
    first_effective: dict[str, int],
    plan: dict[str, Any],
    margin: int,
    result: dict[str, Any],
) -> dict[str, Any]:
    dnskey_ttl = int(plan["dnskey_ttl"])
    a_ttl = int(plan["a_ttl"])
    deadline = int(plan["deadline_drill"])

    if phase == PHASE_PREPUBLISHED:
        t1 = int(first_effective[PHASE_PREPUBLISHED])
        # Also cover a pre-drill old-only DNSKEY cache that outlives the fresh
        # DNSKEY TTL (it expires on its original fetched TTL).
        legacy_dnskey = int((plan.get("legacy") or {}).get("dnskey") or 0)
        earliest_swap = max(t1 + dnskey_ttl + margin, legacy_dnskey + margin)
        result["earliest_at"] = earliest_swap
        if now < earliest_swap:
            result["action"] = "wait"
            result["waiting_reason"] = (
                f"等待旧 DNSKEY 缓存到期：{earliest_swap - now}s "
                f"后才可把 A/RRSIG 切到新 ZSK。"
            )
            return result

        # If swapped becomes effective at `now`, old A/RRSIG may remain cached
        # for A TTL plus the boundary margin; a pre-drill A bucket is included.
        legacy_a = int((plan.get("legacy") or {}).get("a") or 0)
        earliest_retire_from_now = max(now + a_ttl + margin, legacy_a + margin)
        if earliest_retire_from_now > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"现在切换后，安全撤旧最早也要到 {earliest_retire_from_now}，"
                f"晚于撤旧期限 {deadline}；保持 {phase}，不切换 A/RRSIG。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_SWAPPED)
        return result

    if phase == PHASE_SWAPPED:
        t2 = int(first_effective[PHASE_SWAPPED])
        legacy_a = int((plan.get("legacy") or {}).get("a") or 0)
        earliest_retire = max(t2 + a_ttl + margin, legacy_a + margin)
        result["earliest_at"] = earliest_retire
        # Deadline safety first: hold if the safe retire moment cannot be
        # reached within the window, including when the clock has already
        # passed the deadline after a restart or delayed publish.
        if max(now, earliest_retire) > deadline:
            result["action"] = "hold_deadline"
            result["hold_reason"] = (
                f"旧签名缓存到 {earliest_retire} 才安全到期，晚于撤旧期限 "
                f"{deadline}；保持 {phase}，继续保留旧 ZSK。"
            )
            return result
        if now < earliest_retire:
            result["action"] = "wait"
            result["waiting_reason"] = (
                f"等待含旧 ZSK 签名的 A/RRSIG 缓存到期：{earliest_retire - now}s "
                f"后才可删除旧 ZSK DNSKEY。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_RETIRED)
        return result

    result["action"] = "error"
    result["hold_reason"] = f"未知阶段：{phase}"
    return result


def _assess_double(
    phase: str,
    now: int,
    first_effective: dict[str, int],
    plan: dict[str, Any],
    margin: int,
    result: dict[str, Any],
) -> dict[str, Any]:
    dnskey_ttl = int(plan["dnskey_ttl"])
    a_ttl = int(plan["a_ttl"])
    deadline = int(plan["deadline_drill"])
    legacy = plan.get("legacy") or {}

    if phase == PHASE_DS_TRANSITION:
        t1 = int(first_effective[PHASE_DS_TRANSITION])
        # Retirement needs every old-only DNSKEY and every old-signed A cache
        # gone: both the pre-drill buckets and the buckets fetched at/after the
        # transition must have expired.
        earliest_retire = max(
            t1 + dnskey_ttl + margin,
            t1 + a_ttl + margin,
            int(legacy.get("dnskey") or 0) + margin,
            int(legacy.get("a") or 0) + margin,
        )
        result["earliest_at"] = earliest_retire
        # Hold when retirement cannot happen within the deadline window:
        # either the safe moment is itself beyond the deadline, or the clock
        # has already run past the deadline before that moment arrived (e.g.
        # after an admin restart or a delayed publish).
        if max(now, earliest_retire) > deadline:
            result["action"] = "hold_deadline"
            if now > deadline:
                reason = (
                    f"当前演练时刻 {now} 已超过撤旧期限 {deadline}，安全撤旧最早也要到 "
                    f"{earliest_retire}；保持双签过渡阶段，继续保留旧 ZSK 与旧 RRSIG。"
                )
            else:
                reason = (
                    f"旧缓存到 {earliest_retire} 才安全到期，晚于撤旧期限 "
                    f"{deadline}；保持双签过渡阶段，继续保留旧 ZSK 与旧 RRSIG。"
                )
            result["hold_reason"] = reason
            return result
        if now < earliest_retire:
            result["action"] = "wait"
            result["waiting_reason"] = (
                f"双签过渡中：等待旧 DNSKEY 与旧 A/RRSIG 缓存全部到期，"
                f"{earliest_retire - now}s 后才可同时撤旧。"
            )
            return result
        result.update(may_publish=True, action="publish", publish_phase=PHASE_DS_RETIRED)
        return result

    result["action"] = "error"
    result["hold_reason"] = f"未知阶段：{phase}"
    return result
