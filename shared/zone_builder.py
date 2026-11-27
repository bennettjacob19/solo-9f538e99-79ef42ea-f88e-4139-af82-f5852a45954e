from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import dns.rdatatype

from .config import (
    A_ADDRESSES,
    OWNER,
    PHASE_DS_RETIRED,
    PHASE_DS_TRANSITION,
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    PHASE_RETIRED,
    PHASE_SWAPPED,
    ZONE,
)
from .dnssec import (
    make_a_rrset,
    make_dns_message_wire,
    make_dnskey_rrset,
    make_rrsig_rrset,
    sign_rrset,
)


@dataclass
class PhaseBundle:
    phase: str
    dnskey_rrset: Any
    dnskey_rrsig_rrset: Any
    a_rrset: Any
    a_rrsig_rrset: Any
    dnskey_wire: bytes
    a_wire: bytes
    # Every ZSK that signs the A RRset in this bundle (one for single-sign,
    # two during the double-sign transition).
    a_signers: list | None = None

    @property
    def dnskey_size(self) -> int:
        return len(self.dnskey_wire)

    @property
    def a_size(self) -> int:
        return len(self.a_wire)

    def size_for(self, qtype: int) -> int:
        if int(qtype) == dns.rdatatype.DNSKEY:
            return self.dnskey_size
        if int(qtype) == dns.rdatatype.A:
            return self.a_size
        return 0


def key_roles_for_phase(
    phase: str, keys: dict[str, dict]
) -> tuple[list[dict], dict, list[dict]]:
    """Return (DNSKEY keys, KSK, all ZSKs that must sign the A RRset)."""
    ksk = keys["ksk"]
    old = keys["zsk_old"]
    new = keys["zsk_new"]

    if phase == PHASE_ORIGINAL:
        return [ksk, old], ksk, [old]
    if phase in (PHASE_PREPUBLISHED,):
        return [ksk, old, new], ksk, [old]
    if phase == PHASE_SWAPPED:
        return [ksk, old, new], ksk, [new]
    if phase == PHASE_RETIRED:
        return [ksk, new], ksk, [new]
    if phase == PHASE_DS_TRANSITION:
        # Both ZSKs are published and both sign A; resolvers holding either the
        # old-only or new-only DNSKEY cache can validate one of the two RRSIGs.
        return [ksk, old, new], ksk, [old, new]
    if phase == PHASE_DS_RETIRED:
        return [ksk, new], ksk, [new]
    raise ValueError(f"unknown phase: {phase}")


def build_phase_bundle(
    phase: str,
    *,
    dnskey_ttl: int,
    a_ttl: int,
    keys: dict[str, dict],
    sign_time: int,
) -> PhaseBundle:
    dnskey_keys, dnskey_signer, a_signers = key_roles_for_phase(phase, keys)

    dnskey_rrset = make_dnskey_rrset(ZONE, dnskey_ttl, dnskey_keys)
    dnskey_sig = sign_rrset(dnskey_rrset, dnskey_signer, signer=ZONE, now=sign_time)
    dnskey_rrsig_rrset = make_rrsig_rrset(ZONE, dnskey_ttl, dnskey_sig)

    a_rrset = make_a_rrset(OWNER, a_ttl, A_ADDRESSES)
    # One RRSIG rdata per signing ZSK; they share owner/TTL and form one RRSIG
    # RRset covering the same A RRset (RFC 4034 allows multiple RRSIGs).
    a_sigs = [
        sign_rrset(a_rrset, signer, signer=ZONE, now=sign_time) for signer in a_signers
    ]
    a_rrsig_rrset = make_rrsig_rrset(OWNER, a_ttl, a_sigs[0])
    for extra in a_sigs[1:]:
        a_rrsig_rrset.add(extra)

    dnskey_wire = make_dns_message_wire(
        ZONE, dns.rdatatype.DNSKEY, [dnskey_rrset, dnskey_rrsig_rrset]
    )
    a_wire = make_dns_message_wire(OWNER, dns.rdatatype.A, [a_rrset, a_rrsig_rrset])

    return PhaseBundle(
        phase=phase,
        dnskey_rrset=dnskey_rrset,
        dnskey_rrsig_rrset=dnskey_rrsig_rrset,
        a_rrset=a_rrset,
        a_rrsig_rrset=a_rrsig_rrset,
        dnskey_wire=dnskey_wire,
        a_wire=a_wire,
        a_signers=list(a_signers),
    )


def all_phase_sizes(
    *,
    dnskey_ttl: int,
    a_ttl: int,
    keys: dict[str, dict],
    sign_time: int,
) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for phase in (
        PHASE_ORIGINAL,
        PHASE_PREPUBLISHED,
        PHASE_SWAPPED,
        PHASE_RETIRED,
        PHASE_DS_TRANSITION,
        PHASE_DS_RETIRED,
    ):
        bundle = build_phase_bundle(
            phase,
            dnskey_ttl=dnskey_ttl,
            a_ttl=a_ttl,
            keys=keys,
            sign_time=sign_time,
        )
        result[phase] = {"dnskey": bundle.dnskey_size, "a": bundle.a_size}
    return result
