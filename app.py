"""CivicMesh: Open Agentic Web Access & Verification Engine.

A zero-dependency Python core engine for discovering, planning, verifying, and
auditing autonomous web agent workflows for public-interest and social-good
services on the Open Agentic Web.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple


PII_PATTERNS: Dict[str, re.Pattern[str]] = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}

TRUSTED_TLDS = (".gov", ".org", ".edu")


@dataclasses.dataclass(frozen=True)
class WebCapability:
    """A single machine-readable action exposed by an Open Agentic Web node."""

    action_id: str
    title: str
    description: str
    method: str  # "READ" or "SUBMIT"
    endpoint: str
    tags: Tuple[str, ...]
    required_fields: Tuple[str, ...] = ()
    requires_human_approval: bool = False


@dataclasses.dataclass(frozen=True)
class CapabilityManifest:
    """Open Agentic Web site manifest (e.g., /.well-known/agent-manifest.json)."""

    node_id: str
    name: str
    domain: str
    category: str
    wcag_level: str  # "AA" or "AAA"
    verified_civic_source: bool
    capabilities: Tuple[WebCapability, ...]


@dataclasses.dataclass
class PolicyConfig:
    """Runtime safety and governance policy for agentic web execution."""

    require_verified_source: bool = True
    block_pii_in_queries: bool = True
    require_human_approval_for_submit: bool = True
    min_trust_score: int = 70


@dataclasses.dataclass
class PolicyDecision:
    """Evaluation outcome for a candidate agent action."""

    allowed: bool
    requires_approval: bool
    trust_score: int
    reasons: List[str]


@dataclasses.dataclass
class PlanStep:
    """A single step in an agentic workflow plan."""

    step_id: str
    node_id: str
    domain: str
    action_id: str
    title: str
    method: str
    endpoint: str
    status: str  # "PENDING", "AWAITING_APPROVAL", "COMPLETED", "BLOCKED", "REJECTED"
    trust_score: int
    reasons: List[str]
    output: Optional[Dict[str, Any]] = None


@dataclasses.dataclass
class AuditEntry:
    """Tamper-evident SHA-256 chained audit log record."""

    index: int
    timestamp: str
    event: str
    step_id: str
    details: Dict[str, Any]
    prev_hash: str
    entry_hash: str


class CivicRegistry:
    """In-memory discovery registry of Open Agentic Web civic manifests."""

    def __init__(self, manifests: Optional[Sequence[CapabilityManifest]] = None) -> None:
        self._manifests: Dict[str, CapabilityManifest] = {}
        for manifest in manifests or ():
            self.register(manifest)

    def register(self, manifest: CapabilityManifest) -> None:
        self._manifests[manifest.node_id] = manifest

    def list_manifests(self) -> List[CapabilityManifest]:
        return list(self._manifests.values())

    def discover(self, goal: str, top_k: int = 3) -> List[Tuple[CapabilityManifest, WebCapability, float]]:
        """Rank matching web capabilities by token overlap, accessibility, and provenance."""
        tokens = set(re.findall(r"[a-z0-9]+", goal.lower()))
        scored: List[Tuple[CapabilityManifest, WebCapability, float]] = []

        for manifest in self._manifests.values():
            for cap in manifest.capabilities:
                corpus = " ".join(
                    [manifest.name, manifest.category, cap.title, cap.description, " ".join(cap.tags)]
                ).lower()
                cap_tokens = set(re.findall(r"[a-z0-9]+", corpus))
                overlap = len(tokens & cap_tokens)
                if overlap == 0:
                    continue
                score = float(overlap) * 10.0
                if manifest.verified_civic_source:
                    score += 5.0
                if manifest.wcag_level == "AAA":
                    score += 2.0
                if cap.method == "READ":
                    score += 1.0
                scored.append((manifest, cap, round(score, 2)))

        scored.sort(key=lambda item: (-item[2], item[0].node_id, item[1].action_id))
        return scored[:top_k]


class PolicyGuard:
    """Deterministic safety, provenance, and PII verifier for agent actions."""

    def __init__(self, config: Optional[PolicyConfig] = None) -> None:
        self.config = config or PolicyConfig()

    @staticmethod
    def detect_pii(text: str) -> List[str]:
        found: List[str] = []
        for label, pattern in PII_PATTERNS.items():
            if pattern.search(text):
                found.append(label)
        return found

    def evaluate(
        self,
        manifest: CapabilityManifest,
        capability: WebCapability,
        payload_text: str,
    ) -> PolicyDecision:
        reasons: List[str] = []
        trust_score = 50

        if manifest.verified_civic_source:
            trust_score += 25
            reasons.append("Verified public-interest source")
        else:
            trust_score -= 20
            reasons.append("Unverified third-party domain")

        if manifest.domain.endswith(TRUSTED_TLDS):
            trust_score += 15
            reasons.append(f"Trusted civic TLD ({manifest.domain})")

        if manifest.wcag_level in ("AA", "AAA"):
            trust_score += 10
            reasons.append(f"Accessible web node (WCAG {manifest.wcag_level})")

        trust_score = max(0, min(100, trust_score))

        pii_hits = self.detect_pii(payload_text)
        if self.config.block_pii_in_queries and pii_hits:
            reasons.append(f"Blocked PII detected in query: {', '.join(pii_hits)}")
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                trust_score=trust_score,
                reasons=reasons,
            )

        if self.config.require_verified_source and not manifest.verified_civic_source:
            reasons.append("Blocked by policy: verified source required")
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                trust_score=trust_score,
                reasons=reasons,
            )

        if trust_score < self.config.min_trust_score:
            reasons.append(f"Blocked: trust score {trust_score} < minimum {self.config.min_trust_score}")
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                trust_score=trust_score,
                reasons=reasons,
            )

        requires_approval = capability.requires_human_approval or (
            self.config.require_human_approval_for_submit and capability.method.upper() == "SUBMIT"
        )
        if requires_approval:
            reasons.append("Human-in-the-loop approval required before execution")

        return PolicyDecision(
            allowed=True,
            requires_approval=requires_approval,
            trust_score=trust_score,
            reasons=reasons,
        )


class AgenticOrchestrator:
    """Plans, executes, gates, and audits multi-step Open Agentic Web workflows."""

    def __init__(self, registry: CivicRegistry, guard: Optional[PolicyGuard] = None) -> None:
        self.registry = registry
        self.guard = guard or PolicyGuard()
        self.audit_log: List[AuditEntry] = []

    def _append_audit(self, event: str, step_id: str, details: Dict[str, Any]) -> AuditEntry:
        prev_hash = self.audit_log[-1].entry_hash if self.audit_log else "GENESIS"
        index = len(self.audit_log)
        timestamp = datetime.now(timezone.utc).isoformat()
        canonical = json.dumps(
            {
                "index": index,
                "timestamp": timestamp,
                "event": event,
                "step_id": step_id,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
        )
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        entry = AuditEntry(
            index=index,
            timestamp=timestamp,
            event=event,
            step_id=step_id,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self.audit_log.append(entry)
        return entry

    def plan_and_execute(self, goal: str, top_k: int = 3) -> List[PlanStep]:
        """Discover capabilities for a civic goal, verify policy, and execute safe steps."""
        matches = self.registry.discover(goal, top_k=top_k)
        steps: List[PlanStep] = []

        for idx, (manifest, cap, _score) in enumerate(matches, start=1):
            step_id = f"step-{idx}"
            decision = self.guard.evaluate(manifest, cap, goal)
            if not decision.allowed:
                step = PlanStep(
                    step_id=step_id,
                    node_id=manifest.node_id,
                    domain=manifest.domain,
                    action_id=cap.action_id,
                    title=cap.title,
                    method=cap.method,
                    endpoint=cap.endpoint,
                    status="BLOCKED",
                    trust_score=decision.trust_score,
                    reasons=decision.reasons,
                )
                self._append_audit("STEP_BLOCKED", step_id, {"domain": manifest.domain, "reasons": decision.reasons})
            elif decision.requires_approval:
                step = PlanStep(
                    step_id=step_id,
                    node_id=manifest.node_id,
                    domain=manifest.domain,
                    action_id=cap.action_id,
                    title=cap.title,
                    method=cap.method,
                    endpoint=cap.endpoint,
                    status="AWAITING_APPROVAL",
                    trust_score=decision.trust_score,
                    reasons=decision.reasons,
                )
                self._append_audit("APPROVAL_REQUESTED", step_id, {"action": cap.action_id, "domain": manifest.domain})
            else:
                output = {
                    "source": manifest.domain,
                    "endpoint": cap.endpoint,
                    "summary": f"Executed verified {cap.method} capability '{cap.title}'",
                    "wcag": manifest.wcag_level,
                }
                step = PlanStep(
                    step_id=step_id,
                    node_id=manifest.node_id,
                    domain=manifest.domain,
                    action_id=cap.action_id,
                    title=cap.title,
                    method=cap.method,
                    endpoint=cap.endpoint,
                    status="COMPLETED",
                    trust_score=decision.trust_score,
                    reasons=decision.reasons,
                    output=output,
                )
                self._append_audit("STEP_COMPLETED", step_id, {"action": cap.action_id, "trust_score": decision.trust_score})
            steps.append(step)

        return steps

    def resolve_approval(self, step: PlanStep, approved: bool, reviewer: str = "citizen-user") -> PlanStep:
        """Approve or reject a step paused at a human-in-the-loop gate."""
        if step.status != "AWAITING_APPROVAL":
            raise ValueError(f"Step {step.step_id} is not awaiting approval (status={step.status})")

        if approved:
            step.status = "COMPLETED"
            step.output = {
                "source": step.domain,
                "endpoint": step.endpoint,
                "approved_by": reviewer,
                "summary": f"Human-approved {step.method} capability '{step.title}' executed safely",
            }
            self._append_audit("STEP_APPROVED_AND_COMPLETED", step.step_id, {"reviewer": reviewer})
        else:
            step.status = "REJECTED"
            step.reasons.append(f"Rejected by {reviewer}")
            self._append_audit("STEP_REJECTED", step.step_id, {"reviewer": reviewer})
        return step

    def verify_audit_chain(self) -> bool:
        """Verify cryptographic integrity of the entire SHA-256 audit chain."""
        expected_prev = "GENESIS"
        for entry in self.audit_log:
            if entry.prev_hash != expected_prev:
                return False
            canonical = json.dumps(
                {
                    "index": entry.index,
                    "timestamp": entry.timestamp,
                    "event": entry.event,
                    "step_id": entry.step_id,
                    "details": entry.details,
                    "prev_hash": entry.prev_hash,
                },
                sort_keys=True,
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recomputed != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True


def build_default_registry() -> CivicRegistry:
    """Create a realistic starter registry of public-interest Open Agentic Web nodes."""
    return CivicRegistry(
        manifests=[
            CapabilityManifest(
                node_id="civic-relief-net",
                name="Open Emergency Relief Network",
                domain="relief.civicmesh.org",
                category="disaster-relief",
                wcag_level="AAA",
                verified_civic_source=True,
                capabilities=(
                    WebCapability(
                        action_id="find_accessible_shelters",
                        title="Find Wheelchair-Accessible Shelters",
                        description="Query live emergency shelter capacity, ADA access, and food pantry hours.",
                        method="READ",
                        endpoint="https://relief.civicmesh.org/api/v1/shelters",
                        tags=("shelter", "emergency", "wheelchair", "food", "pantry", "disaster"),
                    ),
                    WebCapability(
                        action_id="reserve_family_intake",
                        title="Submit Family Shelter Intake",
                        description="Submit an anonymous headcount reservation for an emergency shelter.",
                        method="SUBMIT",
                        endpoint="https://relief.civicmesh.org/api/v1/intake",
                        tags=("shelter", "emergency", "reserve", "intake", "family"),
                        required_fields=("party_size", "accessibility_needs"),
                        requires_human_approval=True,
                    ),
                ),
            ),
            CapabilityManifest(
                node_id="public-benefits-portal",
                name="Civic Benefits Eligibility Hub",
                domain="benefits.publicaccess.gov",
                category="social-benefits",
                wcag_level="AA",
                verified_civic_source=True,
                capabilities=(
                    WebCapability(
                        action_id="check_snap_eligibility",
                        title="SNAP & Food Assistance Pre-Screen",
                        description="Check household eligibility criteria for SNAP and WIC nutrition programs.",
                        method="READ",
                        endpoint="https://benefits.publicaccess.gov/agent/snap-rules",
                        tags=("snap", "food", "benefits", "eligibility", "nutrition", "assistance"),
                    ),
                    WebCapability(
                        action_id="submit_prescreen_packet",
                        title="Submit Pre-Screening Packet",
                        description="Transmit user-approved pre-screening summary to local caseworker queue.",
                        method="SUBMIT",
                        endpoint="https://benefits.publicaccess.gov/agent/prescreen",
                        tags=("snap", "benefits", "submit", "application", "caseworker"),
                        required_fields=("household_size", "zip_code"),
                        requires_human_approval=True,
                    ),
                ),
            ),
            CapabilityManifest(
                node_id="community-clinic-index",
                name="Open Community Health Directory",
                domain="clinics.healthcommons.org",
                category="healthcare",
                wcag_level="AAA",
                verified_civic_source=True,
                capabilities=(
                    WebCapability(
                        action_id="find_sliding_scale_clinics",
                        title="Find Free & Sliding-Scale Clinics",
                        description="Locate no-cost community health clinics with multilingual support.",
                        method="READ",
                        endpoint="https://clinics.healthcommons.org/v1/search",
                        tags=("clinic", "health", "free", "medical", "multilingual", "doctor"),
                    ),
                ),
            ),
        ]
    )


if __name__ == "__main__":
    registry = build_default_registry()
    orchestrator = AgenticOrchestrator(registry)
    sample_goal = "Find wheelchair emergency shelter and food pantry intake"
    plan = orchestrator.plan_and_execute(sample_goal)
    print(json.dumps([dataclasses.asdict(step) for step in plan], indent=2))
    print(f"Audit chain valid: {orchestrator.verify_audit_chain()} ({len(orchestrator.audit_log)} entries)")
