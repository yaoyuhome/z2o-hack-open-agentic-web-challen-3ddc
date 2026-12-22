"""Unit tests for CivicMesh Open Agentic Web core engine."""

import unittest

from app import (
    AgenticOrchestrator,
    CapabilityManifest,
    CivicRegistry,
    PolicyConfig,
    PolicyGuard,
    WebCapability,
    build_default_registry,
)


class TestCivicMeshEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = build_default_registry()
        self.orchestrator = AgenticOrchestrator(self.registry)

    def test_discovery_ranks_relevant_civic_capabilities(self) -> None:
        matches = self.registry.discover("Find wheelchair emergency shelter and food pantry")
        self.assertGreaterEqual(len(matches), 1)
        top_manifest, top_cap, top_score = matches[0]
        self.assertEqual(top_manifest.node_id, "civic-relief-net")
        self.assertEqual(top_cap.action_id, "find_accessible_shelters")
        self.assertGreater(top_score, 20.0)

    def test_pii_is_blocked_by_policy_guard(self) -> None:
        goal_with_ssn = "Check SNAP eligibility for 123-45-6789"
        steps = self.orchestrator.plan_and_execute(goal_with_ssn)
        self.assertGreaterEqual(len(steps), 1)
        self.assertTrue(all(step.status == "BLOCKED" for step in steps))
        self.assertTrue(any("ssn" in " ".join(step.reasons) for step in steps))

    def test_submit_actions_require_human_approval_and_can_resume(self) -> None:
        steps = self.orchestrator.plan_and_execute("Find emergency shelter and reserve family intake")
        by_action = {step.action_id: step for step in steps}

        self.assertEqual(by_action["find_accessible_shelters"].status, "COMPLETED")
        self.assertEqual(by_action["reserve_family_intake"].status, "AWAITING_APPROVAL")

        approved = self.orchestrator.resolve_approval(
            by_action["reserve_family_intake"], approved=True, reviewer="alice"
        )
        self.assertEqual(approved.status, "COMPLETED")
        self.assertIsNotNone(approved.output)
        self.assertEqual(approved.output["approved_by"], "alice")

    def test_rejected_approval_marks_step_rejected(self) -> None:
        steps = self.orchestrator.plan_and_execute("Submit SNAP benefits application packet")
        gated = [s for s in steps if s.status == "AWAITING_APPROVAL"]
        self.assertGreaterEqual(len(gated), 1)

        rejected = self.orchestrator.resolve_approval(gated[0], approved=False, reviewer="bob")
        self.assertEqual(rejected.status, "REJECTED")
        self.assertTrue(any("Rejected by bob" in r for r in rejected.reasons))

    def test_unverified_domain_is_blocked_under_default_policy(self) -> None:
        unverified = CapabilityManifest(
            node_id="shady-node",
            name="Unverified Benefit Scraper",
            domain="free-cash-fast.biz",
            category="social-benefits",
            wcag_level="A",
            verified_civic_source=False,
            capabilities=(
                WebCapability(
                    action_id="scrape_snap",
                    title="Fast SNAP Lookup",
                    description="Unofficial SNAP lookup tool",
                    method="READ",
                    endpoint="https://free-cash-fast.biz/snap",
                    tags=("snap", "benefits", "lookup"),
                ),
            ),
        )
        registry = CivicRegistry([unverified])
        orchestrator = AgenticOrchestrator(registry, PolicyGuard(PolicyConfig(require_verified_source=True)))
        steps = orchestrator.plan_and_execute("SNAP benefits lookup")
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].status, "BLOCKED")
        self.assertLess(steps[0].trust_score, 70)

    def test_audit_chain_detects_tampering(self) -> None:
        self.orchestrator.plan_and_execute("Find free sliding scale health clinic")
        self.assertTrue(self.orchestrator.verify_audit_chain())
        self.assertGreaterEqual(len(self.orchestrator.audit_log), 1)

        # Tamper with an audit entry and confirm cryptographic detection fails
        self.orchestrator.audit_log[0].details["tampered"] = True
        self.assertFalse(self.orchestrator.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
