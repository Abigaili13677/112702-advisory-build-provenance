"""验证漏洞适用性与修复核销的判断规则。"""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from records_view import load_sources
from reconcile import RecordError, reconcile

RECORDS = Path(__file__).with_name("records")


def baseline():
    return load_sources(RECORDS)


def with_extra(base, source, *rows):
    data = deepcopy(base)
    data[source].extend(deepcopy(list(rows)))
    return data


class AdvisoryScopeTests(unittest.TestCase):
    def test_correction_supersedes_base_scope(self):
        report = reconcile(baseline())
        self.assertEqual(report["advisory"]["active_revision"], "scope-correction")
        self.assertEqual(
            [item["revision"] for item in report["advisory"]["revisions"]],
            ["notice-T", "scope-correction"],
        )

    def test_history_is_retained_with_its_evidence(self):
        report = reconcile(baseline())
        history = report["advisory"]["history"]
        self.assertEqual([item["revision"] for item in history], ["notice-T", "scope-correction"])
        base, correction = history
        self.assertFalse(base["active"])
        self.assertTrue(correction["active"])
        # 更正的生效日之前按原范围判断，之后按新范围判断，二者都保留证据。
        self.assertEqual(base["assessed_day"], 8)
        self.assertEqual(base["units"]["u-3"]["status"], "mitigated")
        self.assertEqual(correction["units"]["u-3"]["status"], "pending")
        self.assertIn("mitigate-3", base["units"]["u-3"]["evidence"])

    def test_day_can_replay_earlier_judgement(self):
        report = reconcile(baseline(), day=8)
        self.assertEqual(report["advisory"]["active_revision"], "notice-T")
        self.assertEqual(report["units"]["u-3"]["status"], "mitigated")

    def test_correction_changes_scope_but_keeps_earlier_evidence(self):
        data = with_extra(
            baseline(),
            "artifacts",
            {"id": "build-old", "digest": "pkg-old", "branch": "formal",
             "component": "vendor/parcel-codec", "version": "1.1.5",
             "changes": []},
        )
        data = with_extra(
            data,
            "field_state",
            {"id": "active-old", "site": "first", "unit": "u-old",
             "digest": "pkg-old", "feature": "reports", "enabled": True},
        )
        report = reconcile(data)
        self.assertEqual(report["units"]["u-old"]["status"], "not_affected")
        self.assertTrue(report["units"]["u-old"]["closed"])
        base, correction = report["advisory"]["history"]
        self.assertEqual(base["units"]["u-old"]["status"], "affected")
        self.assertFalse(base["units"]["u-old"]["closed"])
        self.assertEqual(correction["units"]["u-old"]["status"], "not_affected")

    def test_records_after_assessment_day_are_not_used(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "active-late", "site": "second", "unit": "u-late",
             "digest": "pkg-bb", "feature": "reports", "enabled": True, "day": 12},
        )
        report = reconcile(data, day=5)
        unit = report["units"]["u-late"]
        self.assertEqual(unit["status"], "pending")
        self.assertIn("artifact_unrecorded", unit["reasons"])
        self.assertNotIn("active-late", unit["evidence"])

    def test_mitigation_is_only_valid_from_its_own_window(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "mitigate-late", "unit": "u-mit", "reports_disabled": True,
             "verified": True, "expires_day": 20, "day": 15},
        )
        early = reconcile(data, day=10)
        self.assertEqual(early["units"]["u-mit"]["status"], "pending")
        late = reconcile(data, day=16)
        self.assertEqual(late["units"]["u-mit"]["status"], "mitigated")
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "active-mixed", "site": "first", "unit": "u-mixed",
             "digest": "pkg-bb", "feature": "reports", "enabled": True},
            {"id": "mitigate-mixed", "unit": "u-mixed", "reports_disabled": True,
             "verified": True, "expires_day": 8},
        )
        report = reconcile(data)
        unit = report["units"]["u-mixed"]
        self.assertEqual(unit["status"], "affected")
        self.assertEqual(unit["action"], "patch")
        self.assertIn("mitigation_window_expired", unit["reasons"])


class ArtifactIdentityTests(unittest.TestCase):
    def test_same_name_different_origin_is_not_merged(self):
        report = reconcile(baseline())
        excluded = {item["record"]: item for item in report["excluded_identities"]}
        self.assertIn("alias-b", excluded)
        self.assertEqual(excluded["alias-b"]["relation"], "different")
        self.assertEqual(
            [build["record"] for build in report["builds"] if build["digest"]],
            ["build-a", "build-b"],
        )

    def test_short_name_cannot_be_resolved_to_build(self):
        base = baseline()
        data = with_extra(
            base,
            "artifacts",
            {"id": "short", "name": "vendor/parcel-codec", "origin": "other",
             "version": "1.4.0"},
            {"id": "short-digest", "digest": "pkg-cc", "name": "parcel-codec",
             "origin": "independent", "version": "1.4.0"},
        )
        report = reconcile(data)
        unit = {
            "id": "u-short", "site": "third", "unit": "u-s", "digest": "pkg-cc",
            "feature": "reports", "enabled": True,
        }
        report = reconcile(with_extra(data, "field_state", unit))
        self.assertEqual(report["units"]["u-s"]["status"], "pending")
        self.assertEqual(report["units"]["u-s"]["fix"]["reason"], "identity_unresolved")


class BuildFixTests(unittest.TestCase):
    def test_backport_needs_attestation_and_the_change_in_the_build(self):
        report = reconcile(baseline())
        builds = {build["record"]: build for build in report["builds"]}
        self.assertEqual(builds["build-a"]["fix_state"], "fixed")
        self.assertEqual(builds["build-a"]["fix_reason"], "backport_attested_and_in_build")
        self.assertEqual(builds["build-b"]["fix_state"], "unfixed")

    def test_backport_without_attestation_stays_pending(self):
        data = baseline()
        for row in data["artifacts"]:
            if row["id"] == "build-a":
                row["attested"] = False
                row["branch"] = "maintenance"
        report = reconcile(data)
        self.assertEqual(report["units"]["u-1"]["status"], "pending")
        self.assertEqual(report["units"]["u-1"]["fix"]["reason"], "backport_attestation_missing")
        self.assertFalse(report["units"]["u-1"]["closed"])

    def test_claim_without_recorded_change_stays_pending(self):
        data = baseline()
        for row in data["artifacts"]:
            if row["id"] == "build-a":
                row["changes"] = []
        report = reconcile(data)
        builds = {build["record"]: build for build in report["builds"]}
        self.assertEqual(builds["build-a"]["fix_state"], "pending")
        self.assertEqual(builds["build-a"]["fix_reason"], "fix_claim_without_change")
        self.assertFalse(report["units"]["u-1"]["closed"])

    def test_formal_build_with_fix_is_fixed_without_attestation(self):
        data = baseline()
        for row in data["artifacts"]:
            if row["id"] == "build-a":
                row["branch"] = "formal"
                row["attested"] = False
        report = reconcile(data)
        self.assertEqual(report["units"]["u-1"]["status"], "fixed")
        self.assertEqual(report["units"]["u-1"]["fix"]["reason"], "fix_in_formal_build")


class FieldStateTests(unittest.TestCase):
    def test_loaded_component_without_digest_is_pending(self):
        report = reconcile(baseline())
        self.assertEqual(report["units"]["u-2"]["status"], "pending")
        self.assertIn("loaded_digest_unrecorded", report["units"]["u-2"]["reasons"])

    def test_loaded_component_outside_range_is_not_affected(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "loaded-old", "site": "second", "unit": "u-oldest",
             "transport": "loaded_component", "component": "vendor/parcel-codec",
             "version": "1.0.0", "feature": "reports"},
        )
        report = reconcile(data)
        self.assertEqual(report["units"]["u-oldest"]["status"], "not_affected")
        self.assertTrue(report["units"]["u-oldest"]["closed"])

    def test_loaded_component_other_identity_is_not_affected(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "loaded-other", "site": "second", "unit": "u-other",
             "transport": "loaded_component", "component": "vendor/other-codec",
             "version": "1.4.0", "feature": "reports"},
        )
        report = reconcile(data)
        self.assertEqual(report["units"]["u-other"]["status"], "not_affected")

    def test_mitigation_outside_window_does_not_close(self):
        report = reconcile(baseline())
        self.assertEqual(report["units"]["u-3"]["status"], "pending")
        self.assertIn("mitigation_window_expired", report["units"]["u-3"]["reasons"])

    def test_mitigation_inside_window_is_temporary(self):
        report = reconcile(baseline(), day=8)
        unit = report["units"]["u-3"]
        self.assertEqual(unit["status"], "mitigated")
        self.assertFalse(unit["closed"])
        self.assertEqual(unit["action"], "accept_mitigation")

    def test_mitigation_needs_runtime_evidence(self):
        data = baseline()
        for row in data["field_state"]:
            if row["id"] == "mitigate-3":
                row["verified"] = False
        report = reconcile(data, day=8)
        unit = report["units"]["u-3"]
        self.assertEqual(unit["status"], "pending")
        self.assertIn("mitigation_runtime_evidence_missing", unit["reasons"])

    def test_feature_disabled_on_device_closes_only_that_device(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "off-4", "site": "second", "unit": "u-off", "digest": "pkg-bb",
             "feature": "reports", "enabled": False},
        )
        report = reconcile(data)
        self.assertEqual(report["units"]["u-off"]["status"], "not_affected")
        self.assertTrue(report["units"]["u-off"]["closed"])
        # 另一台仍运行同一未修复产物，不能随之结清。
        self.assertEqual(report["units"]["u-2"]["status"], "pending")
        self.assertFalse(report["units"]["u-2"]["closed"])


class PatchAndReceiptTests(unittest.TestCase):
    def test_partial_deployment_does_not_close_the_group(self):
        report = reconcile(baseline())
        patch = report["patches"][0]
        self.assertEqual(patch["expected"], ["u-1", "u-3"])
        self.assertEqual(patch["covered"], ["u-1"])
        self.assertEqual(patch["uncovered"], ["u-3"])
        self.assertFalse(patch["scope_complete"])
        self.assertFalse(report["summary"]["fully_closed"])

    def test_patch_filters_to_group(self):
        report = reconcile(baseline(), patch_id="patch-a")
        self.assertEqual(set(report["units"]), {"u-1", "u-3"})

    def test_patch_scope_check_reports_unchecked_units(self):
        report = reconcile(baseline(), units_filter=["u-1"])
        patch = report["patches"][0]
        self.assertEqual(patch["checked"], ["u-1"])
        self.assertEqual(patch["not_checked"], ["u-3"])
        self.assertFalse(patch["scope_complete"])
        self.assertTrue(patch["scope_check_incomplete"])
        self.assertEqual(patch["decision"], "continue_waiting")

    def test_complete_group_deployment_confirms_patch(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "active-3", "site": "first", "unit": "u-3", "digest": "pkg-aa",
             "feature": "reports", "enabled": True},
        )
        report = reconcile(data, patch_id="patch-a")
        patch = report["patches"][0]
        self.assertEqual(patch["covered"], ["u-1", "u-3"])
        self.assertEqual(patch["uncovered"], [])
        self.assertTrue(patch["scope_complete"])
        self.assertEqual(patch["decision"], "confirm_patch")
        self.assertTrue(report["summary"]["fully_closed"])

    def test_receipt_without_digest_is_not_resolved(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "ack-nodigest", "unit": "u-3", "stage": "installed"},
        )
        report = reconcile(data, patch_id="patch-a")
        unit = report["units"]["u-3"]
        self.assertFalse(unit["closed"])
        self.assertIn("receipt_digest_unrecorded", unit["reasons"])

    def test_patch_receipt_without_fix_is_not_confirmed(self):
        data = baseline()
        for row in data["field_state"]:
            if row["id"] == "ack-1":
                row["digest"] = "pkg-bb"
        report = reconcile(data)
        self.assertEqual(report["units"]["u-1"]["status"], "affected")
        self.assertEqual(report["units"]["u-1"]["action"], "patch")
        self.assertNotEqual(report["patches"][0]["decision"], "confirm_patch")
        self.assertEqual(report["patches"][0]["decision"], "continue_waiting")

    def test_deployment_stage_must_be_effective(self):
        data = baseline()
        for row in data["field_state"]:
            if row["id"] == "ack-1":
                row["stage"] = "downloaded"
        report = reconcile(data)
        self.assertEqual(report["units"]["u-1"]["status"], "pending")
        self.assertIn("deployment_stage_not_accepted", report["units"]["u-1"]["reasons"])

    def test_receipt_covered_units_is_reported(self):
        report = reconcile(baseline())
        receipt = report["receipts"][0]
        self.assertEqual(receipt["record"], "ack-1")
        self.assertEqual(receipt["covered_units"], ["u-1"])
        self.assertTrue(receipt["deployment_stage_accepted"])

    def test_batch_receipt_does_not_close_unobserved_units(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "ack-batch", "units": ["u-1", "u-3"], "digest": "pkg-aa",
             "stage": "installed"},
        )
        report = reconcile(data)
        summary = {item["record"]: item for item in report["receipts"]}
        batch = summary["ack-batch"]
        self.assertEqual(batch["covered_units"], ["u-1", "u-3"])
        self.assertEqual(batch["confirmed_units"], ["u-1"])
        self.assertEqual(batch["unconfirmed_units"], ["u-3"])
        self.assertFalse(batch["scope_resolved"])
        # u-3 有安装回执但没有本机部署证据，仍然不能结清。
        self.assertFalse(report["units"]["u-3"]["closed"])
        self.assertIn("deployment_not_observed", report["units"]["u-3"]["reasons"])

    def test_receipt_scope_excluding_unit_is_not_used(self):
        data = with_extra(
            baseline(),
            "field_state",
            {"id": "ack-other", "units": ["u-2"], "digest": "pkg-aa",
             "stage": "installed"},
        )
        report = reconcile(data)
        # u-1 仍靠自己的 ack-1 结清，与别的范围声明无关。
        self.assertTrue(report["units"]["u-1"]["closed"])
        # u-2 虽被批量回执列为覆盖，但没有自己的产物证据。
        self.assertEqual(report["units"]["u-2"]["status"], "pending")
        summary = {item["record"]: item for item in report["receipts"]}
        self.assertEqual(summary["ack-other"]["confirmed_units"], [])
        self.assertEqual(summary["ack-other"]["unconfirmed_units"], ["u-2"])


class InputValidationTests(unittest.TestCase):
    def test_unknown_patch_is_rejected(self):
        with self.assertRaises(RecordError):
            reconcile(baseline(), patch_id="patch-missing")

    def test_unknown_unit_filter_is_rejected(self):
        with self.assertRaises(RecordError):
            reconcile(baseline(), units_filter=["u-missing"])

    def test_correction_for_unknown_advisory_is_rejected(self):
        data = with_extra(
            baseline(),
            "advisories",
            {"id": "orphan", "for": "notice-none", "affected": ["1.0.0", "1.1.0"],
             "received_day": 10},
        )
        with self.assertRaises(RecordError):
            reconcile(data)

    def test_reversed_range_is_rejected(self):
        data = baseline()
        data["advisories"][0]["affected"] = ["1.5.2", "1.1.0"]
        with self.assertRaises(RecordError):
            reconcile(data)

    def test_correction_cannot_change_component(self):
        data = baseline()
        data["advisories"][1]["component"] = "vendor/other-codec"
        with self.assertRaises(RecordError):
            reconcile(data)

    def test_correction_cannot_predate_base(self):
        data = baseline()
        data["advisories"][1]["received_day"] = -1
        with self.assertRaises(RecordError):
            reconcile(data)

    def test_multiple_advisories_require_selection(self):
        data = with_extra(
            baseline(),
            "advisories",
            {"id": "notice-Z", "component": "vendor/parcel-codec",
             "affected": ["1.1.0", "1.5.2"], "condition": "reports",
             "fix_ref": "fix-t", "received_day": 1},
        )
        with self.assertRaises(RecordError):
            reconcile(data)
        report = reconcile(data, advisory_id="notice-T")
        self.assertEqual(report["advisory"]["id"], "notice-T")


class OfflineOutputTests(unittest.TestCase):
    def test_report_is_json_serialisable_and_cites_records(self):
        report = reconcile(baseline())
        json.dumps(report, ensure_ascii=False)
        self.assertEqual(report["summary"]["closed_units"], ["u-1"])
        self.assertEqual(report["summary"]["unsettled_units"], ["u-2", "u-3"])
        self.assertEqual(report["units"]["u-1"]["evidence"], ["ack-1", "active-1"])

    def test_records_are_not_modified(self):
        data = baseline()
        before = deepcopy(data)
        reconcile(data)
        self.assertEqual(data, before)


if __name__ == "__main__":
    unittest.main()
