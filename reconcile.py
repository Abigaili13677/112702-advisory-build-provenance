"""离线核对组件漏洞的适用范围与修复核销。

只读取本地合成资料：通告、构建产物登记和现场回执。所有判断都保留
原始记录标识作为证据；证据不足时宁可保留“待证”，不做名称或版本猜测。
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from records_view import load_sources

VERSION_PATTERN = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
DEPLOYMENT_STAGES = frozenset({"installed", "loaded"})
FORMAL_BRANCH = "formal"
DEFAULT_DAY = 0


class RecordError(ValueError):
    """资料之间存在无法确定的引用或结构。"""


# ---------------------------------------------------------------------------
# 基础字段


def parse_version(value: Any, where: str) -> tuple[int, int, int]:
    if not isinstance(value, str):
        raise RecordError(f"{where} 的版本需要字符串")
    match = VERSION_PATTERN.match(value)
    if match is None:
        raise RecordError(f"{where} 的版本不符合三段数字：{value!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def parse_range(value: Any, where: str) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    """版本区间：下限含端点，上限不含端点。"""
    if not isinstance(value, list) or len(value) != 2:
        raise RecordError(f"{where} 的受影响区间需要两个版本")
    lower = parse_version(value[0], where)
    upper = parse_version(value[1], where)
    if lower >= upper:
        raise RecordError(f"{where} 的受影响区间下限必须小于上限")
    return lower, upper


def version_in_range(
    version: tuple[int, int, int],
    affected: tuple[tuple[int, int, int], tuple[int, int, int]],
) -> bool:
    return affected[0] <= version < affected[1]


def _day(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecordError(f"{where} 的日期需要整数")
    return value


def latest_record_day(sources: dict[str, list[dict[str, Any]]]) -> int:
    """取记录发生时间；到期日只是窗口边界，不能反过来当作观察时间。"""
    days = [DEFAULT_DAY]
    for rows in sources.values():
        for row in rows:
            for key in ("day", "received_day"):
                if key in row:
                    days.append(_day(row[key], f"{row.get('id', '?')}.{key}"))
    return max(days)


# ---------------------------------------------------------------------------
# 通告版本


@dataclass(frozen=True)
class Revision:
    advisory_id: str
    revision_id: str
    kind: str
    effective_day: int
    affected: tuple[tuple[int, int, int], tuple[int, int, int]]
    condition: str
    fix_ref: str
    component: str
    supersedes: str | None = None
    order: int = 0


def advisory_revisions(
    sources: dict[str, list[dict[str, Any]]],
) -> dict[str, list[Revision]]:
    """把基础通告和后续范围更正展开为按生效日排列的版本。"""
    advisories: dict[str, dict[str, Any]] = {}
    corrections: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for order, row in enumerate(sources.get("advisories", [])):
        target = row.get("for")
        if target is not None:
            corrections.setdefault(target, []).append((order, row))
            continue
        advisory_id = row.get("id")
        if not isinstance(advisory_id, str) or not advisory_id:
            raise RecordError("通告缺少标识")
        if advisory_id in advisories:
            raise RecordError(f"通告标识重复：{advisory_id}")
        advisories[advisory_id] = row

    revisions: dict[str, list[Revision]] = {}
    for advisory_id, base in advisories.items():
        component = base.get("component")
        condition = base.get("condition")
        fix_ref = base.get("fix_ref")
        if not isinstance(component, str) or not component:
            raise RecordError(f"{advisory_id} 缺少组件身份")
        if not isinstance(condition, str) or not condition:
            raise RecordError(f"{advisory_id} 缺少启用条件")
        if not isinstance(fix_ref, str) or not fix_ref:
            raise RecordError(f"{advisory_id} 缺少修复标识")
        base_revision = Revision(
            advisory_id=advisory_id,
            revision_id=advisory_id,
            kind="base",
            effective_day=_day(base.get("received_day", DEFAULT_DAY), f"{advisory_id}.received_day"),
            affected=parse_range(base.get("affected"), advisory_id),
            condition=condition,
            fix_ref=fix_ref,
            component=component,
            order=-1,
        )
        items = [base_revision]
        previous_id = base_revision.revision_id
        previous_day = base_revision.effective_day
        corrections_for_advisory = sorted(
            corrections.get(advisory_id, []),
            key=lambda item: (
                _day(item[1].get("received_day"), f"{item[1].get('id', '?')}.received_day"),
                item[0],
            ),
        )
        seen_ids = {base_revision.revision_id}
        for order, correction in corrections_for_advisory:
            correction_id = correction.get("id")
            if not isinstance(correction_id, str) or not correction_id:
                raise RecordError(f"范围更正 {advisory_id} 缺少标识")
            if correction_id in seen_ids:
                raise RecordError(f"通告版本标识重复：{correction_id}")
            seen_ids.add(correction_id)
            if correction.get("condition") is not None or correction.get("component") is not None:
                # 更正只能收窄/扩大受影响范围；换组件或条件属于另一条通告。
                if correction.get("component", component) != component:
                    raise RecordError(f"范围更正 {correction_id} 不能更换组件身份")
                if correction.get("condition", condition) != condition:
                    raise RecordError(f"范围更正 {correction_id} 不能更换启用条件")
            correction_day = _day(
                correction.get("received_day"),
                f"{correction_id}.received_day",
            )
            if correction_day < previous_day:
                raise RecordError(f"范围更正 {correction_id} 早于其所更正的版本")
            items.append(
                Revision(
                    advisory_id=advisory_id,
                    revision_id=correction_id,
                    kind="correction",
                    effective_day=correction_day,
                    affected=parse_range(correction.get("affected"), correction_id),
                    condition=condition,
                    fix_ref=correction.get("fix_ref", fix_ref),
                    component=component,
                    supersedes=previous_id,
                    order=order,
                )
            )
            previous_id = correction_id
            previous_day = correction_day
        revisions[advisory_id] = items

    unknown = set(corrections) - set(advisories)
    if unknown:
        raise RecordError(f"范围更正引用了不存在的通告：{', '.join(sorted(unknown))}")
    return revisions


def effective_revision(revisions: list[Revision], day: int) -> Revision:
    chosen = revisions[0]
    for revision in revisions:
        if revision.effective_day <= day:
            chosen = revision
    return chosen


def revision_label(revision: Revision) -> str:
    if revision.kind == "base":
        return "基础通告"
    return "范围更正"


# ---------------------------------------------------------------------------
# 构建产物登记


@dataclass
class Artifact:
    record: dict[str, Any]
    kind: str
    identity: str | None
    digest: str | None
    version: tuple[int, int, int] | None


def classify_artifact(row: dict[str, Any]) -> Artifact:
    record_id = row.get("id", "?")
    digest = row.get("digest")
    component = row.get("component")
    name = row.get("name")
    origin = row.get("origin")

    if isinstance(digest, str) and digest:
        if isinstance(component, str) and component:
            identity = component
        elif isinstance(name, str) and name:
            # 有摘要但只有短名：保留产物，但身份无法与通告对齐。
            identity = name
        else:
            raise RecordError(f"产物 {record_id} 有摘要但缺少组件身份")
        return Artifact(
            record=row,
            kind="packaged",
            identity=identity,
            digest=digest,
            version=parse_version(row.get("version"), f"{record_id}.version"),
        )
    if isinstance(component, str) and component:
        # 有名无摘要，仍可说明身份和版本，但不能冒充已打包产物。
        return Artifact(
            record=row,
            kind="source_dependency",
            identity=f"{origin + ':' if isinstance(origin, str) and origin else ''}{component}",
            digest=None,
            version=parse_version(row.get("version"), f"{record_id}.version"),
        )
    if isinstance(name, str) and name:
        origin_text = origin if isinstance(origin, str) and origin else "unknown"
        return Artifact(
            record=row,
            kind="source_dependency",
            identity=f"{origin_text}:{name}",
            digest=None,
            version=parse_version(row.get("version"), f"{record_id}.version") if "version" in row else None,
        )
    raise RecordError(f"产物登记 {record_id} 无法判定来源类型")


def artifact_indexes(
    sources: dict[str, list[dict[str, Any]]],
) -> tuple[dict[str, Artifact], list[Artifact]]:
    by_digest: dict[str, Artifact] = {}
    all_artifacts: list[Artifact] = []
    for row in sources.get("artifacts", []):
        artifact = classify_artifact(row)
        all_artifacts.append(artifact)
        if artifact.kind == "packaged":
            assert artifact.digest is not None
            if artifact.digest in by_digest:
                raise RecordError(f"构建摘要重复：{artifact.digest}")
            by_digest[artifact.digest] = artifact
    return by_digest, all_artifacts


def fix_status(artifact: Artifact | None, fix_ref: str) -> tuple[str, str]:
    """返回 (fixed/unfixed/pending, 原因)。

    changes 是构建实际包含的变更；branch 说明构建来源。回移修复还必须
    有 attested 回移证明。只有笼统声明或产物记录不清时保留待证。
    """
    if artifact is None:
        return "pending", "artifact_unrecorded"
    changes = artifact.record.get("changes")
    if not isinstance(changes, list):
        return "pending", "changes_unrecorded"
    branch = artifact.record.get("branch")
    attested = artifact.record.get("attested") is True

    if fix_ref in changes:
        if branch == FORMAL_BRANCH:
            return "fixed", "fix_in_formal_build"
        if not isinstance(branch, str) or not branch:
            return "pending", "branch_unrecorded"
        if attested:
            return "fixed", "backport_attested_and_in_build"
        return "pending", "backport_attestation_missing"
    if attested:
        return "pending", "fix_claim_without_change"
    return "unfixed", "fix_absent"


def build_summary(
    artifact: Artifact,
    revision: Revision,
    day: int | None = None,
) -> dict[str, Any]:
    """产物登记没有发生日期，只有构建内容；核对日只用于说明判断基准。"""
    relation = identity_relation(artifact.identity, revision.component)
    if artifact.kind != "packaged":
        state, reason = "not_applicable", "not_a_packaged_artifact"
    elif relation == "different":
        state, reason = "not_applicable", "different_component_identity"
    elif relation == "unresolved":
        state, reason = "unknown", "identity_unresolved"
    else:
        state, reason = fix_status(artifact, revision.fix_ref)
    return {
        "record": artifact.record.get("id"),
        "kind": artifact.kind,
        "identity": artifact.identity,
        "digest": artifact.digest,
        "version": artifact.record.get("version"),
        "branch": artifact.record.get("branch"),
        "changes": artifact.record.get("changes"),
        "attested": artifact.record.get("attested") is True,
        "fix_state": state,
        "fix_reason": reason,
        "check_day": day,
    }


# ---------------------------------------------------------------------------
# 现场证据


@dataclass
class UnitEvidence:
    unit: str
    site: str | None = None
    observations: list[dict[str, Any]] = field(default_factory=list)
    receipts: list[dict[str, Any]] = field(default_factory=list)
    mitigations: list[dict[str, Any]] = field(default_factory=list)
    patch_groups: list[dict[str, Any]] = field(default_factory=list)


def _is_receipt(row: dict[str, Any]) -> bool:
    return "stage" in row and ("unit" in row or "units" in row)


def _is_batch_receipt(row: dict[str, Any]) -> bool:
    """用 units 列表自述覆盖范围的回执：只是声明，不是逐台部署证据。"""
    return isinstance(row.get("units"), list) and "unit" not in row


def _is_patch(row: dict[str, Any]) -> bool:
    return "expected" in row


def _is_mitigation(row: dict[str, Any]) -> bool:
    return any(
        key in row
        for key in ("reports_disabled", "feature_disabled", "expires_day")
    )


def _is_observation(row: dict[str, Any]) -> bool:
    if "unit" not in row:
        return False
    if row.get("feature") is not None:
        return True
    return "digest" in row or row.get("transport") == "loaded_component"


def collect_units(
    sources: dict[str, list[dict[str, Any]]],
) -> tuple[dict[str, UnitEvidence], list[dict[str, Any]]]:
    units: dict[str, UnitEvidence] = {}
    patches: list[dict[str, Any]] = []

    def ensure(unit: Any, where: str) -> UnitEvidence:
        if not isinstance(unit, str) or not unit:
            raise RecordError(f"{where} 缺少设备标识")
        return units.setdefault(unit, UnitEvidence(unit=unit))

    for row in sources.get("field_state", []):
        record_id = row.get("id", "?")
        if _is_patch(row):
            expected = row.get("expected")
            if not isinstance(expected, list) or any(
                not isinstance(item, str) or not item for item in expected
            ):
                raise RecordError(f"补丁记录 {record_id} 的设备范围无效")
            for unit in expected:
                ensure(unit, record_id).patch_groups.append(row)
            patches.append(row)
            continue
        if _is_receipt(row):
            unit_scope = row.get("unit")
            if isinstance(unit_scope, str) and unit_scope:
                ensure(unit_scope, record_id).receipts.append(row)
                continue
            # 一条回执可以声明覆盖多台已部署设备；未列入范围的设备不适用。
            scope = row.get("units")
            targets = (
                [unit for unit in scope if isinstance(unit, str) and unit]
                if isinstance(scope, list)
                else []
            )
            for unit in targets:
                ensure(unit, record_id).receipts.append(row)
            continue
        if _is_mitigation(row):
            evidence = ensure(row.get("unit"), record_id)
            evidence.mitigations.append(row)
            continue
        if _is_observation(row):
            evidence = ensure(row.get("unit"), record_id)
            evidence.observations.append(row)
            if isinstance(row.get("site"), str):
                evidence.site = evidence.site or row["site"]
            continue
        # 未知现场记录不猜测含义，留给调用方明确扩展。

    return units, patches


def _record_order(sources: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
    """给每条记录一个全局递增序号，用于同一天内的事件排序。"""
    order: dict[str, int] = {}
    counter = 0
    for rows in sources.values():
        for row in rows:
            counter += 1
            record_id = row.get("id")
            if isinstance(record_id, str):
                order[record_id] = counter
    return order


def _event_key(row: dict[str, Any], order: dict[str, int]) -> tuple[int, int]:
    day = row.get("day")
    return (day if isinstance(day, int) and not isinstance(day, bool) else -1,
            order.get(row.get("id", ""), 0))


def _visible(row: dict[str, Any], day: int | None) -> bool:
    """核对某个日期时，尚未发生的记录不能纳入判断。"""
    if day is None:
        return True
    record_day = row.get("day")
    if record_day is None:
        return True
    return _day(record_day, f"{row.get('id', '?')}.day") <= day


def _feature_matches(row: dict[str, Any], condition: str) -> bool:
    feature = row.get("feature")
    return feature is None or feature == condition


def _qualified(identity: str) -> bool:
    return "/" in identity or ":" in identity


def identity_relation(recorded: str | None, advisory_component: str) -> str:
    """比较现场/产物身份与通告身份。

    - same：完全相同。
    - different：两边都是带命名空间的身份且不同，可以排除。
    - unresolved：至少一边只是短名，不能按名称归并，也不能据此排除。
    """
    if recorded is None:
        return "unresolved"
    if recorded == advisory_component:
        return "same"
    if _qualified(recorded) and _qualified(advisory_component):
        return "different"
    return "unresolved"


def valid_mitigation(
    row: dict[str, Any],
    condition: str,
    day: int,
) -> tuple[bool, str]:
    if not _feature_matches(row, condition):
        return False, "different_condition"
    if row.get("verified") is not True:
        return False, "runtime_evidence_missing"
    disabled = row.get("reports_disabled")
    if disabled is None:
        disabled = row.get(f"{condition}_disabled")
    if disabled is None:
        disabled = row.get("feature_disabled")
    if disabled is not True:
        return False, "feature_not_reported_disabled"
    if "expires_day" not in row:
        return False, "window_missing"
    expires = _day(row["expires_day"], f"{row.get('id', '?')}.expires_day")
    if day > expires:
        return False, "window_expired"
    return True, "verified_within_window"


def choose_deployment(
    evidence: UnitEvidence,
    by_digest: dict[str, Artifact],
    order: dict[str, int],
    day: int | None = None,
) -> tuple[Artifact | None, dict[str, Any] | None, str | None]:
    """取最新的一条指向明确摘要的部署/加载证据。

    返回 (产物, 证据, 未解析原因)。没有摘要的加载记录不会被猜成某个
    同名构建；回执只有明确列到本设备时才会挂在本设备上。
    """
    candidates: list[tuple[tuple[int, int], str, dict[str, Any]]] = []
    for row in evidence.receipts:
        if _is_batch_receipt(row) or not _visible(row, day):
            # 批量回执对本设备只是范围声明，不能替代本机部署证据。
            continue
        candidates.append((_event_key(row, order), "receipt", row))
    for row in evidence.observations:
        if isinstance(row.get("digest"), str) and row["digest"] and _visible(row, day):
            candidates.append((_event_key(row, order), "observation", row))
    if not candidates:
        return None, None, None
    candidates.sort(key=lambda item: item[0])
    _, kind, row = candidates[-1]
    digest = row.get("digest")
    if not isinstance(digest, str) or not digest:
        # 回执没写清产物摘要，无法辨认覆盖的构建。
        return None, row, "receipt_digest_unrecorded"
    artifact = by_digest.get(digest)
    if artifact is None:
        return None, row, "digest_not_in_registry"
    if kind == "receipt" and row.get("stage") not in DEPLOYMENT_STAGES:
        # 后到的回执若说明产物已撤回/仅暂存，不能沿用此前部署状态。
        return None, row, "deployment_stage_not_accepted"
    return artifact, row, None


def condition_state(
    evidence: UnitEvidence,
    condition: str,
    day: int,
    order: dict[str, int],
) -> tuple[str, bool, list[str], str | None]:
    """按时间重放启用条件和缓解，返回 (状态, 是否暂时缓解, 证据, 原因)。"""
    events: list[tuple[tuple[int, int], int, dict[str, Any]]] = []
    for row in evidence.observations:
        if (
            _feature_matches(row, condition)
            and isinstance(row.get("enabled"), bool)
            and _visible(row, day)
        ):
            events.append((_event_key(row, order), 0, row))
    for row in evidence.mitigations:
        if _feature_matches(row, condition) and _visible(row, day):
            events.append((_event_key(row, order), 1, row))
    events.sort(key=lambda item: (item[0], item[1]))

    state = "unknown"
    mitigated = False
    reason: str | None = None
    identifiers: list[str] = []
    for _, kind, row in events:
        record_id = row.get("id")
        if isinstance(record_id, str):
            identifiers.append(record_id)
        if kind == 0:
            state = "enabled" if row["enabled"] is True else "disabled"
            mitigated = False
            continue
        ok, why = valid_mitigation(row, condition, day)
        if ok:
            state = "disabled"
            mitigated = True
            reason = "verified_within_window"
        elif why in {"window_expired", "runtime_evidence_missing"}:
            # 无效缓解不改变已观察到的运行状态，只留下未成立的原因。
            reason = why

    if state == "unknown" and not identifiers:
        identifiers = evidence_ids(
            [row for row in evidence.observations if _visible(row, day)],
            [row for row in evidence.mitigations if _visible(row, day)],
        )
    return state, mitigated, sorted(dict.fromkeys(identifiers)), reason


def evidence_ids(*groups: Iterable[dict[str, Any]]) -> list[str]:
    identifiers: list[str] = []
    for group in groups:
        for row in group:
            record_id = row.get("id")
            if isinstance(record_id, str):
                identifiers.append(record_id)
    return sorted(dict.fromkeys(identifiers))


# ---------------------------------------------------------------------------
# 单台设备判断


def assess_unit(
    evidence: UnitEvidence,
    revision: Revision,
    day: int,
    by_digest: dict[str, Artifact],
    order: dict[str, int],
) -> dict[str, Any]:
    reasons: list[str] = []
    artifact, deployment, deployment_problem = choose_deployment(
        evidence, by_digest, order, day
    )

    condition, mitigated, condition_evidence, mitigation_reason = condition_state(
        evidence, revision.condition, day, order
    )
    if mitigation_reason == "window_expired":
        reasons.append("mitigation_window_expired")
    elif mitigation_reason == "runtime_evidence_missing":
        reasons.append("mitigation_runtime_evidence_missing")

    version_value = artifact.version if artifact is not None else None
    identity = artifact.identity if artifact is not None else None
    version_value_text = artifact.record.get("version") if artifact is not None else None

    # 没有摘要的加载记录只能核对身份和版本，不能归并到某个构建。
    loaded_only = None
    if deployment is None and artifact is None:
        loaded_rows = [
            row
            for row in evidence.observations
            if row.get("transport") == "loaded_component"
            and _feature_matches(row, revision.condition)
            and _visible(row, day)
        ]
        if loaded_rows:
            loaded_only = max(loaded_rows, key=lambda row: _event_key(row, order))
    if deployment_problem:
        reasons.append(deployment_problem)
    if loaded_only is not None and deployment is None:
        loaded_component = loaded_only.get("component")
        loaded_version = loaded_only.get("version")
        relation = identity_relation(
            loaded_component if isinstance(loaded_component, str) else None,
            revision.component,
        )
        if relation == "different":
            return _unit_result(
                evidence, revision, day=day, status="not_affected", closed=True,
                reasons=["different_component_identity"],
                condition_state=condition, mitigated=mitigated,
                condition_evidence=condition_evidence,
                identity=loaded_component, version=loaded_version,
                fix_state="not_applicable", fix_reason="different_component_identity",
                deployment=None,
            )
        if relation == "unresolved":
            reasons.append("identity_unresolved")
        if relation == "same" and isinstance(loaded_version, str):
            try:
                parsed = parse_version(loaded_version, str(loaded_only.get("id")))
            except RecordError:
                parsed = None
            if parsed is not None and not version_in_range(parsed, revision.affected):
                return _unit_result(
                    evidence, revision, day=day, status="not_affected", closed=True,
                    reasons=["version_outside_affected_range"],
                    condition_state=condition, mitigated=mitigated,
                    condition_evidence=condition_evidence,
                    identity=identity or str(loaded_component),
                    version=loaded_version,
                    fix_state="not_applicable", fix_reason="version_outside_affected_range",
                    deployment=None,
                )
        reasons.append("loaded_digest_unrecorded")
        if mitigated:
            return _unit_result(
                evidence, revision, day=day, status="mitigated", closed=False,
                reasons=reasons + ["mitigation_verified_within_window"],
                condition_state=condition, mitigated=True,
                condition_evidence=condition_evidence,
                identity=identity or (loaded_component if isinstance(loaded_component, str) else None),
                version=loaded_version,
                fix_state="unknown", fix_reason="artifact_unrecorded",
                deployment=None,
            )
        reasons.append("artifact_digest_unresolved")
        return _unit_result(
            evidence, revision, day=day, status="pending", closed=False,
            reasons=reasons,
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=identity or (loaded_component if isinstance(loaded_component, str) else None),
            version=loaded_version,
            fix_state="unknown", fix_reason="artifact_unrecorded",
            deployment=None,
        )

    if artifact is None:
        # 只有补丁计划没有现场部署证据：不能把计划当成现状。
        if evidence.patch_groups:
            reasons.append("deployment_not_observed")
        else:
            reasons.append("artifact_unrecorded")
        if mitigated:
            return _unit_result(
                evidence, revision, day=day, status="mitigated", closed=False,
                reasons=reasons + ["mitigation_verified_within_window"],
                condition_state=condition, mitigated=True,
                condition_evidence=condition_evidence,
                identity=None, version=None,
                fix_state="unknown", fix_reason="artifact_unrecorded",
                deployment=deployment,
            )
        return _unit_result(
            evidence, revision, day=day, status="pending", closed=False,
            reasons=reasons,
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=None, version=None,
            fix_state="unknown", fix_reason="artifact_unrecorded",
            deployment=deployment,
        )

    assert artifact.digest is not None
    relation = identity_relation(artifact.identity, revision.component)
    if relation == "different":
        reasons.append("different_component_identity")
        return _unit_result(
            evidence, revision, day=day, status="not_affected", closed=True,
            reasons=reasons,
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state="not_applicable", fix_reason="different_component_identity",
            deployment=deployment,
        )
    if relation == "unresolved":
        # 同名但来源不明，不能按名称归并成受影响的正式构建。
        return _unit_result(
            evidence, revision, day=day, status="pending", closed=False,
            reasons=reasons + ["identity_unresolved"],
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state="unknown", fix_reason="identity_unresolved",
            deployment=deployment,
        )

    assert version_value is not None
    if not version_in_range(version_value, revision.affected):
        reasons.append("version_outside_affected_range")
        return _unit_result(
            evidence, revision, day=day, status="not_affected", closed=True,
            reasons=reasons,
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state="not_applicable", fix_reason="version_outside_affected_range",
            deployment=deployment,
        )

    fix_state, fix_reason = fix_status(artifact, revision.fix_ref)
    if fix_state == "fixed":
        reasons.append(fix_reason)
        return _unit_result(
            evidence, revision, day=day, status="fixed", closed=True,
            reasons=reasons,
            condition_state=condition, mitigated=mitigated,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state=fix_state, fix_reason=fix_reason,
            deployment=deployment,
        )
    reasons.append(fix_reason)

    if mitigated:
        return _unit_result(
            evidence, revision, day=day, status="mitigated", closed=False,
            reasons=reasons + ["mitigation_verified_within_window"],
            condition_state=condition, mitigated=True,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state=fix_state, fix_reason=fix_reason,
            deployment=deployment,
        )
    if condition == "disabled":
        return _unit_result(
            evidence, revision, day=day, status="not_affected", closed=True,
            reasons=reasons + ["condition_disabled"],
            condition_state=condition, mitigated=False,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state=fix_state, fix_reason=fix_reason,
            deployment=deployment,
        )
    if condition == "enabled":
        status = "pending" if fix_state == "pending" else "affected"
        return _unit_result(
            evidence, revision, day=day, status=status, closed=False,
            reasons=reasons + ["condition_enabled"],
            condition_state=condition, mitigated=False,
            condition_evidence=condition_evidence,
            identity=artifact.identity, version=version_value_text,
            fix_state=fix_state, fix_reason=fix_reason,
            deployment=deployment,
        )

    # 启用条件没有运行证据；即使版本在区间内也不直接判定受影响。
    return _unit_result(
        evidence, revision, day=day, status="pending", closed=False,
        reasons=reasons + ["condition_unverified"],
        condition_state=condition, mitigated=False,
        condition_evidence=condition_evidence,
        identity=artifact.identity, version=version_value_text,
        fix_state=fix_state, fix_reason=fix_reason,
        deployment=deployment,
    )


def _unit_result(
    evidence: UnitEvidence,
    revision: Revision,
    *,
    day: int,
    status: str,
    closed: bool,
    reasons: list[str],
    condition_state: str,
    mitigated: bool,
    condition_evidence: list[str],
    identity: str | None,
    version: Any,
    fix_state: str,
    fix_reason: str,
    deployment: dict[str, Any] | None,
) -> dict[str, Any]:
    evidence_list = list(condition_evidence)
    if deployment is not None and isinstance(deployment.get("id"), str):
        evidence_list.append(deployment["id"])
    for group in (evidence.observations, evidence.receipts, evidence.mitigations):
        evidence_list.extend(
            row.get("id")
            for row in group
            if isinstance(row.get("id"), str) and _visible(row, day)
        )
    evidence_list = sorted(dict.fromkeys(evidence_list))

    action = "none"
    if status == "affected":
        action = "patch"
    elif status == "pending":
        action = "continue_waiting"
    elif status == "mitigated":
        action = "accept_mitigation"
    elif status == "fixed" and closed:
        action = "confirm_patch"
    elif status == "not_affected":
        action = "none"

    return {
        "unit": evidence.unit,
        "site": evidence.site,
        "status": status,
        "closed": closed,
        "reasons": list(dict.fromkeys(reasons)),
        "identity": identity,
        "version": version,
        "condition": {
            "required": revision.condition,
            "state": condition_state,
            "mitigated": mitigated,
            "evidence": condition_evidence,
        },
        "fix": {"state": fix_state, "reason": fix_reason},
        "deployment": (
            {
                "record": deployment.get("id"),
                "digest": deployment.get("digest"),
                "stage": deployment.get("stage"),
                "kind": "receipt" if _is_receipt(deployment) else "observation",
                "day": deployment.get("day"),
            }
            if deployment is not None
            else None
        ),
        "action": action,
        "evidence": evidence_list,
    }


# ---------------------------------------------------------------------------
# 补丁组与回执范围


def assess_patches(
    patches: list[dict[str, Any]],
    unit_results: dict[str, dict[str, Any]],
    by_digest: dict[str, Artifact],
    revision: Revision,
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for patch in patches:
        patch_id = patch.get("id")
        target_digest = patch.get("to")
        target = by_digest.get(target_digest) if isinstance(target_digest, str) else None
        if target is not None and identity_relation(target.identity, revision.component) != "same":
            fix_state, fix_reason = "unknown", "identity_unresolved"
        else:
            fix_state, fix_reason = fix_status(target, revision.fix_ref)
        expected = [unit for unit in patch.get("expected", []) if isinstance(unit, str)]
        checked = [unit for unit in expected if unit in unit_results]
        unchecked = [unit for unit in expected if unit not in unit_results]
        covered = [unit for unit in checked if unit_results[unit].get("closed")]
        uncovered = [unit for unit in checked if unit not in covered]
        statuses = {unit: unit_results[unit].get("status", "unknown") for unit in checked}
        scope_complete = bool(expected) and not uncovered and not unchecked
        if scope_complete:
            decision = "confirm_patch"
        elif uncovered and all(statuses.get(unit) == "mitigated" for unit in uncovered):
            decision = "accept_mitigation"
        else:
            # 还有设备未取得含修复的产物：只能继续等待或另行确认，
            # 目标产物本身未修复时同样不能宣布已可确认。
            decision = "continue_waiting"
        summaries.append(
            {
                "id": patch_id,
                "from": patch.get("from"),
                "to": target_digest,
                "target_record": target.record.get("id") if target else None,
                "target_fix_state": fix_state,
                "target_fix_reason": fix_reason,
                "expected": expected,
                "checked": checked,
                "not_checked": unchecked,
                "covered": covered,
                "uncovered": uncovered,
                "scope_complete": scope_complete,
                "scope_check_incomplete": bool(unchecked),
                "unit_statuses": statuses,
                "decision": decision,
            }
        )
    return summaries


def unit_deployments(
    units: dict[str, UnitEvidence],
    by_digest: dict[str, Artifact],
    order: dict[str, int],
    day: int | None = None,
) -> dict[str, dict[str, Any]]:
    """按设备当前确认到的产物归组，用于核对回执范围。

    回执可以声明覆盖多台设备，但只有该设备自身证据也指向同一摘要时，
    才算已确认部署；仅出现在回执范围里的设备不自动结清。
    """
    coverage: dict[str, dict[str, Any]] = {}
    for evidence in units.values():
        artifact, deployment, _ = choose_deployment(evidence, by_digest, order, day)
        if artifact is not None and artifact.digest is not None:
            coverage.setdefault(artifact.digest, {}).setdefault("confirmed", []).append(evidence.unit)
            continue
        for row in evidence.observations:
            if not _visible(row, day):
                continue
            digest = row.get("digest")
            if isinstance(digest, str) and digest:
                coverage.setdefault(digest, {}).setdefault("observed_only", []).append(evidence.unit)
                break
    return coverage


def _receipt_scope(receipt: dict[str, Any], fallback: str) -> list[str]:
    scope = receipt.get("units")
    if isinstance(scope, list) and all(isinstance(unit, str) and unit for unit in scope):
        return list(dict.fromkeys(scope))
    return [fallback]


def receipt_summaries(
    units: dict[str, UnitEvidence],
    by_digest: dict[str, Artifact],
    revision: Revision,
    order: dict[str, int],
    day: int | None = None,
) -> list[dict[str, Any]]:
    coverage = unit_deployments(units, by_digest, order, day)
    summaries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for evidence in units.values():
        for receipt in evidence.receipts:
            record_id = receipt.get("id")
            if str(record_id) in seen:
                continue
            seen.add(str(record_id))
            digest = receipt.get("digest")
            artifact = by_digest.get(digest) if isinstance(digest, str) else None
            if not _visible(receipt, day):
                fix_state, fix_reason = "unknown", "receipt_after_check_day"
            elif artifact is not None and identity_relation(artifact.identity, revision.component) != "same":
                fix_state, fix_reason = "unknown", "identity_unresolved"
            elif artifact is None:
                fix_state, fix_reason = "pending", "artifact_unrecorded"
            else:
                fix_state, fix_reason = fix_status(artifact, revision.fix_ref)
            covered = _receipt_scope(receipt, evidence.unit)
            if not _visible(receipt, day):
                confirmed: list[str] = []
            else:
                confirmed = sorted(
                    set(coverage.get(digest, {}).get("confirmed", [])) & set(covered)
                )
            missing = sorted(set(covered) - set(confirmed))
            if evidence.unit not in covered:
                fix_state, fix_reason = "unknown", "receipt_scope_excludes_unit"
            summaries.append(
                {
                    "record": record_id,
                    "unit": None if _is_batch_receipt(receipt) else evidence.unit,
                    "batch": _is_batch_receipt(receipt),
                    "day": receipt.get("day"),
                    "visible": _visible(receipt, day),
                    "digest": digest,
                    "stage": receipt.get("stage"),
                    "artifact_record": artifact.record.get("id") if artifact else None,
                    "artifact_identity": artifact.identity if artifact else None,
                    "fix_state": fix_state,
                    "fix_reason": fix_reason,
                    "deployment_stage_accepted": receipt.get("stage") in DEPLOYMENT_STAGES,
                    "covered_units": covered,
                    "confirmed_units": confirmed,
                    "unconfirmed_units": missing,
                    "scope_resolved": bool(covered) and not missing,
                }
            )
    summaries.sort(key=lambda item: str(item["record"]))
    return summaries


def identity_overview(
    artifacts: list[Artifact],
    units: dict[str, UnitEvidence],
    revision: Revision,
    day: int | None = None,
) -> list[dict[str, Any]]:
    """把登记与现场按“身份+来源”分组，明确源码依赖/打包产物/现场加载。

    分组键不使用短名，避免把同名但不同来源的组件并在一起。
    """
    groups: dict[str, dict[str, Any]] = {}

    def entry(identity: str) -> dict[str, Any]:
        return groups.setdefault(
            identity,
            {
                "identity": identity,
                "relation": identity_relation(identity, revision.component),
                "source_dependency_records": [],
                "packaged_records": [],
                "loaded_records": [],
                "digests": [],
            },
        )

    for artifact in artifacts:
        if artifact.identity is None:
            continue
        item = entry(artifact.identity)
        if artifact.kind == "packaged":
            item["packaged_records"].append(artifact.record.get("id"))
            if artifact.digest is not None:
                item["digests"].append(artifact.digest)
        else:
            item["source_dependency_records"].append(artifact.record.get("id"))

    for evidence in units.values():
        for row in evidence.observations:
            if not _visible(row, day):
                continue
            component = row.get("component")
            if isinstance(component, str) and component:
                entry(component)["loaded_records"].append(row.get("id"))
            elif isinstance(row.get("digest"), str):
                # 只有摘要时回到登记里找打包身份，找不到就单列为未知身份。
                digest = row["digest"]
                match = next(
                    (item for item in artifacts if item.digest == digest and item.identity),
                    None,
                )
                entry(match.identity if match else f"digest:{digest}")["loaded_records"].append(
                    row.get("id")
                )

    for item in groups.values():
        item["digests"] = sorted(dict.fromkeys(item["digests"]))
        for key in ("source_dependency_records", "packaged_records", "loaded_records"):
            item[key] = sorted(
                {record for record in item[key] if isinstance(record, str)}
            )
    return [groups[key] for key in sorted(groups)]


def loaded_component_records(
    units: dict[str, UnitEvidence],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for evidence in units.values():
        for row in evidence.observations:
            if row.get("transport") != "loaded_component":
                continue
            rows.append(
                {
                    "record": row.get("id"),
                    "unit": evidence.unit,
                    "component": row.get("component"),
                    "version": row.get("version"),
                    "digest": row.get("digest"),
                    "confirmed_digest": isinstance(row.get("digest"), str)
                    and bool(row.get("digest")),
                }
            )
    rows.sort(key=lambda item: str(item["record"]))
    return rows


# ---------------------------------------------------------------------------
# 汇总


def reconcile(
    sources: dict[str, list[dict[str, Any]]],
    *,
    advisory_id: str | None = None,
    day: int | None = None,
    units_filter: Iterable[str] | None = None,
    patch_id: str | None = None,
    include_history: bool = True,
) -> dict[str, Any]:
    revisions_by_advisory = advisory_revisions(sources)
    if not revisions_by_advisory:
        raise RecordError("没有可用通告")
    if advisory_id is None:
        if len(revisions_by_advisory) != 1:
            raise RecordError("存在多条通告，请用 advisory_id 指定")
        advisory_id = next(iter(revisions_by_advisory))
    if advisory_id not in revisions_by_advisory:
        raise RecordError(f"通告不存在：{advisory_id}")

    revisions = revisions_by_advisory[advisory_id]
    current_day = latest_record_day(sources) if day is None else _day(day, "day")
    revision = effective_revision(revisions, current_day)
    by_digest, all_artifacts = artifact_indexes(sources)
    units, patches = collect_units(sources)
    order = _record_order(sources)

    selected_patch = None
    if patch_id is not None:
        matches = [patch for patch in patches if patch.get("id") == patch_id]
        if len(matches) != 1:
            raise RecordError(f"补丁记录不存在：{patch_id}")
        selected_patch = matches[0]
    if units_filter is not None:
        requested = set(units_filter)
        missing = requested - set(units)
        if missing:
            raise RecordError(f"设备记录不存在：{', '.join(sorted(missing))}")
        units = {unit: evidence for unit, evidence in units.items() if unit in requested}
    elif selected_patch is not None:
        expected = set(selected_patch.get("expected", []))
        units = {unit: evidence for unit, evidence in units.items() if unit in expected}

    unit_results = {
        unit: assess_unit(evidence, revision, current_day, by_digest, order)
        for unit, evidence in sorted(units.items())
    }

    def revision_assessments(index: int, rev: Revision) -> dict[str, Any]:
        # 保留当时判断：一个版本在下一版本生效前仍然有效。基准日不超过
        # 当前核对日，也不使用未来记录。
        next_day = (
            revisions[index + 1].effective_day
            if index + 1 < len(revisions)
            else None
        )
        effective = current_day >= rev.effective_day
        assessment_day = (
            current_day if next_day is None else min(current_day, next_day - 1)
        )
        results = (
            {
                unit: assess_unit(evidence, rev, assessment_day, by_digest, order)
                for unit, evidence in sorted(units.items())
            }
            if effective
            else {}
        )
        counts: dict[str, int] = {}
        for result in results.values():
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        return {
            "revision": rev.revision_id,
            "kind": rev.kind,
            "label": revision_label(rev),
            "effective_day": rev.effective_day,
            "assessed_day": assessment_day,
            "effective": effective,
            "affected": [version_text(rev.affected[0]), version_text(rev.affected[1])],
            "condition": rev.condition,
            "fix_ref": rev.fix_ref,
            "supersedes": rev.supersedes,
            "active": rev.revision_id == revision.revision_id,
            "counts": counts,
            "units": {
                unit: {
                    "status": result["status"],
                    "closed": result["closed"],
                    "reasons": result["reasons"],
                    "evidence": result["evidence"],
                }
                for unit, result in results.items()
            },
        }

    history = (
        [revision_assessments(index, rev) for index, rev in enumerate(revisions)]
        if include_history
        else []
    )
    artifact_output = [build_summary(item, revision, current_day) for item in all_artifacts]
    excluded = [
        {
            "record": item.record.get("id"),
            "kind": item.kind,
            "identity": item.identity,
            "version": item.record.get("version"),
            "relation": identity_relation(item.identity, revision.component),
            "reason": (
                "source_dependency_not_packaged"
                if item.kind != "packaged"
                else "different_component_identity"
            ),
        }
        for item in all_artifacts
        if identity_relation(item.identity, revision.component) != "same"
        or item.kind != "packaged"
    ]

    patch_summaries = assess_patches(patches, unit_results, by_digest, revision)
    if selected_patch is not None:
        patch_summaries = [item for item in patch_summaries if item["id"] == patch_id]

    counts: dict[str, int] = {}
    for result in unit_results.values():
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    closed_units = [unit for unit, result in unit_results.items() if result["closed"]]
    unsettled = [unit for unit, result in unit_results.items() if not result["closed"]]

    return {
        "advisory": {
            "id": advisory_id,
            "component": revision.component,
            "condition": revision.condition,
            "fix_ref": revision.fix_ref,
            "day": current_day,
            "active_revision": revision.revision_id,
            "revisions": [
                {
                    "revision": rev.revision_id,
                    "kind": rev.kind,
                    "effective_day": rev.effective_day,
                    "affected": [version_text(rev.affected[0]), version_text(rev.affected[1])],
                    "supersedes": rev.supersedes,
                }
                for rev in revisions
            ],
            "history": history,
            "history_retained": include_history,
        },
        "builds": artifact_output,
        "identities": identity_overview(all_artifacts, units, revision, current_day),
        "loaded_components": loaded_component_records(units),
        "excluded_identities": excluded,
        "units": unit_results,
        "patches": patch_summaries,
        "receipts": receipt_summaries(units, by_digest, revision, order, current_day),
        "deployment_coverage": unit_deployments(units, by_digest, order, current_day),
        "summary": {
            "units_checked": len(unit_results),
            "counts": counts,
            "closed_units": sorted(closed_units),
            "unsettled_units": sorted(unsettled),
            "fully_closed": bool(unit_results) and not unsettled,
            "scope_corrections_preserved": any(
                rev.kind == "correction" for rev in revisions
            ),
        },
    }


def version_text(value: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in value)


# ---------------------------------------------------------------------------
# 命令行


def _format_text(report: dict[str, Any]) -> str:
    advisory = report["advisory"]
    summary = report["summary"]
    active = next(
        item for item in advisory["revisions"] if item["revision"] == advisory["active_revision"]
    )
    lines = [
        f"通告 {advisory['id']}：{advisory['component']} "
        f"区间 {active['affected'][0]}–{active['affected'][1]} "
        f"条件 {advisory['condition']}（基准日 {advisory['day']}）",
        f"当前版本：{advisory['active_revision']}",
        "",
        "设备：",
    ]
    for unit, result in report["units"].items():
        close = "已结清" if result["closed"] else "未结清"
        lines.append(
            f"  {unit}: {result['status']} / {close} / "
            f"{result['action']} / 证据 {', '.join(result['evidence']) or '无'}"
        )
        if result["reasons"]:
            lines.append(f"    原因：{', '.join(result['reasons'])}")
    lines.append("")
    lines.append(f"汇总：核对 {summary['units_checked']} 台，"
                 f"结清 {len(summary['closed_units'])} 台，"
                 f"未结清 {len(summary['unsettled_units'])} 台")
    if advisory["history"]:
        lines.append("通告版本与当时判断：")
        for item in advisory["history"]:
            state = "已生效" if item["effective"] else "未生效"
            counts = "、".join(f"{name} {number}" for name, number in item["counts"].items())
            lines.append(
                f"  {item['revision']}（{item['label']}，第 {item['effective_day']} 天生效，"
                f"{state}，核对日 {item['assessed_day']}）：{counts or '无记录'}"
            )
    for patch in report["patches"]:
        lines.append(
            f"补丁 {patch['id']}：覆盖 {len(patch['covered'])}/{len(patch['expected'])}"
            f"（{', '.join(patch['expected'])}），未覆盖 {', '.join(patch['uncovered']) or '无'}，"
            f"建议 {patch['decision']}"
        )
    if report["excluded_identities"]:
        lines.append("未按名称归并：")
        for item in report["excluded_identities"]:
            lines.append(f"  {item['record']}（{item['identity']}）：{item['reason']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=Path(__file__).with_name("records"))
    parser.add_argument("--advisory")
    parser.add_argument("--day", type=int)
    parser.add_argument("--unit", action="append", dest="units")
    parser.add_argument("--patch")
    parser.add_argument("--no-history", action="store_true")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)

    try:
        sources = load_sources(args.records)
        report = reconcile(
            sources,
            advisory_id=args.advisory,
            day=args.day,
            units_filter=args.units,
            patch_id=args.patch,
            include_history=not args.no_history,
        )
    except (RecordError, ValueError, OSError) as error:
        parser.error(str(error))
    if args.format == "text":
        print(_format_text(report))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
