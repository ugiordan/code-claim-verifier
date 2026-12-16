"""RBAC claim verifiers.

The incident that motivated this claim type: a reviewer with a live
cluster at hand declared a working RBAC rule dead and "fixed" it to a
group that does not serve the resource, silently removing delegated
admins' access. Rule-local reasoning failed in both directions, because
the judgment needs cross-artifact ground truth - which (group, resource)
pairs the repository actually serves. The claim lets an AI reviewer
assert what it believes is served and get a mechanical verdict with
provenance, instead of pattern-matching on sibling resources.
"""
from __future__ import annotations

from code_claim_verifier.rbac_ground_truth import build_ground_truth
from code_claim_verifier.types import TypedClaim, VerifiedClaim

_METHOD = "rbac_crd_ground_truth"
_STANDARD_SUBRESOURCES = frozenset({"status", "scale", "finalizers"})


def verify_rbac_resource_served(
    claim: TypedClaim, repo_path: str, language: str,
) -> VerifiedClaim:
    """Verify that the repository serves an (api_group, resource) pair.

    Parameters:
        api_group: the RBAC rule's apiGroups value ("" for the core group)
        resource: the RBAC rule's resources value; a subresource suffix
            (``auths/status``) validates against the base plural

    VERIFIED when a CRD manifest or Go API marker in the tree defines
    the pair (evidence cites the defining artifact). REFUTED when the
    group is not served, or is served but without that resource; the
    evidence includes the groups that do serve the resource, which is
    the cross-reference rule-local review cannot do. Unknown groups
    outside the repository's own API surface are UNVERIFIABLE, not
    refuted: a tree is only authoritative for what it defines.
    """
    group = claim.parameters.get("api_group", "")
    resource = claim.parameters.get("resource", "")
    if not isinstance(group, str) or not group.strip():
        return VerifiedClaim(
            claim=claim, verdict="UNVERIFIABLE", method_confidence=0.0,
            evidence="RBAC claim is missing the api_group parameter",
            method=_METHOD,
        )
    if not isinstance(resource, str) or not resource.strip():
        return VerifiedClaim(
            claim=claim, verdict="UNVERIFIABLE", method_confidence=0.0,
            evidence="RBAC claim is missing the resource parameter",
            method=_METHOD,
        )
    group = group.strip()
    resource = resource.strip()

    truth = build_ground_truth(repo_path)
    if not truth.groups:
        return VerifiedClaim(
            claim=claim, verdict="UNVERIFIABLE", method_confidence=0.0,
            evidence=(
                "No CRD manifests or Go API group markers found in the "
                "repository; served-state ground truth is unavailable"
            ),
            method=_METHOD,
        )

    served_by = truth.serves(group, resource)
    if served_by is not None:
        base = resource.split("/", 1)[0]
        note = ""
        sub = resource.split("/", 1)[1] if "/" in resource else ""
        if sub:
            if sub in _STANDARD_SUBRESOURCES:
                note = (
                    f" (the '{sub}' subresource validates against the "
                    f"'{base}' base plural)"
                )
            else:
                note = (
                    f" (the '{sub}' subresource is non-standard; only the "
                    f"'{base}' base plural was verified)"
                )
        return VerifiedClaim(
            claim=claim, verdict="VERIFIED", method_confidence=1.0,
            evidence=(
                f"The repository serves '{resource}' under '{group}', "
                f"defined by {served_by}{note}"
            ),
            method=_METHOD,
        )

    base = resource.split("/", 1)[0]
    if group in truth.groups:
        plurals = ", ".join(truth.plurals_of(group)) or "none"
        homes = truth.groups_serving(base)
        if homes:
            return VerifiedClaim(
                claim=claim, verdict="REFUTED", method_confidence=1.0,
                evidence=(
                    f"The repository serves '{group}' but not '{base}' "
                    f"under it (served plurals: {plurals}). The resource "
                    f"'{base}' is served under: {', '.join(homes)}."
                ),
                method=_METHOD,
            )
        return VerifiedClaim(
            claim=claim, verdict="REFUTED", method_confidence=1.0,
            evidence=(
                f"The repository serves '{group}' but not '{base}' under "
                f"it (served plurals: {plurals}), and no other group in "
                f"the tree serves '{base}'"
            ),
            method=_METHOD,
        )

    homes = truth.groups_serving(base)
    if homes:
        return VerifiedClaim(
            claim=claim, verdict="REFUTED", method_confidence=1.0,
            evidence=(
                f"The repository does not serve the API group '{group}'. "
                f"The resource '{base}' is served under: "
                f"{', '.join(homes)}."
            ),
            method=_METHOD,
        )
    return VerifiedClaim(
        claim=claim, verdict="UNVERIFIABLE", method_confidence=0.0,
        evidence=(
            f"Neither the API group '{group}' nor the resource '{base}' "
            f"appears in the repository's CRD manifests or Go API "
            f"markers. The tree is only authoritative for groups it "
            f"defines; operand-shipped groups outside the tree cannot "
            f"be refuted from here"
        ),
        method=_METHOD,
    )
