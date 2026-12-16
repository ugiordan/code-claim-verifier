"""RBAC claim verification against repository CRD ground truth.

The paired criterion pinned here comes from a real incident: a reviewer
with a live cluster at hand declared the opendatahub.io/odhdashboardconfigs
rule dead and "fixed" it to dashboard.opendatahub.io, silently removing
delegated admins' access. Three sources (live cluster, the dashboard's
vendored CRD manifest, the operator's kubebuilder marker) prove
OdhDashboardConfig is served under the bare opendatahub.io group, while
only odhapplications/odhdocuments live under dashboard.opendatahub.io.
Rule-local shape reasoning failed in both directions, so the verifier
answers served-state questions with provenance, never inference from
sibling resources.

The fixture mirrors the incident's repo layout: vendored CRD manifests
under opt/manifests (the authoritative source), a groupversion_info.go
marker for the operator's own API group, and a runtime role template.
"""
import pytest

from code_claim_verifier.rbac_ground_truth import build_ground_truth
from code_claim_verifier.types import TypedClaim
from code_claim_verifier.verifiers.rbac_claims import verify_rbac_resource_served

CRD = """\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: {name}
spec:
  group: {group}
  names:
    kind: {kind}
    plural: {plural}
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    subresources:
      status: {{}}
"""

GROUPVERSION_GO = """\
// +groupName=services.platform.opendatahub.io

// Package v1alpha1 holds the Auth service API types.
package v1alpha1

// +kubebuilder:object:root
// +kubebuilder:resource:plural=auths
// Auth is the Auth custom resource.
type Auth struct {{
\tSpec interface{{}}
\tStatus interface{{}}
}}
"""


@pytest.fixture
def repo(tmp_path):
    crd_dir = tmp_path / "opt/manifests/dashboard/common/crd"
    crd_dir.mkdir(parents=True)
    (crd_dir / "odhdashboardconfigs.opendatahub.io.crd.yaml").write_text(
        CRD.format(
            name="odhdashboardconfigs.opendatahub.io", group="opendatahub.io",
            kind="OdhDashboardConfig", plural="odhdashboardconfigs",
        ))
    (crd_dir / "odhapplications.dashboard.opendatahub.io.crd.yaml").write_text(
        CRD.format(
            name="odhapplications.dashboard.opendatahub.io",
            group="dashboard.opendatahub.io",
            kind="OdhApplication", plural="odhapplications",
        ))
    api_dir = tmp_path / "api/services/v1alpha1"
    api_dir.mkdir(parents=True)
    (api_dir / "groupversion_info.go").write_text(GROUPVERSION_GO)
    return tmp_path


def claim(group, resource):
    return TypedClaim(
        claim_type="RBAC_RESOURCE_SERVED",
        parameters={"api_group": group, "resource": resource},
        source_sentence=f"{group}/{resource} is served by this repository",
    )


def test_served_pair_from_vendored_crd_is_verified(repo):
    """The accept side of the incident: this pair must NOT be refuted."""
    result = verify_rbac_resource_served(
        claim("opendatahub.io", "odhdashboardconfigs"), str(repo), "go")
    assert result.verdict == "VERIFIED"
    assert "odhdashboardconfigs.opendatahub.io.crd.yaml" in result.evidence


def test_wrong_group_pair_is_refuted_with_serving_group(repo):
    """The reject side: the group exists but serves other resources."""
    result = verify_rbac_resource_served(
        claim("dashboard.opendatahub.io", "odhdashboardconfigs"), str(repo), "go")
    assert result.verdict == "REFUTED"
    assert "opendatahub.io" in result.evidence


def test_dead_group_is_refuted_with_closest_group(repo):
    """The original bug: services.opendatahub.io never existed."""
    result = verify_rbac_resource_served(
        claim("services.opendatahub.io", "auths/status"), str(repo), "go")
    assert result.verdict == "REFUTED"
    assert "services.platform.opendatahub.io" in result.evidence


def test_subresource_validates_against_base_plural(repo):
    result = verify_rbac_resource_served(
        claim("services.platform.opendatahub.io", "auths/status"), str(repo), "go")
    assert result.verdict == "VERIFIED"
    assert "auths" in result.evidence
    assert "subresource" in result.evidence


def test_go_marker_group_serves_pluralized_kind(repo):
    result = verify_rbac_resource_served(
        claim("services.platform.opendatahub.io", "auths"), str(repo), "go")
    assert result.verdict == "VERIFIED"
    assert "+groupName marker" in result.evidence


def test_sibling_resource_under_its_real_group_is_verified(repo):
    result = verify_rbac_resource_served(
        claim("dashboard.opendatahub.io", "odhapplications"), str(repo), "go")
    assert result.verdict == "VERIFIED"


def test_unknown_group_and_resource_is_unverifiable_not_refuted(repo):
    """A tree is only authoritative for what it defines: operand groups
    outside the tree cannot be refuted from here."""
    result = verify_rbac_resource_served(
        claim("maas.opendatahub.io", "widgets"), str(repo), "go")
    assert result.verdict == "UNVERIFIABLE"
    assert "authoritative" in result.evidence


def test_missing_parameters_are_unverifiable(repo):
    for params in ({}, {"api_group": "opendatahub.io"}, {"resource": "auths"}):
        c = TypedClaim(
            claim_type="RBAC_RESOURCE_SERVED", parameters=params,
            source_sentence="incomplete",
        )
        result = verify_rbac_resource_served(c, str(repo), "go")
        assert result.verdict == "UNVERIFIABLE"


def test_repo_without_ground_truth_is_unverifiable(tmp_path):
    result = verify_rbac_resource_served(
        claim("opendatahub.io", "odhdashboardconfigs"), str(tmp_path), "go")
    assert result.verdict == "UNVERIFIABLE"
    assert "ground truth is unavailable" in result.evidence


def test_ground_truth_builder_reads_multi_doc_yaml(repo):
    multi = repo / "bundle.yaml"
    multi.write_text(CRD.format(
        name="kueues.components.platform.opendatahub.io",
        group="components.platform.opendatahub.io",
        kind="Kueue", plural="kueues",
    ) + "---\n" + CRD.format(
        name="rayjobs.ray.io", group="ray.io", kind="RayJob", plural="rayjobs",
    ))
    truth = build_ground_truth(str(repo))
    assert "kueues" in truth.groups["components.platform.opendatahub.io"]
    assert "rayjobs" in truth.groups["ray.io"]
