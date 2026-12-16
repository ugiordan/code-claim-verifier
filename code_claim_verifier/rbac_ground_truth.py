"""RBAC ground truth: what (API group, resource) pairs a repository serves.

An RBAC rule that names a group (or group, resource pair) the repository
does not serve is dead: it grants nothing, silently, in every released
version. Reviewers keep misjudging this in both directions because the
judgment needs cross-artifact facts - the set of CRDs the repo defines
or vendors - rather than the rule in front of them. This module builds
that ground truth from the repository tree:

- CustomResourceDefinition manifests (apiextensions.k8s.io/v1,
  spec.group + spec.names.plural) anywhere in the tree, including
  vendored/prefetched operand manifests (opt/, bundle dirs): the
  vendored dashboard CRD, not its sibling resources, decides which
  group serves odhdashboardconfigs.
- +groupName markers in Go files, with root kinds
  (+kubebuilder:object:root) and explicit plurals
  (+kubebuilder:resource:plural); lowercase pluralization fallback.

The ground truth is a fact about the repository, so evidence cites the
defining artifact. Unknown means unknown: a group or resource absent
from the tree is only a refutation when the tree is its authoritative
source (the repo's own domain); operand-shipped groups outside the tree
must not be reported as absent by this module's callers.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

try:  # optional dependency, mirrors the treesitter backend pattern
    import yaml
except ImportError:  # pragma: no cover - environment without PyYAML
    yaml = None

_GROUP_MARKER = re.compile(r"//\s*\+groupName=([^\s]+)")
_PLURAL_MARKER = re.compile(r"//\s*\+kubebuilder:resource:plural=([\w-]+)")
_ROOT_KIND = re.compile(r"^\s*type\s+(\w+)\s+struct")

_SKIP_DIRS = frozenset({
    ".git", "__pycache__", "node_modules", ".venv", "venv",
})


@dataclass
class GroundTruth:
    """Served (group -> plurals) with provenance for evidence strings."""

    groups: dict[str, set[str]] = field(default_factory=dict)
    # (group, plural) -> human-readable provenance, e.g.
    # "opt/manifests/dashboard/common/crd/....crd.yaml" or
    # "api/services/v1alpha1/groupversion_info.go (+groupName)".
    provenance: dict[tuple[str, str], str] = field(default_factory=dict)

    def serves(self, group: str, resource: str) -> str | None:
        """Provenance string when (group, resource) is served, else None.

        Subresources (``auths/status``) validate against the base
        plural: standard subresources are served whenever the base is.
        """
        base = resource.split("/", 1)[0]
        if base in self.groups.get(group, ()):  # .get default: () not in set
            return self.provenance.get((group, base))
        return None

    def groups_serving(self, resource: str) -> list[str]:
        """Groups that serve the base resource, sorted for stable output."""
        base = resource.split("/", 1)[0]
        return sorted(g for g, plurals in self.groups.items() if base in plurals)

    def plurals_of(self, group: str) -> list[str]:
        return sorted(self.groups.get(group, ()))


def _pluralize(kind: str) -> str:
    """Lowercased k8s-style plural (controller-gen's default namer)."""
    s = kind.lower()
    if s.endswith("s"):
        return s
    if len(s) >= 2 and s.endswith("y") and s[-2] not in "aeiou":
        return s[:-1] + "ies"
    return s + "s"


def _walk(root: str, suffixes: frozenset[str]):
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in suffixes:
                yield os.path.join(dirpath, name)


def _collect_crds(root: str, truth: GroundTruth) -> None:
    if yaml is None:
        return
    for path in _walk(root, {".yaml", ".yml"}):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                docs = yaml.safe_load_all(fh)
                for doc in docs:
                    if not isinstance(doc, dict):
                        continue
                    if str(doc.get("kind") or "") != "CustomResourceDefinition":
                        continue
                    spec = doc.get("spec")
                    names = spec.get("names") if isinstance(spec, dict) else None
                    group = spec.get("group") if isinstance(spec, dict) else None
                    plural = names.get("plural") if isinstance(names, dict) else None
                    if not group or not plural:
                        continue
                    group, plural = str(group), str(plural)
                    truth.groups.setdefault(group, set()).add(plural)
                    rel = os.path.relpath(path, root)
                    truth.provenance[(group, plural)] = rel
        except (OSError, yaml.YAMLError):
            continue


def _collect_go_markers(root: str, truth: GroundTruth) -> None:
    groups_by_dir: dict[str, set[str]] = {}
    kinds_by_dir: dict[str, dict[str, str | None]] = {}
    for path in _walk(root, {".go"}):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        rel_dir = os.path.relpath(os.path.dirname(path), root)
        markers = _GROUP_MARKER.findall("\n".join(lines))
        if markers:
            groups_by_dir.setdefault(rel_dir, set()).update(markers)
        for i, line in enumerate(lines):
            if "+kubebuilder:object:root" not in line:
                continue
            plural = None
            for j in range(i, min(i + 20, len(lines))):
                pm = _PLURAL_MARKER.search(lines[j])
                if pm:
                    plural = pm.group(1)
                km = _ROOT_KIND.match(lines[j])
                if km:
                    kinds_by_dir.setdefault(rel_dir, {})[km.group(1)] = plural
                    break
    for rel_dir, groups in groups_by_dir.items():
        for group in groups:
            for kind, plural in kinds_by_dir.get(rel_dir, {}).items():
                p = plural or _pluralize(kind)
                truth.groups.setdefault(group, set()).add(p)
                truth.provenance[(group, p)] = (
                    os.path.join(rel_dir, "(+groupName marker)")
                )


def build_ground_truth(repo_path: str) -> GroundTruth:
    """Scan the repository tree for served (group, plural) pairs."""
    truth = GroundTruth()
    _collect_crds(repo_path, truth)
    _collect_go_markers(repo_path, truth)
    return truth
