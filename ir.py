# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Intermediate Representation (Week 8)

This module defines the internal data structures used to represent the
compiled RBAC policy after the AST has been validated.  The IR makes it
straightforward to perform subsequent analyses such as privilege escalation
checks, graph algorithms, and eventual code generation.

Design goals:

* **Role-permission graph** – maps each role to the set of permissions it
  grants, taking inheritance into account.
* **Role inheritance graph** – captures parent/child relationships between
  roles; currently the DSL allows a single parent per role.
* **User-role mapping** – provides a quick way to compute a user's effective
  permissions.

The IR is built from the AST produced by the parser; a simple builder
function converts a `ProgramNode` into an `IntermediateRepresentation`.

Example usage::

    from ir import build_ir
    ir = build_ir(ast)
    print(ir.role_permissions)        # direct assignments
    print(ir.effective_permissions)   # including inherited perms
    print(ir.user_permissions('alice'))

The IR also includes helper routines that will be useful for escalation
analysis in later weeks.
"""

from __future__ import annotations
from typing import Dict, Set, Optional

from models import ProgramNode, RoleNode, UserNode


class IntermediateRepresentation:
    """Container for the policy's internal graphs.

    Attributes:
        role_permissions (Dict[str, Set[str]]): direct permissions assigned to
            each role.
        inherits (Dict[str, Optional[str]]): parent role (if any) for every
            role in the policy; ``None`` means the role has no parent.
        children (Dict[str, Set[str]]): reverse mapping from a role to its
            immediate subroles; useful when traversing the inheritance
            hierarchy downward.
        effective_permissions (Dict[str, Set[str]]): computed privilege set for
            each role, including permissions inherited through the parent
            chain.  This is the "role-permission graph" referred to in the
            Week‑8 specification.
    """

    def __init__(self, program: ProgramNode):
        self.role_permissions: Dict[str, Set[str]] = {}
        self.inherits: Dict[str, Optional[str]] = {}
        self.children: Dict[str, Set[str]] = {}
        self.effective_permissions: Dict[str, Set[str]] = {}

        self._build_from_program(program)
        self._compute_effective_permissions()
        self._build_children_map()

    # ------------------------------------------------------------------
    # builder helpers
    # ------------------------------------------------------------------
    def _build_from_program(self, program: ProgramNode) -> None:
        for role in program.roles:
            self.role_permissions[role.name] = set(role.permissions)
            self.inherits[role.name] = role.inherits

    def _build_children_map(self) -> None:
        for role, parent in self.inherits.items():
            if parent:
                self.children.setdefault(parent, set()).add(role)

    def _collect_permissions(self, role: str, visited: Set[str]) -> Set[str]:
        """Recursively gather permissions for ``role`` following inheritance.

        ``visited`` prevents infinite loops if the AST contained a cycle (it
        should have been caught during semantic analysis).
        """
        if role in visited:
            return set()
        visited.add(role)

        perms = set(self.role_permissions.get(role, set()))
        parent = self.inherits.get(role)
        if parent:
            perms |= self._collect_permissions(parent, visited)
        return perms

    def _compute_effective_permissions(self) -> None:
        for role in self.role_permissions:
            self.effective_permissions[role] = self._collect_permissions(role, set())

    # ------------------------------------------------------------------
    # convenience accessors
    # ------------------------------------------------------------------
    def user_permissions(self, user_name: str, program: ProgramNode) -> Set[str]:
        """Return the effective permission set for a given user.

        This method iterates over the roles assigned to ``user_name`` in the
        supplied AST program and merges the precomputed role permission sets.
        """
        perms: Set[str] = set()
        user = program.get_user(user_name)
        if not user:
            return perms
        for r in user.roles:
            perms |= self.effective_permissions.get(r, set())
        return perms

    # ------------------------------------------------------------------
    # analysis helpers
    # ------------------------------------------------------------------
    def escalation_pairs(self) -> Set[tuple]:
        """Return a set of (parent, child) role pairs where the child
        grants strictly more permissions than the parent.

        This helper provides a starting point for privilege escalation
        detection.  Any edge returned here indicates that obtaining the
        ``child`` role would increase a principal's privilege set beyond what
        the ``parent`` role alone provides.
        """
        pairs: Set[tuple] = set()
        for child, parent in self.inherits.items():
            if parent is None:
                continue
            child_perms = self.effective_permissions.get(child, set())
            parent_perms = self.effective_permissions.get(parent, set())
            if child_perms > parent_perms:
                pairs.add((parent, child))
        return pairs

    def __repr__(self) -> str:
        return (
            f"IR(roles={len(self.role_permissions)}, "
            f"inheritance_edges={len([p for p in self.inherits.values() if p])})"
        )


# ---------------------------------------------------------------------------
# public builder
# ---------------------------------------------------------------------------

def build_ir(program: ProgramNode) -> IntermediateRepresentation:
    """Construct an :class:`IntermediateRepresentation` from an AST.

    Args:
        program: AST returned by the parser

    Returns:
        A fully-populated IR object ready for further analysis.
    """
    return IntermediateRepresentation(program)
