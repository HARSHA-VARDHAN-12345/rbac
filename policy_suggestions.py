# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Intelligent Policy Suggestions Module

This module provides AI-powered recommendations for policy improvements
using rule-based analysis of the compiled policy structure.

Features:
- Role permission analysis
- Inheritance hierarchy optimization
- Separation of duty recommendations
- Security best practices
- Policy complexity metrics
"""

from typing import List, Dict, Any, Set
from ir import IntermediateRepresentation

# ============================================================================
# SUGGESTION TYPES
# ============================================================================

class PolicySuggestion:
    """
    Represents a single policy improvement suggestion.
    """

    def __init__(self, suggestion_type: str, severity: str, title: str,
                 description: str, recommendation: str, evidence: Dict[str, Any] = None):
        """
        Initialize a policy suggestion.

        Args:
            suggestion_type: Category of suggestion (e.g., 'role_splitting', 'sod_missing')
            severity: 'LOW', 'MEDIUM', 'HIGH'
            title: Short title for the suggestion
            description: Detailed explanation
            recommendation: Actionable advice
            evidence: Supporting data for the suggestion
        """
        self.suggestion_type = suggestion_type
        self.severity = severity
        self.title = title
        self.description = description
        self.recommendation = recommendation
        self.evidence = evidence or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert suggestion to dictionary format."""
        return {
            'type': self.suggestion_type,
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'recommendation': self.recommendation,
            'evidence': self.evidence
        }

    def __str__(self) -> str:
        """String representation for display."""
        severity_icon = {'HIGH': '[HIGH]', 'MEDIUM': '[MED]', 'LOW': '[LOW]'}.get(self.severity, '[INFO]')
        return f"{severity_icon} {self.title}\n   {self.description}\n   -> {self.recommendation}"

# ============================================================================
# INTELLIGENT SUGGESTIONS ENGINE
# ============================================================================

class PolicySuggestionsEngine:
    """
    Engine for generating intelligent policy improvement suggestions.
    """

    def __init__(self, ir: IntermediateRepresentation):
        """
        Initialize the suggestions engine.

        Args:
            ir: Compiled intermediate representation of the policy
        """
        self.ir = ir
        self.suggestions: List[PolicySuggestion] = []

    def analyze_policy(self) -> List[PolicySuggestion]:
        """
        Run all suggestion analyses and return recommendations.

        Returns:
            List of policy improvement suggestions
        """
        self.suggestions = []

        # Run all analysis methods
        self._analyze_role_permissions()
        self._analyze_inheritance_hierarchy()
        self._analyze_separation_of_duty()
        self._analyze_security_best_practices()
        self._analyze_policy_complexity()

        return self.suggestions

    def _analyze_role_permissions(self) -> None:
        """Analyze role permission distributions for optimization opportunities."""

        # Rule 1: Roles with too many permissions (>8) should be split
        MAX_PERMISSIONS = 8
        for role, permissions in self.ir.role_permissions.items():
            if len(permissions) > MAX_PERMISSIONS:
                self.suggestions.append(PolicySuggestion(
                    suggestion_type='role_splitting',
                    severity='MEDIUM',
                    title=f"Role '{role}' has too many permissions",
                    description=f"Role '{role}' has {len(permissions)} permissions, which exceeds the recommended limit of {MAX_PERMISSIONS}.",
                    recommendation=f"Consider splitting '{role}' into smaller, more focused roles with fewer permissions each.",
                    evidence={
                        'role': role,
                        'permission_count': len(permissions),
                        'permissions': list(permissions),
                        'recommended_max': MAX_PERMISSIONS
                    }
                ))

        # Rule 2: Roles with very few permissions (<2) might be consolidated
        MIN_PERMISSIONS = 2
        small_roles = []
        for role, permissions in self.ir.role_permissions.items():
            if len(permissions) < MIN_PERMISSIONS and role not in self.ir.inherits:
                small_roles.append((role, permissions))

        if len(small_roles) > 1:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='role_consolidation',
                severity='LOW',
                title=f"Multiple roles with few permissions found",
                description=f"Found {len(small_roles)} roles with fewer than {MIN_PERMISSIONS} permissions each.",
                recommendation="Consider consolidating these small roles or adding more specific permissions to them.",
                evidence={
                    'small_roles': [{'role': r, 'permissions': list(p)} for r, p in small_roles],
                    'min_recommended': MIN_PERMISSIONS
                }
            ))

        # Rule 3: Roles with identical permissions
        permission_groups = {}
        for role, permissions in self.ir.role_permissions.items():
            perm_tuple = tuple(sorted(permissions))
            if perm_tuple not in permission_groups:
                permission_groups[perm_tuple] = []
            permission_groups[perm_tuple].append(role)

        duplicate_groups = [roles for roles in permission_groups.values() if len(roles) > 1]
        for roles in duplicate_groups:
            if len(roles) > 1:
                self.suggestions.append(PolicySuggestion(
                    suggestion_type='duplicate_roles',
                    severity='MEDIUM',
                    title=f"Roles with identical permissions: {', '.join(roles)}",
                    description=f"Roles {roles} have exactly the same permissions: {list(permission_groups[tuple(sorted(self.ir.role_permissions[roles[0]]))])}",
                    recommendation="Consider consolidating these roles or ensuring they serve different purposes.",
                    evidence={
                        'duplicate_roles': roles,
                        'shared_permissions': list(permission_groups[tuple(sorted(self.ir.role_permissions[roles[0]]))])
                    }
                ))

    def _analyze_inheritance_hierarchy(self) -> None:
        """Analyze inheritance relationships for potential issues."""

        # Rule 1: Deep inheritance chains (>3 levels)
        MAX_DEPTH = 3

        def calculate_depth(role: str, visited: Set[str] = None) -> int:
            """Calculate inheritance depth for a role."""
            if visited is None:
                visited = set()
            if role in visited:
                return 0  # Cycle detected, but we'll handle elsewhere
            visited.add(role)

            parent = self.ir.inherits.get(role)
            if not parent:
                return 0
            return 1 + calculate_depth(parent, visited.copy())

        deep_roles = []
        for role in self.ir.role_permissions:
            depth = calculate_depth(role)
            if depth > MAX_DEPTH:
                deep_roles.append((role, depth))

        for role, depth in deep_roles:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='deep_inheritance',
                severity='MEDIUM',
                title=f"Deep inheritance chain for role '{role}'",
                description=f"Role '{role}' has an inheritance depth of {depth} levels, exceeding the recommended maximum of {MAX_DEPTH}.",
                recommendation="Consider flattening the inheritance hierarchy or introducing intermediate roles.",
                evidence={
                    'role': role,
                    'inheritance_depth': depth,
                    'max_recommended': MAX_DEPTH
                }
            ))

        # Rule 2: Roles that inherit but add no new permissions
        redundant_inheritance = []
        for role, parent in self.ir.inherits.items():
            if parent and self.ir.role_permissions.get(role) == self.ir.effective_permissions.get(parent):
                redundant_inheritance.append((role, parent))

        for role, parent in redundant_inheritance:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='redundant_inheritance',
                severity='LOW',
                title=f"Redundant inheritance: '{role}' inherits from '{parent}'",
                description=f"Role '{role}' inherits from '{parent}' but adds no new permissions.",
                recommendation=f"Either add specific permissions to '{role}' or remove the inheritance relationship.",
                evidence={
                    'child_role': role,
                    'parent_role': parent,
                    'child_permissions': list(self.ir.role_permissions.get(role, set())),
                    'parent_permissions': list(self.ir.effective_permissions.get(parent, set()))
                }
            ))

    def _analyze_separation_of_duty(self) -> None:
        """Analyze separation of duty constraints."""

        # Rule 1: High-privilege roles without conflicts
        high_privilege_roles = []
        for role, permissions in self.ir.role_permissions.items():
            # Consider roles with permissions containing keywords like 'admin', 'delete', 'manage'
            high_priv_keywords = ['admin', 'delete', 'manage', 'root', 'super', 'system']
            if any(keyword in perm.lower() for perm in permissions for keyword in high_priv_keywords):
                high_privilege_roles.append(role)

        # Check if high-privilege roles have conflicts defined
        conflicts = set()
        if hasattr(self.ir, 'conflicts'):
            for conflict in getattr(self.ir, 'conflicts', []):
                conflicts.add((conflict.role_a, conflict.role_b))
                conflicts.add((conflict.role_b, conflict.role_a))

        unprotected_high_priv = []
        for role in high_privilege_roles:
            has_conflict = any(role in conflict_pair for conflict_pair in conflicts)
            if not has_conflict:
                unprotected_high_priv.append(role)

        if unprotected_high_priv:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='missing_sod',
                severity='HIGH',
                title=f"High-privilege roles without separation of duty",
                description=f"Roles {unprotected_high_priv} have elevated permissions but no conflict rules to prevent accumulation.",
                recommendation="Add separation of duty rules between these high-privilege roles to prevent privilege escalation.",
                evidence={
                    'unprotected_roles': unprotected_high_priv,
                    'high_privilege_indicators': ['admin', 'delete', 'manage', 'root', 'super', 'system']
                }
            ))

        # Rule 2: Roles that commonly conflict but aren't defined
        # This is a heuristic based on naming patterns
        potential_conflicts = []
        role_names = list(self.ir.role_permissions.keys())

        # Look for admin/auditor, finance/accounting, etc.
        conflict_patterns = [
            (['admin', 'administrator'], ['audit', 'auditor']),
            (['finance', 'financial'], ['accounting', 'accountant']),
            (['developer', 'dev'], ['security', 'sec']),
        ]

        for pattern_group in conflict_patterns:
            matching_roles = {tuple(pattern): [] for pattern in pattern_group}

            for pattern, roles_list in matching_roles.items():
                for role in role_names:
                    if any(keyword in role.lower() for keyword in pattern):
                        roles_list.append(role)

            # Check if we have roles from different pattern groups
            all_roles = []
            for roles_list in matching_roles.values():
                all_roles.extend(roles_list)

            if len(set(all_roles)) >= 2:  # At least 2 different roles
                # Check if any conflicts are defined between them
                has_existing_conflict = False
                for r1 in all_roles:
                    for r2 in all_roles:
                        if r1 != r2 and ((r1, r2) in conflicts or (r2, r1) in conflicts):
                            has_existing_conflict = True
                            break
                    if has_existing_conflict:
                        break

                if not has_existing_conflict:
                    potential_conflicts.append({
                        'pattern': pattern_group,
                        'roles': all_roles
                    })

        for conflict_suggestion in potential_conflicts:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='potential_sod',
                severity='MEDIUM',
                title=f"Potential separation of duty opportunity",
                description=f"Roles {conflict_suggestion['roles']} follow naming patterns that typically require separation of duty.",
                recommendation=f"Consider adding conflict rules between these roles: {', '.join(conflict_suggestion['roles'])}",
                evidence={
                    'pattern': conflict_suggestion['pattern'],
                    'suggested_roles': conflict_suggestion['roles']
                }
            ))

    def _analyze_security_best_practices(self) -> None:
        """Analyze adherence to security best practices."""

        # Rule 1: Admin roles should have audit permissions
        admin_roles = []
        audit_permissions = ['audit', 'log', 'monitor', 'review']

        for role, permissions in self.ir.role_permissions.items():
            if any(keyword in role.lower() for keyword in ['admin', 'administrator', 'super', 'root', 'system']):
                admin_roles.append(role)

        for role in admin_roles:
            has_audit = any(any(audit_keyword in perm.lower() for audit_keyword in audit_permissions)
                           for perm in self.ir.effective_permissions.get(role, set()))
            if not has_audit:
                self.suggestions.append(PolicySuggestion(
                    suggestion_type='missing_audit',
                    severity='MEDIUM',
                    title=f"Admin role '{role}' lacks audit permissions",
                    description=f"Administrative role '{role}' should have audit/logging permissions for accountability.",
                    recommendation=f"Add audit-related permissions to '{role}' such as 'view_logs', 'audit_access', or 'monitor_system'.",
                    evidence={
                        'role': role,
                        'current_permissions': list(self.ir.effective_permissions.get(role, set())),
                        'recommended_audit_perms': audit_permissions
                    }
                ))

        # Rule 2: Roles with 'write' should have corresponding 'read'
        write_perms = ['write', 'update', 'modify', 'edit', 'create']
        read_perms = ['read', 'view', 'access', 'get']

        for role, permissions in self.ir.role_permissions.items():
            has_write = any(any(write_keyword in perm.lower() for write_keyword in write_perms)
                          for perm in permissions)
            has_read = any(any(read_keyword in perm.lower() for read_keyword in read_perms)
                         for perm in permissions)

            if has_write and not has_read:
                self.suggestions.append(PolicySuggestion(
                    suggestion_type='missing_read',
                    severity='LOW',
                    title=f"Role '{role}' can write but not read",
                    description=f"Role '{role}' has write permissions but no corresponding read permissions.",
                    recommendation=f"Consider adding read permissions to '{role}' to allow verification of written data.",
                    evidence={
                        'role': role,
                        'permissions': list(permissions),
                        'write_indicators': write_perms,
                        'read_indicators': read_perms
                    }
                ))

    def _analyze_policy_complexity(self) -> None:
        """Analyze overall policy complexity and maintainability."""

        # Rule 1: Policy size warnings
        total_roles = len(self.ir.role_permissions)
        total_permissions = sum(len(perms) for perms in self.ir.role_permissions.values())

        if total_roles > 20:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='large_policy',
                severity='LOW',
                title=f"Large policy with {total_roles} roles",
                description=f"Your policy has {total_roles} roles, which may become difficult to manage.",
                recommendation="Consider organizing roles into logical groups or using role templates.",
                evidence={
                    'total_roles': total_roles,
                    'total_permissions': total_permissions,
                    'avg_permissions_per_role': total_permissions / total_roles if total_roles > 0 else 0
                }
            ))

        # Rule 2: Permission naming consistency
        all_permissions = set()
        for permissions in self.ir.role_permissions.values():
            all_permissions.update(permissions)

        # Check for inconsistent naming patterns
        naming_issues = []

        # Look for similar permissions with different naming
        perm_lower = {perm.lower(): perm for perm in all_permissions}
        duplicates = set()
        for lower_perm, original in perm_lower.items():
            similar = [p for p in all_permissions if p.lower() == lower_perm and p != original]
            if similar:
                duplicates.add((original, similar[0]))

        if duplicates:
            self.suggestions.append(PolicySuggestion(
                suggestion_type='naming_consistency',
                severity='LOW',
                title="Inconsistent permission naming detected",
                description=f"Found permissions with similar names but different casing: {list(duplicates)}",
                recommendation="Standardize permission naming conventions for better maintainability.",
                evidence={
                    'inconsistent_permissions': list(duplicates)
                }
            ))

# ============================================================================
# PUBLIC API
# ============================================================================

def generate_policy_suggestions(ir: IntermediateRepresentation) -> List[PolicySuggestion]:
    """
    Generate intelligent policy improvement suggestions.

    Args:
        ir: Compiled intermediate representation

    Returns:
        List of policy suggestions
    """
    engine = PolicySuggestionsEngine(ir)
    return engine.analyze_policy()

def format_suggestions(suggestions: List[PolicySuggestion]) -> str:
    """
    Format suggestions for display.

    Args:
        suggestions: List of suggestions to format

    Returns:
        Formatted string for display
    """
    if not suggestions:
        return "✓ No suggestions - your policy follows best practices!"

    output = [f"\nAI Policy Suggestions ({len(suggestions)} found):"]
    output.append("=" * 50)

    # Group by severity
    by_severity = {'HIGH': [], 'MEDIUM': [], 'LOW': []}
    for suggestion in suggestions:
        by_severity[suggestion.severity].append(suggestion)

    for severity in ['HIGH', 'MEDIUM', 'LOW']:
        if by_severity[severity]:
            output.append(f"\n{severity} PRIORITY ({len(by_severity[severity])} suggestions):")
            for suggestion in by_severity[severity]:
                output.append(f"\n{suggestion}")

    return "\n".join(output)