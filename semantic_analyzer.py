# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Semantic Analyzer Module (Week 7)

This module implements semantic analysis for RBAC policies.

The semantic analyzer performs static analysis on the Abstract Syntax Tree
(AST) to detect logical errors and policy violations that the lexer and
parser cannot catch. It builds symbol tables and validates:

1. Undefined Roles: Detect roles referenced but not defined
2. Duplicate Permissions: Detect duplicate permissions within a role
3. Redundant Permissions: Detect permissions inherited from parent roles
4. Circular Inheritance: Detect circular role inheritance chains
5. Conflicting Assignments: Detect users assigned conflicting roles


"""

from typing import List, Dict, Set, Optional, Tuple
from models import ProgramNode, RoleNode, UserNode, ConflictNode

# ============================================================================
# SEMANTIC ERROR CLASSES
# ============================================================================

class SemanticError:
    """
    Represents a semantic error found during analysis.
    
    Attributes:
        error_type (str): Category of error (e.g., 'UNDEFINED_ROLE')
        message (str): Detailed error message
        line (int): Source line where error occurs
        severity (str): 'ERROR' or 'WARNING'
    """
    
    def __init__(self, error_type: str, message: str, line: int, 
                 severity: str = 'ERROR'):
        self.error_type = error_type
        self.message = message
        self.line = line
        self.severity = severity
    
    def __repr__(self) -> str:
        return (f"SemanticError({self.severity} at line {self.line}: "
                f"{self.error_type} - {self.message})")


# ============================================================================
# SEMANTIC ANALYZER CLASS
# ============================================================================

class SemanticAnalyzer:
    """
    Performs semantic analysis on an RBAC policy AST.
    
    The analyzer builds symbol tables and performs various checks to
    ensure policy correctness and consistency.
    
    Attributes:
        ast (ProgramNode): The Abstract Syntax Tree to analyze
        errors (List[SemanticError]): Errors found during analysis
        warnings (List[SemanticError]): Warnings found during analysis
        role_table (Dict[str, RoleNode]): Symbol table for roles
        user_table (Dict[str, UserNode]): Symbol table for users
    
    Example:
        >>> analyzer = SemanticAnalyzer(ast)
        >>> analysis = analyzer.analyze()
        >>> print(f"Found {len(analysis['errors'])} errors")
    """
    
    def __init__(self, ast: ProgramNode):
        """
        Initialize the semantic analyzer.
        
        Args:
            ast: The Abstract Syntax Tree to analyze
        """
        self.ast = ast
        self.errors: List[SemanticError] = []
        self.warnings: List[SemanticError] = []
        self.role_table: Dict[str, RoleNode] = {}
        self.user_table: Dict[str, UserNode] = {}
    
    def analyze(self) -> Dict:
        """
        Run all semantic checks on the AST.
        
        Returns:
            Dictionary with analysis results containing:
            - 'errors': List of errors found
            - 'warnings': List of warnings found
            - 'role_table': Symbol table for roles
            - 'user_table': Symbol table for users
            - 'status': 'VALID' or 'INVALID'
        
        Raises:
            None (errors collected in self.errors)
        """
        # Build symbol tables
        self._build_role_table()
        self._build_user_table()
        
        # Run semantic checks
        self._check_undefined_roles()
        self._check_duplicate_permissions()
        self._check_redundant_permissions()
        self._check_circular_inheritance()
        self._check_conflicting_assignments()
        
        # Determine overall status
        status = 'VALID' if len(self.errors) == 0 else 'INVALID'
        
        return {
            'errors': self.errors,
            'warnings': self.warnings,
            'role_table': self.role_table,
            'user_table': self.user_table,
            'status': status
        }
    
    # ========================================================================
    # SYMBOL TABLE BUILDING
    # ========================================================================
    
    def _build_role_table(self) -> None:
        """
        Build the role symbol table.
        
        The role table maps role names to RoleNode objects for quick lookup.
        """
        for role in self.ast.roles:
            self.role_table[role.name] = role
    
    def _build_user_table(self) -> None:
        """
        Build the user symbol table.
        
        The user table maps usernames to UserNode objects for quick lookup.
        """
        for user in self.ast.users:
            self.user_table[user.name] = user
    
    # ========================================================================
    # SEMANTIC CHECKS
    # ========================================================================
    
    def _check_undefined_roles(self) -> None:
        """
        Check for references to undefined roles.
        
        Detects when:
        1. A user is assigned a role that doesn't exist
        2. A role inherits from a non-existent parent role
        
        This is one of the most critical checks for policy consistency.
        """
        # Check role inheritance
        for role in self.ast.roles:
            if role.inherits and role.inherits not in self.role_table:
                error = SemanticError(
                    error_type='UNDEFINED_ROLE',
                    message=(f"Role '{role.name}' inherits from undefined "
                            f"role '{role.inherits}'"),
                    line=role.line,
                    severity='ERROR'
                )
                self.errors.append(error)
        
        # Check user role assignments
        for user in self.ast.users:
            for user_role in user.roles:
                if user_role not in self.role_table:
                    error = SemanticError(
                        error_type='UNDEFINED_ROLE',
                        message=(f"User '{user.name}' assigned to undefined "
                                f"role '{user_role}'"),
                        line=user.line,
                        severity='ERROR'
                    )
                    self.errors.append(error)
        
        # Check conflict role references
        for conflict in self.ast.conflicts:
            if conflict.role_a not in self.role_table:
                error = SemanticError(
                    error_type='UNDEFINED_ROLE',
                    message=(f"Conflict references undefined role "
                            f"'{conflict.role_a}'"),
                    line=conflict.line,
                    severity='ERROR'
                )
                self.errors.append(error)
            
            if conflict.role_b not in self.role_table:
                error = SemanticError(
                    error_type='UNDEFINED_ROLE',
                    message=(f"Conflict references undefined role "
                            f"'{conflict.role_b}'"),
                    line=conflict.line,
                    severity='ERROR'
                )
                self.errors.append(error)
    
    def _check_duplicate_permissions(self) -> None:
        """
        Check for duplicate permissions within roles.
        
        Detects when the same permission is listed multiple times in a
        single role definition.
        
        Example:
            role User {
              permissions: read, write, read
            }
            ^^^ 'read' appears twice - flagged as warning
        """
        for role in self.ast.roles:
            seen_perms: Set[str] = set()
            duplicates: Set[str] = set()
            
            for perm in role.permissions:
                if perm in seen_perms:
                    duplicates.add(perm)
                seen_perms.add(perm)
            
            for dup in duplicates:
                warning = SemanticError(
                    error_type='DUPLICATE_PERMISSION',
                    message=(f"Role '{role.name}' has duplicate permission "
                            f"'{dup}' (appears {role.permissions.count(dup)} times)"),
                    line=role.line,
                    severity='WARNING'
                )
                self.warnings.append(warning)
    
    def _check_redundant_permissions(self) -> None:
        """
        Check for redundant permissions in role inheritance.
        
        Detects when a role explicitly defines a permission that it already
        inherits from its parent role.
        
        Example:
            role Admin {
              permissions: read, write, delete
            }
            
            role SuperAdmin {
              permissions: read, write, delete, root_access
              inherits: Admin
            }
            ^^^ 'read' is redundant (already inherited from Admin)
        """
        for role in self.ast.roles:
            if not role.inherits:
                continue  # Skip roles without inheritance
            
            parent_role = self.role_table.get(role.inherits)
            if not parent_role:
                continue  # Parent not found - already reported in other check
            
            redundant_perms = set(role.permissions) & set(parent_role.permissions)
            
            for perm in redundant_perms:
                warning = SemanticError(
                    error_type='REDUNDANT_PERMISSION',
                    message=(f"Role '{role.name}' unnecessarily defines "
                            f"permission '{perm}' (already inherited from "
                            f"'{role.inherits}')"),
                    line=role.line,
                    severity='WARNING'
                )
                self.warnings.append(warning)
    
    def _check_circular_inheritance(self) -> None:
        """
        Check for circular role inheritance.
        
        Detects when roles form an inheritance cycle:
        Example:
            role A { inherits: B }
            role B { inherits: C }
            role C { inherits: A }
            ^^^ Circular dependency: A -> B -> C -> A
        """
        for role in self.ast.roles:
            visited: Set[str] = set()
            current = role.name
            
            while current:
                if current in visited:
                    # Circular inheritance detected
                    error = SemanticError(
                        error_type='CIRCULAR_INHERITANCE',
                        message=(f"Role '{role.name}' has circular "
                                f"inheritance chain (cycle includes '{current}')"),
                        line=role.line,
                        severity='ERROR'
                    )
                    self.errors.append(error)
                    break
                
                visited.add(current)
                parent_role = self.role_table.get(current)
                
                if parent_role and parent_role.inherits:
                    current = parent_role.inherits
                else:
                    current = None
    
    def _check_conflicting_assignments(self) -> None:
        """
        Check for users assigned to conflicting roles.
        
        Detects when a user is assigned two roles that have been marked
        as conflicting due to Separation of Duty (SoD) constraints.
        
        Example:
            conflict Admin Auditor
            
            user alice {
              roles: Admin, Auditor
            }
            ^^^ Violates SoD constraint
        """
        # Build conflict set for faster lookup
        conflict_pairs: Set[Tuple[str, str]] = set()
        for conflict in self.ast.conflicts:
            # Store both directions since conflicts are symmetric
            conflict_pairs.add((conflict.role_a, conflict.role_b))
            conflict_pairs.add((conflict.role_b, conflict.role_a))
        
        # Check each user
        for user in self.ast.users:
            user_roles = set(user.roles)
            
            # Check all pairs of user's roles
            role_list = list(user_roles)
            for i in range(len(role_list)):
                for j in range(i + 1, len(role_list)):
                    if (role_list[i], role_list[j]) in conflict_pairs:
                        error = SemanticError(
                            error_type='CONFLICTING_ASSIGNMENT',
                            message=(f"User '{user.name}' assigned conflicting "
                                    f"roles '{role_list[i]}' and '{role_list[j]}'"),
                            line=user.line,
                            severity='ERROR'
                        )
                        self.errors.append(error)


# ============================================================================
# ANALYSIS REPORT GENERATOR
# ============================================================================

def generate_report(analysis_result: Dict) -> str:
    """
    Generate a human-readable analysis report.
    
    Args:
        analysis_result: Dictionary returned by SemanticAnalyzer.analyze()
    
    Returns:
        Formatted report string
    
    Example:
        >>> analyzer = SemanticAnalyzer(ast)
        >>> result = analyzer.analyze()
        >>> report = generate_report(result)
        >>> print(report)
    """
    report = []
    report.append("\n" + "=" * 70)
    report.append("  SEMANTIC ANALYSIS REPORT")
    report.append("=" * 70 + "\n")
    
    # Overall status
    status = analysis_result['status']
    status_icon = "[PASS]" if status == 'VALID' else "[FAIL]"
    report.append(f"Status: {status_icon} {status}\n")
    
    # Error count
    errors = analysis_result['errors']
    warnings = analysis_result['warnings']
    report.append(f"Errors:   {len(errors)}")
    report.append(f"Warnings: {len(warnings)}\n")
    
    # Symbol tables
    report.append(f"Symbol Tables:")
    report.append(f"  Roles defined: {len(analysis_result['role_table'])}")
    report.append(f"  Users defined: {len(analysis_result['user_table'])}\n")
    
    # Errors (if any)
    if errors:
        report.append("-" * 70)
        report.append("ERRORS:")
        report.append("-" * 70)
        for error in errors:
            report.append(f"  [{error.severity}] Line {error.line}: "
                         f"{error.error_type}")
            report.append(f"  -> {error.message}\n")
    
    # Warnings (if any)
    if warnings:
        report.append("-" * 70)
        report.append("WARNINGS:")
        report.append("-" * 70)
        for warning in warnings:
            report.append(f"  [{warning.severity}] Line {warning.line}: "
                         f"{warning.error_type}")
            report.append(f"  -> {warning.message}\n")
    
    # Success message
    if not errors and not warnings:
        report.append("-" * 70)
        report.append("[PASS] Policy passes all semantic checks!")
        report.append("-" * 70 + "\n")
    elif not errors:
        report.append("-" * 70)
        report.append("[PASS] Policy is valid (warnings are informational)")
        report.append("-" * 70 + "\n")
    else:
        report.append("=" * 70)
        report.append("[FAIL] Policy has ERRORS and must be corrected")
        report.append("=" * 70 + "\n")
    
    return "\n".join(report)
