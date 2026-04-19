# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Models Module (Week 6)

This module defines the Abstract Syntax Tree (AST) node classes used to
represent the structure of RBAC policies.

These data structures are produced by the parser and form the intermediate
representation (IR) used by subsequent analysis phases.

"""

from typing import List, Optional

# ============================================================================
# AST NODE CLASSES
# ============================================================================

class RoleNode:
    """
    Represents a role definition in the AST.
    
    A role is a collection of permissions that can be assigned to users.
    Roles can optionally inherit permissions from a parent role.
    
    Attributes:
        name (str): The name of the role (e.g., 'Admin', 'Developer')
        permissions (List[str]): List of permission names directly assigned
                                 to this role (e.g., ['read', 'write', 'delete'])
        inherits (Optional[str]): Name of the parent role to inherit from,
                                 or None if no inheritance
        line (int): Source code line number where this role is defined
                   (for error reporting)
    
    Example:
        >>> admin = RoleNode(name='Admin',
        ...                  permissions=['read', 'write', 'delete'],
        ...                  inherits=None, line=3)
        >>> print(admin.name)
        'Admin'
        >>> print(len(admin.permissions))
        3
    """
    
    def __init__(self, name: str, permissions: List[str], 
                 inherits: Optional[str] = None, line: int = 0):
        """
        Initialize a RoleNode.
        
        Args:
            name: The role name
            permissions: List of permission names
            inherits: Parent role name (optional, default None)
            line: Source line number (optional, default 0)
        """
        self.name = name
        self.permissions = permissions
        self.inherits = inherits
        self.line = line
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return (f"RoleNode(name='{self.name}', permissions={self.permissions}, "
                f"inherits={self.inherits}, line={self.line})")


class UserNode:
    """
    Represents a user definition in the AST.
    
    A user is assigned one or more roles, which determine what permissions
    the user has in the system.
    
    Attributes:
        name (str): The username (e.g., 'alice', 'bob')
        roles (List[str]): List of role names assigned to this user
                          (e.g., ['Admin', 'Developer'])
        line (int): Source code line number where this user is defined
                   (for error reporting)
    
    Example:
        >>> user = UserNode(name='alice', roles=['Admin'], line=5)
        >>> print(user.name)
        'alice'
        >>> print(user.roles)
        ['Admin']
    """
    
    def __init__(self, name: str, roles: List[str], line: int = 0):
        """
        Initialize a UserNode.
        
        Args:
            name: The username
            roles: List of role names
            line: Source line number (optional, default 0)
        """
        self.name = name
        self.roles = roles
        self.line = line
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return f"UserNode(name='{self.name}', roles={self.roles}, line={self.line})"


class ConflictNode:
    """
    Represents a conflict/constraint declaration in the AST.
    
    A conflict declares that two roles violate a Separation of Duty (SoD)
    constraint and cannot be assigned to the same user.
    
    Attributes:
        role_a (str): First role name in the conflict
        role_b (str): Second role name in the conflict
        line (int): Source code line number where this conflict is declared
                   (for error reporting)
    
    Note:
        Conflicts are symmetric: conflict(A, B) implies conflict(B, A)
    
    Example:
        >>> conflict = ConflictNode(role_a='Admin', role_b='Auditor', line=15)
        >>> print(f"{conflict.role_a} conflicts with {conflict.role_b}")
        Admin conflicts with Auditor
    """
    
    def __init__(self, role_a: str, role_b: str, line: int = 0):
        """
        Initialize a ConflictNode.
        
        Args:
            role_a: First role name
            role_b: Second role name
            line: Source line number (optional, default 0)
        """
        self.role_a = role_a
        self.role_b = role_b
        self.line = line
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return (f"ConflictNode(role_a='{self.role_a}', "
                f"role_b='{self.role_b}', line={self.line})")


class ProgramNode:
    """
    Represents the entire program (top-level AST node).
    
    This node contains all roles, users, and conflicts defined in an
    RBAC policy file.
    
    Attributes:
        roles (List[RoleNode]): All role definitions in the program
        users (List[UserNode]): All user definitions in the program
        conflicts (List[ConflictNode]): All conflict constraints in the program
    
    Example:
        >>> program = ProgramNode(
        ...     roles=[admin_role, viewer_role],
        ...     users=[alice_user],
        ...     conflicts=[conflict]
        ... )
        >>> print(f"Parsed {len(program.roles)} roles")
        Parsed 2 roles
    """
    
    def __init__(self, roles: List[RoleNode], users: List[UserNode],
                 conflicts: List[ConflictNode]):
        """
        Initialize a ProgramNode.
        
        Args:
            roles: List of RoleNode objects
            users: List of UserNode objects
            conflicts: List of ConflictNode objects
        """
        self.roles = roles
        self.users = users
        self.conflicts = conflicts
    
    def __repr__(self) -> str:
        """String representation for debugging."""
        return (f"ProgramNode(roles={len(self.roles)}, "
                f"users={len(self.users)}, conflicts={len(self.conflicts)})")
    
    def get_role(self, name: str) -> Optional[RoleNode]:
        """
        Look up a role by name.
        
        Args:
            name: The role name to search for
        
        Returns:
            The RoleNode if found, or None if not found
        """
        for role in self.roles:
            if role.name == name:
                return role
        return None
    
    def get_user(self, name: str) -> Optional[UserNode]:
        """
        Look up a user by name.
        
        Args:
            name: The username to search for
        
        Returns:
            The UserNode if found, or None if not found
        """
        for user in self.users:
            if user.name == name:
                return user
        return None