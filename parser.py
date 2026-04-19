# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Parser Module (Week 6)

This module implements the syntactic analysis phase of the RBAC compiler.
It converts a token stream (from the lexer) into an Abstract Syntax Tree (AST).

The parser uses recursive descent parsing to build an AST according to the
RBAC DSL grammar specification.

"""

from typing import List, Optional, Tuple
from models import RoleNode, UserNode, ConflictNode, ProgramNode

# Type alias for tokens
Token = Tuple[str, str, int]  # (token_type, value, line_number)

# ============================================================================
# PARSER CLASS
# ============================================================================

class Parser:
    """
    Recursive descent parser for the RBAC DSL.
    
    This parser converts a stream of tokens from the lexer into an Abstract
    Syntax Tree (AST) representing the structure of the RBAC policy.
    
    The parser implements the following grammar:
        program     ::= (role_def | user_def | conflict_def)*
        role_def    ::= ROLE IDENTIFIER { role_body }
        user_def    ::= USER IDENTIFIER { ROLES : id_list }
        conflict_def::= CONFLICT IDENTIFIER IDENTIFIER
    
    Attributes:
        tokens (List[Token]): List of tokens from the lexer
        pos (int): Current position in the token stream
    """
    
    def __init__(self, tokens: List[Token]):
        """
        Initialize the parser with a token stream.
        
        Args:
            tokens: List of (token_type, token_value, line_number) tuples
        """
        self.tokens = tokens
        self.pos = 0
    
    def current(self) -> Optional[Token]:
        """
        Get the current token without consuming it.
        
        Returns:
            The current token tuple, or None if at end of stream
        """
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None
    
    def eat(self, expected_type: str) -> Token:
        """
        Consume a token of the expected type.
        
        This function checks that the current token matches the expected type,
        then advances the parser position. This is the primary way to consume
        tokens during parsing.
        
        Args:
            expected_type (str): The expected token type (e.g., 'ROLE', 'LBRACE')
        
        Returns:
            Token: The consumed token tuple
        
        Raises:
            SyntaxError: If current token is None (unexpected EOF) or token type
                doesn't match expected_type
        
        Example:
            >>> parser.eat('ROLE')  # Expects and consumes 'ROLE' token
            ('ROLE', 'role', 1)
        """
        tok = self.current()
        
        if tok is None:
            raise SyntaxError(
                f"Unexpected end of file, expected '{expected_type}'"
            )
        
        if tok[0] != expected_type:
            raise SyntaxError(
                f"Line {tok[2]}: Expected '{expected_type}', "
                f"got '{tok[0]}' ('{tok[1]}')"
            )
        
        self.pos += 1
        return tok
    
    def parse(self) -> ProgramNode:
        """
        Parse the entire program (top-level).
        
        This is the main entry point for parsing. It reads all role definitions,
        user definitions, and conflict declarations from the token stream.
        
        Returns:
            ProgramNode: The root AST node containing all parsed elements
        
        Raises:
            SyntaxError: If unexpected token is encountered
        
        Grammar:
            program ::= (role_def | user_def | conflict_def)*
        """
        roles = []
        users = []
        conflicts = []

        # Parse all top-level statements
        while self.current() is not None:
            tok = self.current()

            if tok[0] == 'ROLE':
                roles.append(self.parse_role())
            elif tok[0] == 'USER':
                users.append(self.parse_user())
            elif tok[0] == 'CONFLICT':
                conflicts.append(self.parse_conflict())
            else:
                raise SyntaxError(
                    f"Line {tok[2]}: Unexpected token '{tok[1]}'"
                )

        return ProgramNode(roles, users, conflicts)
    
    def parse_role(self) -> RoleNode:
        """
        Parse a role definition.
        
        Returns:
            RoleNode: AST node representing the role
        
        Raises:
            SyntaxError: If role syntax is invalid
        
        Grammar:
            role_def  ::= ROLE IDENTIFIER { role_body }
            role_body ::= (permissions_clause | inherits_clause)*
            permissions_clause ::= PERMISSIONS : id_list
            inherits_clause ::= INHERITS : IDENTIFIER
        
        Example:
            Input:  role Admin { permissions: read, write }
            Output: RoleNode(name='Admin', permissions=['read', 'write'],
                            inherits=None, line=1)
        """
        line = self.current()[2]  # Store line number for error reporting
        
        # Parse: ROLE IDENTIFIER {
        self.eat('ROLE')
        name = self.eat('IDENTIFIER')[1]
        self.eat('LBRACE')

        permissions = []
        inherits = None

        # Parse role body (permissions and/or inherits)
        while self.current() and self.current()[0] != 'RBRACE':
            tok = self.current()

            if tok[0] == 'PERMISSIONS':
                # Parse: permissions : id_list
                self.eat('PERMISSIONS')
                self.eat('COLON')
                permissions = self.parse_list()

            elif tok[0] == 'INHERITS':
                # Parse: inherits : IDENTIFIER
                self.eat('INHERITS')
                self.eat('COLON')
                inherits = self.eat('IDENTIFIER')[1]

            else:
                raise SyntaxError(
                    f"Line {tok[2]}: Unexpected token '{tok[1]}' "
                    f"inside role definition"
                )

        # Close the role definition
        self.eat('RBRACE')
        
        return RoleNode(name, permissions, inherits, line)
    
    def parse_user(self) -> UserNode:
        """
        Parse a user definition.
        
        Returns:
            UserNode: AST node representing the user
        
        Raises:
            SyntaxError: If user syntax is invalid
        
        Grammar:
            user_def ::= USER IDENTIFIER { ROLES : id_list }
        
        Example:
            Input:  user alice { roles: Admin }
            Output: UserNode(name='alice', roles=['Admin'], line=3)
        """
        line = self.current()[2]  # Store line number for error reporting
        
        # Parse: USER IDENTIFIER { ROLES : id_list }
        self.eat('USER')
        name = self.eat('IDENTIFIER')[1]
        self.eat('LBRACE')
        self.eat('ROLES')
        self.eat('COLON')
        roles = self.parse_list()
        self.eat('RBRACE')
        
        return UserNode(name, roles, line)
    
    def parse_conflict(self) -> ConflictNode:
        """
        Parse a conflict declaration (separation of duty constraint).
        
        Returns:
            ConflictNode: AST node representing the conflict
        
        Raises:
            SyntaxError: If conflict syntax is invalid
        
        Grammar:
            conflict_def ::= CONFLICT IDENTIFIER IDENTIFIER
        
        Example:
            Input:  conflict Admin Auditor
            Output: ConflictNode(role_a='Admin', role_b='Auditor', line=15)
        """
        line = self.current()[2]  # Store line number for error reporting
        
        # Parse: CONFLICT IDENTIFIER IDENTIFIER
        self.eat('CONFLICT')
        role_a = self.eat('IDENTIFIER')[1]
        role_b = self.eat('IDENTIFIER')[1]
        
        return ConflictNode(role_a, role_b, line)
    
    def parse_list(self) -> List[str]:
        """
        Parse a comma-separated list of identifiers.
        
        Returns:
            List[str]: List of identifier values
        
        Raises:
            SyntaxError: If list syntax is invalid
        
        Grammar:
            id_list ::= IDENTIFIER (, IDENTIFIER)*
        
        Example:
            Input:  read, write, delete
            Output: ['read', 'write', 'delete']
        """
        items = []
        
        # First identifier (required)
        tok = self.eat('IDENTIFIER')
        items.append(tok[1])
        
        # Additional identifiers (optional, separated by commas)
        while self.current() and self.current()[0] == 'COMMA':
            self.eat('COMMA')
            items.append(self.eat('IDENTIFIER')[1])
        
        return items


# ============================================================================
# PUBLIC PARSE FUNCTION
# ============================================================================

def parse(tokens: List[Token]) -> ProgramNode:
    """
    Parse a token stream into an Abstract Syntax Tree.
    
    This is the public interface to the parser. It creates a Parser instance
    and invokes parsing.
    
    Args:
        tokens: List of (token_type, token_value, line_number) tuples
                from the lexer
    
    Returns:
        ProgramNode: The root AST node containing all parsed roles, users,
                    and conflicts
    
    Raises:
        SyntaxError: If the token stream contains syntax errors
    
    Example:
        >>> from lexer import tokenize
        >>> source = "role Admin { permissions: read }"
        >>> tokens = tokenize(source)
        >>> ast = parse(tokens)
        >>> print(ast.roles[0].name)
        'Admin'
    """
    return Parser(tokens).parse()