# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Lexer Module (Week 6)

This module implements the lexical analysis phase of the RBAC compiler.
It converts raw RBAC policy source code into a stream of tokens for the parser.

"""

import re
from typing import List, Tuple

# ============================================================================
# LEXER CONFIGURATION
# ============================================================================

# Keywords in the RBAC DSL
KEYWORDS = {'role', 'user', 'permissions', 'inherits', 'conflict', 'roles'}

# Token patterns in order of priority
# Pattern format: (TOKEN_TYPE, regex_pattern)
TOKEN_PATTERNS = [
    ('LBRACE',     r'\{'),          # Opening brace
    ('RBRACE',     r'\}'),          # Closing brace
    ('COLON',      r':'),           # Colon (separator)
    ('COMMA',      r','),           # Comma (list separator)
    ('COMMENT',    r'#[^\n]*'),     # Comments (ignored)
    ('NEWLINE',    r'\n'),          # Newline (ignored)
    ('SKIP',       r'[ \t]+'),      # Whitespace (ignored)
    ('IDENTIFIER', r'[a-zA-Z_][a-zA-Z0-9_]*'),  # Names/keywords
]

# ============================================================================
# LEXER FUNCTION
# ============================================================================

def tokenize(source: str) -> List[Tuple[str, str, int]]:
    """
    Convert RBAC policy source code into a stream of tokens.
    
    This function performs lexical analysis on the input source string,
    recognizing keywords, identifiers, operators, and other tokens defined
    in TOKEN_PATTERNS.
    
    Args:
        source (str): The raw RBAC policy source code as a string.
    
    Returns:
        List[Tuple[str, str, int]]: A list of tokens, where each token is a
            tuple of (token_type, token_value, line_number).
            Example: [('ROLE', 'role', 1), ('IDENTIFIER', 'Admin', 1), ...]
    
    Raises:
        SyntaxError: If an unknown character is encountered that doesn't match
            any token pattern. The error message includes the line number and
            the problematic character.
    
    Example:
        >>> source = "role Admin { permissions: read }"
        >>> tokens = tokenize(source)
        >>> print(len(tokens))
        8
        >>> print(tokens[0])
        ('ROLE', 'role', 1)
    
    Lexer Behavior:
        - Line numbers start at 1
        - Keywords (e.g., 'role', 'user') are recognized and converted to
          token types (e.g., 'ROLE', 'USER')
        - Comments and whitespace are skipped
        - All other tokens are added to the output list
    """
    tokens = []
    line_num = 1
    pos = 0

    # Iterate through the source string
    while pos < len(source):
        match = None
        
        # Try each token pattern in order
        for tok_type, pattern in TOKEN_PATTERNS:
            regex = re.compile(pattern)
            match = regex.match(source, pos)
            
            if match:
                value = match.group(0)
                
                # Handle different token types
                if tok_type == 'NEWLINE':
                    # Track line numbers for error reporting
                    line_num += 1
                    
                elif tok_type not in ('SKIP', 'COMMENT'):
                    # Skip whitespace and comments
                    
                    # Check if identifier is actually a keyword
                    if tok_type == 'IDENTIFIER' and value in KEYWORDS:
                        tok_type = value.upper()  # Convert keyword to uppercase
                    
                    # Add token to output list
                    tokens.append((tok_type, value, line_num))
                
                # Move position forward
                pos = match.end()
                break
        
        # If no pattern matched, raise error
        if not match:
            raise SyntaxError(
                f"Unknown character at line {line_num}: '{source[pos]}'"
            )

    return tokens


# ============================================================================
# HELPER FUNCTIONS (Optional - for future use)
# ============================================================================

def token_to_string(token: Tuple[str, str, int]) -> str:
    """
    Convert a token tuple to a readable string format.
    
    Args:
        token: A (token_type, token_value, line_number) tuple
    
    Returns:
        A formatted string representation of the token
    
    Example:
        >>> token = ('ROLE', 'role', 1)
        >>> print(token_to_string(token))
        "ROLE 'role' @ line 1"
    """
    tok_type, tok_value, line_num = token
    return f"{tok_type} '{tok_value}' @ line {line_num}"