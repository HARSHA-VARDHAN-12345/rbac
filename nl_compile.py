#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Natural Language RBAC Policy Compiler - Command Line Tool

Usage:
    python nl_compile.py "Your policy description here"
    python nl_compile.py --file input.txt
    python nl_compile.py --file input.txt --output policy.rbac

This tool converts plain-English RBAC policy descriptions into valid DSL code.
It leverages Claude AI to understand the policy and generate correct RBAC DSL syntax.

Requirements:
    - ANTHROPIC_API_KEY environment variable must be set
    - Or use --mock flag for demo mode (no API call)
"""

import sys
import os
import argparse
from nl_to_dsl import NLToDSLCompiler, compile_nl


def generate_mock_dsl_from_text(user_content: str) -> str:
    """Generate a reasonable mock DSL from free-form user text."""
    user_content = user_content.strip()
    if not user_content:
        return ("role User {\n    permissions: read\n}\n\n"
                "role Admin {\n    permissions: read, write, delete\n"
                "    inherits: User\n}\n\n"
                "user alice {\n    roles: Admin\n}")

    low = user_content.lower()

    # Basic validation: check if input looks like a policy
    policy_keywords = [
        'role', 'user', 'permission', 'access', 'can', 'may', 'allow', 'deny',
        'manager', 'admin', 'employee', 'doctor', 'nurse', 'patient', 'student',
        'teacher', 'bank', 'teller', 'customer', 'read', 'write', 'delete'
    ]

    has_policy_keywords = any(keyword in low for keyword in policy_keywords)

    # Check for minimum length and some structure
    word_count = len(user_content.split())
    has_sentences = '.' in user_content or '!' in user_content or '?' in user_content

    # More strict validation: require at least some policy-related content
    if not has_policy_keywords:
        raise ValueError(
            "Input does not appear to be a valid RBAC policy description. "
            "Please provide a description containing roles, permissions, or access rules. "
            "Examples: 'Managers can read and write', 'Doctors have access to patient records'"
        )

    # Simple literal parsing: extract roles and permissions directly mentioned
    import re
    
    # Find all words
    words = re.findall(r'\b\w+\b', user_content)
    words_lower = [w.lower() for w in words]
    
    # Extract roles that appear before action words like "can"
    mentioned_roles = []
    action_words = ['can', 'have', 'may', 'should', 'must', 'are', 'is']
    
    i = 0
    while i < len(words):
        word_lower = words[i].lower()
        # Check if this is a role indicator
        role_indicators = ['manager', 'admin', 'administrator', 'employee', 'user', 'doctor', 'nurse', 'student', 'teacher', 'lecturer', 'customer', 'seller', 'auditor', 'supervisor']
        if word_lower in role_indicators:
            # Check if followed by action word
            if i + 1 < len(words) and words[i + 1].lower() in action_words:
                role_name = word_lower.capitalize()
                if role_name == 'Administrator':
                    role_name = 'Admin'
                if role_name not in mentioned_roles:
                    mentioned_roles.append(role_name)
        i += 1
    
    # If no roles found this way, fall back to any mentioned roles
    if not mentioned_roles:
        for word in words:
            word_lower = word.lower()
            if word_lower in role_indicators:
                role_name = word_lower.capitalize()
                if role_name == 'Administrator':
                    role_name = 'Admin'
                if role_name not in mentioned_roles:
                    mentioned_roles.append(role_name)
    
    # Handle plurals
    if 'managers' in low and 'Manager' not in mentioned_roles:
        mentioned_roles.append('Manager')
    if 'employees' in low and 'Employee' not in mentioned_roles:
        mentioned_roles.append('Employee')
    if 'doctors' in low and 'Doctor' not in mentioned_roles:
        mentioned_roles.append('Doctor')
    if 'students' in low and 'Student' not in mentioned_roles:
        mentioned_roles.append('Student')
    
    # Extract permissions
    permission_keywords = ['read', 'write', 'delete', 'create', 'update', 'view', 'edit', 'modify', 'manage', 'approve', 'submit', 'execute', 'run']
    mentioned_permissions = []
    
    for perm in permission_keywords:
        if perm in words_lower:
            mentioned_permissions.append(perm)
    
    # Handle synonyms
    if 'access' in words_lower and 'read' not in mentioned_permissions:
        mentioned_permissions.append('read')
    if 'view' in words_lower and 'read' not in mentioned_permissions:
        mentioned_permissions.append('read')
    if 'edit' in words_lower and 'write' not in mentioned_permissions:
        mentioned_permissions.append('write')
    if 'modify' in words_lower and 'write' not in mentioned_permissions:
        mentioned_permissions.append('write')
    
    # Remove duplicates
    mentioned_permissions = list(set(mentioned_permissions))
    
    # If no permissions found, infer from context
    if not mentioned_permissions:
        if any(word in words_lower for word in ['read', 'view', 'see', 'access']):
            mentioned_permissions.append('read')
        if any(word in words_lower for word in ['write', 'edit', 'modify', 'create', 'add']):
            mentioned_permissions.append('write')
        if 'delete' in words_lower or 'remove' in words_lower:
            mentioned_permissions.append('delete')
        if not mentioned_permissions:
            mentioned_permissions = ['read']  # Default
    
    # Generate DSL based on extracted roles and permissions
    dsl_parts = []
    
    # Create roles
    for role in mentioned_roles:
        perms_str = ', '.join(mentioned_permissions)
        dsl_parts.append(f"""role {role} {{
    permissions: {perms_str}
}}""")
    
    # Add inheritance if manager-employee relationship is detected
    if 'Manager' in mentioned_roles and 'Employee' in mentioned_roles:
        # Replace the Manager role definition to inherit from Employee
        manager_index = next((i for i, part in enumerate(dsl_parts) if 'role Manager' in part), -1)
        if manager_index >= 0:
            dsl_parts[manager_index] = f"""role Manager {{
    permissions: {perms_str}
    inherits: Employee
}}"""
    
    # Add some example users if roles exist
    if mentioned_roles:
        if 'Manager' in mentioned_roles:
            dsl_parts.append("""
user alice {
    roles: Manager
}""")
        elif 'Admin' in mentioned_roles:
            dsl_parts.append("""
user alice {
    roles: Admin
}""")
        elif mentioned_roles:
            dsl_parts.append(f"""
user alice {{
    roles: {mentioned_roles[0]}
}}""")
    
    dsl = '\n\n'.join(dsl_parts)
    return dsl


def main():
    parser = argparse.ArgumentParser(
        description="Compile natural language RBAC policies to DSL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Direct command line
  %(prog)s "Managers can read and write. Auditors can only read."

  # From file
  %(prog)s --file policy.txt

  # Save output
  %(prog)s "Your policy" --output policy.rbac

  # With verbose logging
  %(prog)s "Your policy" --verbose

  # Demo mode (no API needed)
  %(prog)s "Your policy" --mock
        """
    )

    # Positional argument (optional if --file is used)
    parser.add_argument(
        "description",
        nargs="?",
        help="Natural language policy description"
    )

    # Options
    parser.add_argument(
        "--file",
        help="Read policy description from file"
    )
    parser.add_argument(
        "--output",
        help="Write generated DSL to file"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging"
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use mock API (no network call) - for demo/testing"
    )
    parser.add_argument(
        "--no-repair",
        action="store_true",
        help="Disable self-repair on validation failure"
    )
    parser.add_argument(
        "--hybrid",
        action="store_true",
        help="Enable hybrid mode (ABAC + Audit Logging)"
    )

    args = parser.parse_args()

    # ================================================================
    # Determine input source
    # ================================================================

    nl_input = None

    if args.file:
        try:
            with open(args.file, 'r', encoding='utf-8') as f:
                nl_input = f.read()
        except FileNotFoundError:
            print(f"Error: File not found: {args.file}")
            sys.exit(1)
        except IOError as e:
            print(f"Error reading file: {e}")
            sys.exit(1)
    elif args.description:
        nl_input = args.description
    else:
        parser.print_help()
        sys.exit(1)

    if not nl_input.strip():
        print("Error: Policy description is empty")
        sys.exit(1)

    # ================================================================
    # Set up API client
    # ================================================================

    api_client = None
    
    if args.mock:
        # Smart mock API that generates DSL based on input content
        def mock_api(messages, system):
            """Mock API that analyzes input and generates appropriate DSL."""
            # Get the user message content
            user_content = ""
            for msg in messages:
                if msg.get("role") == "user":
                    user_content = msg.get("content", "")
                    break

            return generate_mock_dsl_from_text(user_content)

        api_client = mock_api
    else:
        # Real Anthropic API (requires key)
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            print("\nError: ANTHROPIC_API_KEY environment variable not set.")
            print("\nTo use the real API:")
            print("  1. Get an API key from https://console.anthropic.com/")
            print("  2. Set: export ANTHROPIC_API_KEY=sk-ant-...")
            print("\nOr use --mock flag for demo mode (returns sample DSL):")
            print(f"  python {sys.argv[0]} 'your policy' --mock")
            sys.exit(1)

    # ================================================================
    # Compile
    # ================================================================

    print("\n" + "=" * 70)
    print("RBAC DSL Compiler - Natural Language Frontend")
    print("=" * 70)
    print(f"\nInput: {nl_input[:100]}{'...' if len(nl_input) > 100 else ''}\n")

    max_repairs = 0 if args.no_repair else 1

    compiler = NLToDSLCompiler(
        api_client=api_client,
        max_repair_attempts=max_repairs,
        verbose=args.verbose,
    )

    result = compiler.compile(nl_input, hybrid=args.hybrid)

    # ================================================================
    # Display results
    # ================================================================

    print(result.summary())

    if not result.success:
        print(f"\nCompilation failed. Details:")
        print(f"  Error: {result.error}")
        if result.raw_llm_output:
            print(f"\nRaw LLM output:\n{result.raw_llm_output}")
        sys.exit(1)

    # ================================================================
    # Output DSL
    # ================================================================

    print(f"\nGenerated DSL:\n")
    print("-" * 70)
    print(result.dsl_source)
    print("-" * 70)

    # Save to file if requested
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(result.dsl_source)
            print(f"\n[OK] DSL saved to: {args.output}")
        except IOError as e:
            print(f"Error writing to {args.output}: {e}")
            sys.exit(1)

    print("\n" + "=" * 70)
    print("Compilation successful!")
   
    print("=" * 70 + "\n")

    sys.exit(0)


if __name__ == "__main__":
    main()
