#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Natural Language to DSL Compiler - Examples & Demo

This file demonstrates how to use the NL→DSL feature of the RBAC compiler.

Three ways to use it:
1. With real Anthropic API (requires ANTHROPIC_API_KEY env var)
2. With mock API for testing
3. Direct DSL post-processing testing
"""

from nl_to_dsl import (
    NLToDSLCompiler,
    DSLPostProcessor,
    compile_nl,
    ConversionResult,
)


# ===========================================================================
# EXAMPLE 1: Mock API for testing (no network call needed)
# ===========================================================================

def example_mock_api():
    """Demonstrate NL→DSL compilation with a mock API."""
    
    print("=" * 70)
    print("EXAMPLE 1: NL→DSL with Mock API (no network call)")
    print("=" * 70)
    
    # Mock pre-generated DSL (as if the LLM had created it)
    mock_dsl = """
    role Employee {
        permissions: read, write
    }
    
    role Manager {
        permissions: read, write, approve
        inherits: Employee
    }
    
    role Auditor {
        permissions: read, view_logs
    }
    
    user alice {
        roles: Manager
    }
    
    user bob {
        roles: Employee
    }
    
    user carol {
        roles: Auditor
    }
    
    conflict Manager Auditor
    """
    
    def mock_api(messages, system):
        """Mock API that returns pre-canned DSL without making HTTP calls."""
        print(f"    [Mock API called]")
        return mock_dsl
    
    # Create compiler with mock API
    compiler = NLToDSLCompiler(api_client=mock_api, verbose=True)
    
    nl_input = """
    Create an RBAC policy where:
    - Employees have read and write permissions
    - Managers inherit from Employees and also have approve permission
    - Auditors have read and audit permissions but cannot be managers
    - Users: Alice is a Manager, Bob is an Employee, Carol is an Auditor
    """
    
    result = compiler.compile(nl_input)
    print(f"\n{result.summary()}\n")
    
    if result.success:
        print("Generated DSL:")
        print(result.dsl_source)


# ===========================================================================
# EXAMPLE 2: Post-processor demonstration
# ===========================================================================

def example_post_processor():
    """Show how the post-processor cleans up LLM output."""
    
    print("\n" + "=" * 70)
    print("EXAMPLE 2: DSL Post-Processor (cleanup & normalization)")
    print("=" * 70)
    
    # Messy LLM output with markdown fences and formatting issues
    messy_output = """
    ```rbac
    # Here's your policy
    
    role BasicUser { permissions: read, view documents }
    role BasicUser { permissions: read }  # duplicate!
    
    role Administrator {
        permissions: read, write, delete, manage system
        inherits: BasicUser
    }
    
    user john smith {
        roles: Administrator
    }
    
    conflict BasicUser Administrator
    conflict Administrator BasicUser  # duplicate conflict
    ```
    
    That's your policy!
    """
    
    print(f"Input (messy):\n{messy_output}\n")
    
    cleaned = DSLPostProcessor.process(messy_output)
    print(f"Output (cleaned):\n{cleaned}\n")


# ===========================================================================
# EXAMPLE 3: End-to-end with small test case
# ===========================================================================

def example_e2e_mock():
    """Full end-to-end example with validation."""
    
    print("\n" + "=" * 70)
    print("EXAMPLE 3: End-to-End with Mock API & Validation")
    print("=" * 70)
    
    # Simple test DSL
    simple_dsl = """
    role Guest {
        permissions: read
    }
    
    role Admin {
        permissions: read, write, delete, admin
    }
    
    user alice {
        roles: Admin
    }
    
    user bob {
        roles: Guest
    }
    
    conflict Admin Guest
    """
    
    def mock_api_simple(messages, system):
        return simple_dsl
    
    compiler = NLToDSLCompiler(api_client=mock_api_simple, verbose=True)
    
    nl = "I need a simple policy with Guest and Admin roles."
    result = compiler.compile(nl)
    
    print(f"\n{result.summary()}\n")
    
    if result.success:
        print("AST parsed successfully:")
        print(f"  Roles: {[r.name for r in result.ast.roles]}")
        print(f"  Users: {[u.name for u in result.ast.users]}")
        print(f"  Conflicts: {[(c.role_a, c.role_b) for c in result.ast.conflicts]}")


# ===========================================================================
# EXAMPLE 4: Self-repair demonstration
# ===========================================================================

def example_self_repair():
    """Show the self-repair mechanism in action."""
    
    print("\n" + "=" * 70)
    print("EXAMPLE 4: Self-Repair (recovery from LLM errors)")
    print("=" * 70)
    
    # First LLM attempt has an error (undefined role)
    bad_dsl = """
    role Employee {
        permissions: read
    }
    
    user alice {
        roles: Manager
    }
    """
    
    # Repair attempt fixes it
    fixed_dsl = """
    role Employee {
        permissions: read
    }
    
    role Manager {
        permissions: read, write, approve
        inherits: Employee
    }
    
    user alice {
        roles: Manager
    }
    """
    
    call_count = [0]
    
    def mock_api_repair(messages, system):
        call_count[0] += 1
        if call_count[0] == 1:
            print(f"    [Mock API call #{call_count[0]}] Returning bad DSL...")
            return bad_dsl
        else:
            print(f"    [Mock API call #{call_count[0]}] Returning repaired DSL...")
            return fixed_dsl
    
    compiler = NLToDSLCompiler(
        api_client=mock_api_repair,
        max_repair_attempts=1,
        verbose=True
    )
    
    nl = "Create roles for Employee and Manager, with Manager inheriting from Employee."
    result = compiler.compile(nl)
    
    print(f"\n{result.summary()}\n")


# ===========================================================================
# EXAMPLE 5: Error handling
# ===========================================================================

def example_error_handling():
    """Demonstrate error handling when compilation fails."""
    
    print("\n" + "=" * 70)
    print("EXAMPLE 5: Error Handling")
    print("=" * 70)
    
    # Completely invalid DSL that can't be fixed
    invalid_dsl = "this is not valid DSL at all!!!"
    
    def mock_api_invalid(messages, system):
        return invalid_dsl
    
    compiler = NLToDSLCompiler(
        api_client=mock_api_invalid,
        max_repair_attempts=1,
        verbose=False
    )
    
    nl = "Whatever policy you want - the API returns garbage"
    result = compiler.compile(nl)
    
    print(f"Success: {result.success}")
    print(f"Error: {result.error}")
    print(f"Repair attempted: {result.repair_attempted}")
    print(f"Raw LLM output: {result.raw_llm_output}")


# ===========================================================================
# Real API Usage (commented out - requires ANTHROPIC_API_KEY)
# ===========================================================================

def example_real_api():
    """
    Example using real Anthropic API.
    
    SETUP:
        1. Install: pip install anthropic
        2. Set env var: export ANTHROPIC_API_KEY=sk-ant-...
        3. Uncomment the import and code below
    
    # from anthropic import Anthropic
    # client = Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
    # 
    # def real_api(messages, system):
    #     resp = client.messages.create(
    #         model="claude-sonnet-4-20250514",
    #         max_tokens=1000,
    #         system=system,
    #         messages=messages,
    #     )
    #     return resp.content[0].text
    # 
    # compiler = NLToDSLCompiler(api_client=real_api, verbose=True)
    # result = compiler.compile("HR can read and write employee records. IT can read system configs.")
    # print(result.summary())
    """
    print("\n" + "=" * 70)
    print("EXAMPLE 6: Real Anthropic API (commented code)")
    print("=" * 70)
    print(__doc__)


# ===========================================================================
# Main
# ===========================================================================

if __name__ == "__main__":
    print("\n")
    print("=" * 70)
    print(" " * 15 + "RBAC DSL Compiler - NL Frontend Examples")
    print("=" * 70)
    
    example_mock_api()
    example_post_processor()
    example_e2e_mock()
    example_self_repair()
    example_error_handling()
    example_real_api()
    
    print("\n" + "=" * 70)
    print("All examples completed!")
    print("=" * 70 + "\n")
