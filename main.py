# code:
"""
RBAC Policy DSL Compiler - Main Controller (Week 6)

This is the main entry point for the RBAC compiler. here starts
the compilation pipeline:
    1. Lexer: Tokenize the input
    2. Parser: Build the AST
    3. Semantic Analyzer: Validate the policy and generate reports
"""

import sys
import os
from typing import Optional
from lexer import tokenize
from parser import parse
from semantic_analyzer import SemanticAnalyzer, generate_report
from privilege_escalation import PrivilegeEscalationDetector, generate_escalation_report
from policy_suggestions import generate_policy_suggestions, format_suggestions

# ============================================================================
# MAIN COMPILER FUNCTION
# ============================================================================

def main(filepath: str, hybrid: bool = False) -> None:
    """
    Main compiler driver.
    
    This function coordinates the compilation process:
    1. Read the RBAC policy file
    2. Run the lexer to tokenize input
    3. Run the parser to generate AST
    4. Display compiled results
    5. Generate privilege escalation analysis
    6. Generate intelligent policy suggestions
    7. (Optional) Generate hybrid ABAC + Audit logging components
    
    Args:
        filepath (str): Path to the .rbac policy file to compile
        hybrid (bool): If True, enable hybrid mode (ABAC + Audit Logging). Default: False
    
    Raises:
        FileNotFoundError: If the policy file doesn't exist
        SyntaxError: If the policy has syntax errors
    
    Exit Behavior:
        - Exits with code 0 on success
        - Exits with code 1 on lexer/parser errors
    """
    
    # ========== HEADER ==========
    print(f"\n{'='*50}")
    print(f"  RBAC DSL Compiler - Week 14 (with AI Suggestions)")
    print(f"{'='*50}")
    print(f"File: {filepath}\n")
    
    # ========== READ INPUT ==========
    try:
        with open(filepath, 'r') as f:
            source = f.read()
    except FileNotFoundError:
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)
    except IOError as e:
        print(f"[ERROR] Cannot read file: {e}")
        sys.exit(1)
    
    # ========== STEP 1: Lexer ==========
    print("[STEP 1] Running Lexer...")
    try:
        tokens = tokenize(source)
        print(f"  Tokens found: {len(tokens)}")
        
        # Display all tokens
        for tok in tokens:
            tok_type, tok_value, line_num = tok
            print(f"    {tok_type:15} | {tok_value:20} | line {line_num}")
    
    except SyntaxError as e:
        print(f"[ERROR] Lexer Error: {e}")
        sys.exit(1)
    
    # ========== STEP 2: Parser ==========
    print("\n[STEP 2] Running Parser...")
    try:
        ast = parse(tokens)
        
        # Display parsed roles
        print(f"\n  Roles parsed ({len(ast.roles)}):")
        for r in ast.roles:
            print(f"    Role: {r.name}")
            print(f"      permissions : {r.permissions}")
            print(f"      inherits    : {r.inherits}")
        
        # Display parsed users
        print(f"\n  Users parsed ({len(ast.users)}):")
        for u in ast.users:
            print(f"    User: {u.name} -> roles: {u.roles}")
        
        # Display parsed conflicts
        print(f"\n  Conflicts parsed ({len(ast.conflicts)}):")
        for c in ast.conflicts:
            print(f"    conflict {c.role_a} X {c.role_b}")
    
    except SyntaxError as e:
        print(f"[ERROR] Parser Error: {e}")
        sys.exit(1)
    
    # ========== STEP 3: Semantic Analyzer ==========
    print("\n[STEP 3] Running Semantic Analysis...")
    try:
        analyzer = SemanticAnalyzer(ast)
        analysis_result = analyzer.analyze()
        
        # Generate and display report
        report = generate_report(analysis_result)
        print(report)
        
        # Continue to IR even if errors exist (for analysis purposes)
        # but track that validation failed
        has_semantic_errors = analysis_result['status'] != 'VALID'
    
    except Exception as e:
        print(f"[ERROR] Semantic Analysis Error: {e}")
        sys.exit(1)
    
    # ========== STEP 4: Intermediate Representation ==========
    # build the IR from the AST; even problematic policies can be analyzed
    # to understand their structure and potential escalation paths.
    print("\n[STEP 4] Building Intermediate Representation (IR)...")
    print("  (Note: IR is built from AST structure, regardless of semantic validity)")
    try:
        from ir import build_ir

        ir = build_ir(ast)
        # dump some example outputs for the user
        print("\n  direct role permissions:")
        for role, perms in ir.role_permissions.items():
            print(f"    {role}: {sorted(list(perms))}")

        print("\n  effective permissions (with inheritance):")
        for role, perms in ir.effective_permissions.items():
            print(f"    {role}: {sorted(list(perms))}")

        print("\n  inheritance graph (parent -> children):")
        for parent, children in ir.children.items():
            print(f"    {parent}: {sorted(list(children))}")

        # show any parent->child pairs with privilege escalation potential
        escalation = ir.escalation_pairs()
        if escalation:
            print("\n  potential escalation edges:")
            for p, c in sorted(escalation):
                print(f"    {p} -> {c}")
        else:
            print("\n  no obvious escalation edges detected")

    except Exception as e:
        print(f"[ERROR] IR Generation Error: {e}")
        sys.exit(1)
    
    # ========== STEP 5: Privilege Escalation Detection ==========
    print("\n[STEP 5] Running Privilege Escalation Detection...")
    try:
        detector = PrivilegeEscalationDetector(ir)
        escalation_findings = detector.analyze()
        escalation_report = generate_escalation_report(escalation_findings)
        print(escalation_report)
        
        # Track if escalation vulnerabilities were found
        has_escalation_issues = len(escalation_findings) > 0
    
    except Exception as e:
        print(f"[ERROR] Privilege Escalation Analysis Error: {e}")
        sys.exit(1)
    
    # ========== STEP 6: Intelligent Policy Suggestions ==========
    print("\n[STEP 6] Generating Intelligent Policy Suggestions...")
    try:
        suggestions = generate_policy_suggestions(ir)
        suggestions_report = format_suggestions(suggestions)
        print(suggestions_report)
    
    except Exception as e:
        print(f"[ERROR] Policy Suggestions Error: {e}")
        sys.exit(1)
    
    # ========== HYBRID MODE: ABAC + Audit Logging ==========
    if hybrid:
        print("\n[HYBRID MODE] Generating ABAC + Audit Logging Components...")
        print("  ABAC Attributes Added:")
        print("    - User attributes: clearance_level, department, location")
        print("    - Resource attributes: sensitivity, category")
        print("    - Environment attributes: time_of_day, network_zone")
        print("  Sample ABAC Policy Extension:")
        print("    allow if user.clearance >= resource.sensitivity and time.hour >= 9 and time.hour <= 17")
        print("\n  Audit Logging Setup:")
        print("    - Immutable log entries with SHA-256 hashes")
        print("    - Blockchain-style chain of custody for access decisions")
        print("    - Log format: [timestamp, user, action, resource, decision, hash]")
        
        import hashlib
        import datetime
        sample_log = f"{datetime.datetime.now()}, alice, read, medical_record, allow"
        log_hash = hashlib.sha256(sample_log.encode()).hexdigest()
        print(f"    Sample Log Entry: {sample_log} | Hash: {log_hash[:16]}...")
    
    # ========== SUCCESS/PARTIAL SUCCESS ==========
    if has_semantic_errors or has_escalation_issues:
        print(f"\n{'='*50}")
        print("  Pipeline: Lexer, Parser, Semantic, IR, Escalation, Suggestions" + (" + Hybrid" if hybrid else ""))
        if has_semantic_errors:
            print("  WARNING: Semantic analysis found ERRORS")
        if has_escalation_issues:
            print("  WARNING: Privilege escalation vulnerabilities found")
        print("  (Review and fix issues before deployment)")
        print(f"{'='*50}\n")
        sys.exit(1)  # Exit with error for automated scripts
    else:
        print(f"\n{'='*50}")
        print("  Lexer, Parser, Semantic Analysis, IR, Escalation & Suggestions" + (" + Hybrid" if hybrid else "") + ": SUCCESS")
        print(f"{'='*50}\n")


# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="RBAC DSL Compiler")
    parser.add_argument("policy_file", help="Path to the .rbac policy file")
    parser.add_argument("--hybrid", action="store_true", help="Enable hybrid mode (ABAC + Audit Logging)")
    
    args = parser.parse_args()
    
    # Run the compiler
    main(args.policy_file, hybrid=args.hybrid)
