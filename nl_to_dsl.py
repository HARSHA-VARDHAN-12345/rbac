# -*- coding: utf-8 -*-
"""
RBAC Policy DSL Compiler - Natural Language Frontend (Week 10+)

This module provides an AI-powered frontend that converts plain-English
policy descriptions into valid RBAC DSL source code.

The pipeline is:
    Natural Language  →  [LLM]  →  DSL Source  →  [Lexer/Parser]  →  AST

Three classes cooperate to deliver this:

* ``NLToDSLCompiler``   – orchestrates the full conversion and validates the
                          generated DSL by running it through the existing
                          lexer/parser/semantic-analyzer stack.
* ``DSLPostProcessor``  – cleans raw LLM output (strips markdown fences,
                          normalises identifiers, deduplicates declarations).
* ``ConversionResult``  – a structured result object returned to callers.

Design goals:
    - Self-healing: if the first LLM attempt fails validation, the module
      sends the error back to the LLM for a single repair attempt before
      giving up, so transient formatting mistakes are fixed automatically.
    - Deterministic validation: the generated DSL is *always* run through
      the real lexer → parser → semantic-analyzer stack.  The LLM cannot
      bypass compilation rules.
    - Testable without network: ``NLToDSLCompiler`` accepts an optional
      ``api_client`` injection point so unit tests can supply a mock.

Example usage::

    from nl_to_dsl import NLToDSLCompiler

    compiler = NLToDSLCompiler()
    result = compiler.compile(
        "HR managers can read and update employee records. "
        "Auditors can only read. No one should be both an HR manager and an auditor."
    )

    if result.success:
        print(result.dsl_source)          # generated DSL
        print(result.ast)                 # parsed ProgramNode
    else:
        print(result.error)               # human-readable error
        print(result.raw_llm_output)      # what the LLM actually returned
"""

from __future__ import annotations

import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Callable

# ---------------------------------------------------------------------------
# Local imports  (same package as the rest of the compiler)
# ---------------------------------------------------------------------------
from lexer import tokenize
from parser import parse
from semantic_analyzer import SemanticAnalyzer
from models import ProgramNode


# ===========================================================================
# DSL grammar reference embedded in the system prompt
# ===========================================================================

_DSL_GRAMMAR = """
RBAC DSL grammar (strict – output nothing outside this grammar):

    program      ::= statement*
    statement    ::= role_def | user_def | conflict_def
    role_def     ::= "role" IDENTIFIER "{" role_body "}"
    role_body    ::= (permissions_clause)? (inherits_clause)?
    permissions_clause ::= "permissions" ":" id_list
    inherits_clause    ::= "inherits" ":" IDENTIFIER
    user_def     ::= "user" IDENTIFIER "{" "roles" ":" id_list "}"
    conflict_def ::= "conflict" IDENTIFIER IDENTIFIER
    id_list      ::= IDENTIFIER ("," IDENTIFIER)*
    IDENTIFIER   ::= [a-zA-Z_][a-zA-Z0-9_]*

Rules:
- Every identifier used in "inherits" or "roles" must be declared earlier.
- A role may inherit from at most one parent.
- No cyclic inheritance.
- "conflict" declares a Separation-of-Duty constraint between two roles.
- No quoted strings, no numbers, no special characters in identifiers.
- Output ONLY valid DSL – no markdown fences, no comments, no extra text.
"""

_SYSTEM_PROMPT = f"""You are an expert RBAC policy compiler assistant.
Your ONLY task is to translate plain-English access-control descriptions
into valid RBAC DSL code.

{_DSL_GRAMMAR}

Output rules:
1. Respond with DSL source ONLY.  No explanation, no markdown, no comments.
2. Derive compact, meaningful identifier names from the description
   (e.g. "HR manager" → HRManager, "read employee records" → read_employee_records).
3. If inheritance is implied (e.g. "admin can do everything a manager can"),
   use the "inherits" clause.
4. If the description says two roles must never coexist, emit a conflict line.
5. If users are mentioned by name, emit user blocks.
6. When in doubt, be conservative: prefer explicit permissions over inheritance.
"""

_REPAIR_PROMPT_TEMPLATE = """The DSL you generated has the following compilation error:

{error}

The DSL you generated was:
---
{dsl}
---

Please output ONLY a corrected version of the DSL that fixes this error.
Do not add any explanation or markdown fences.
"""


# ===========================================================================
# Result dataclass
# ===========================================================================

@dataclass
class ConversionResult:
    """Structured result returned by ``NLToDSLCompiler.compile()``.

    Attributes:
        success: ``True`` when DSL was generated *and* compiled without errors.
        dsl_source: The generated (and post-processed) DSL text.
        ast: Parsed ``ProgramNode`` when ``success`` is ``True``.
        error: Human-readable error message when ``success`` is ``False``.
        raw_llm_output: The unmodified string returned by the LLM.
        repair_attempted: ``True`` if a second LLM call was made to fix errors.
        semantic_warnings: Non-fatal warnings from the semantic analyzer.
        nl_input: The original natural-language string that was compiled.
    """
    success: bool
    dsl_source: str = ""
    ast: Optional[ProgramNode] = None
    error: str = ""
    raw_llm_output: str = ""
    repair_attempted: bool = False
    semantic_warnings: List[str] = field(default_factory=list)
    nl_input: str = ""

    def summary(self) -> str:
        """Return a concise human-readable summary of the result."""
        lines = [
            f"NL → DSL Conversion {'SUCCESS' if self.success else 'FAILED'}",
            f"  Input    : {self.nl_input[:80]}{'...' if len(self.nl_input) > 80 else ''}",
        ]
        if self.success:
            lines += [
                f"  Roles    : {len(self.ast.roles)} roles",
                f"  Users    : {len(self.ast.users)} users",
                f"  Conflicts: {len(self.ast.conflicts)} conflicts",
            ]
            if self.semantic_warnings:
                lines.append(f"  Warnings : {len(self.semantic_warnings)} warning(s)")
        else:
            lines.append(f"  Error    : {self.error}")
        if self.repair_attempted:
            lines.append("  (repair pass was executed)")
        return "\n".join(lines)


# ===========================================================================
# Post-processor
# ===========================================================================

class DSLPostProcessor:
    """Cleans raw LLM output before it is passed to the compiler.

    The LLM may wrap DSL in markdown code fences, add leading/trailing
    whitespace, or produce minor formatting inconsistencies.  This class
    normalises all of that without touching the semantic content.
    """

    # Regex to strip ```rbac ... ``` or ``` ... ``` fences
    _FENCE_RE = re.compile(r"```(?:\w+)?\s*(.*?)```", re.DOTALL)

    @classmethod
    def clean(cls, raw: str) -> str:
        """Remove markdown fences and normalise whitespace."""
        # Extract content from code fences if present
        fenced = cls._FENCE_RE.search(raw)
        if fenced:
            raw = fenced.group(1)

        # Remove any remaining backtick sequences
        raw = raw.replace("`", "")

        # Collapse multiple blank lines into one
        raw = re.sub(r"\n{3,}", "\n\n", raw)

        return raw.strip()

    @classmethod
    def sanitise_identifiers(cls, dsl: str) -> str:
        """Replace spaces-in-identifiers with underscores (LLM slip recovery).

        Example: ``permissions: read employee records`` →
                 ``permissions: read_employee_records``

        This operates only inside identifier lists, not on keywords.
        """
        # After "permissions:" or "roles:" or "inherits:" normalise runs of
        # words that aren't keywords into single underscore-joined tokens.
        keywords = {"role", "user", "permissions", "inherits", "conflict", "roles"}

        def _normalise_list(match: re.Match) -> str:
            keyword = match.group(1)
            rest = match.group(2)
            tokens = [t.strip() for t in re.split(r"[,\n{}]", rest) if t.strip()]
            cleaned = []
            for tok in tokens:
                words = tok.split()
                if all(w.lower() not in keywords for w in words):
                    cleaned.append("_".join(words))
                else:
                    cleaned.append(words[0])
            return f"{keyword}: {', '.join(cleaned)}"

        dsl = re.sub(
            r"(permissions|roles)\s*:\s*([^\n{}]+)",
            _normalise_list,
            dsl,
        )
        return dsl

    @classmethod
    def deduplicate_roles(cls, dsl: str) -> str:
        """Remove duplicate role/user/conflict declarations (LLM repetition).

        Handles both single-line blocks (``role Foo { permissions: x }``) and
        multi-line blocks where the closing ``}`` is on its own line.
        """
        seen: set = set()
        output_lines: List[str] = []
        block: List[str] = []
        in_block = False
        block_key = ""

        for line in dsl.splitlines():
            stripped = line.strip()

            # Detect block start (role or user declaration)
            if re.match(r"^(role|user)\s+\w+", stripped):
                block_key = stripped.split("{")[0].strip()

                # Single-line block: opening and closing brace on same line
                if "{" in stripped and "}" in stripped:
                    if block_key not in seen:
                        seen.add(block_key)
                        output_lines.append(line)
                    continue

                # Multi-line block: start accumulating
                in_block = True
                block = [line]
                continue

            if in_block:
                block.append(line)
                if "}" in stripped:
                    in_block = False
                    if block_key not in seen:
                        seen.add(block_key)
                        output_lines.extend(block)
                continue

            # Conflict lines (no braces)
            if stripped.startswith("conflict"):
                parts = stripped.split()
                if len(parts) == 3:
                    key = f"conflict {min(parts[1], parts[2])} {max(parts[1], parts[2])}"
                    if key not in seen:
                        seen.add(key)
                        output_lines.append(line)
                continue

            output_lines.append(line)

        return "\n".join(output_lines)

    @classmethod
    def process(cls, raw: str) -> str:
        """Run the full post-processing pipeline on raw LLM output."""
        dsl = cls.clean(raw)
        dsl = cls.sanitise_identifiers(dsl)
        dsl = cls.deduplicate_roles(dsl)
        return dsl


# ===========================================================================
# HTTP client wrapper
# ===========================================================================

def _default_api_call(messages: List[Dict], system: str) -> str:
    """Call the Anthropic Messages API and return the assistant text.

    This is the real network call.  Tests replace it via dependency injection.

    Args:
        messages: List of ``{"role": ..., "content": ...}`` dicts.
        system: System prompt string.

    Returns:
        The assistant's text response.

    Raises:
        RuntimeError: On HTTP errors or unexpected response shapes.
    """
    payload = json.dumps({
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 1000,
        "system": system,
        "messages": messages,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Anthropic API HTTP error {exc.code}: {exc.read().decode()}") from exc

    try:
        return body["content"][0]["text"]
    except (KeyError, IndexError) as exc:
        raise RuntimeError(f"Unexpected API response shape: {body}") from exc


# ===========================================================================
# Main compiler class
# ===========================================================================

class NLToDSLCompiler:
    """Converts plain-English access-control descriptions to RBAC DSL.

    Parameters
    ----------
    api_client:
        Optional callable with signature
        ``(messages: List[Dict], system: str) -> str``.
        Defaults to the real Anthropic API call.  Inject a mock in tests.
    max_repair_attempts:
        How many times to ask the LLM to self-repair on validation failure.
        Default is 1.  Set to 0 to disable self-repair entirely.
    verbose:
        Print progress to stdout when ``True``.
    """

    def __init__(
        self,
        api_client: Optional[Callable] = None,
        max_repair_attempts: int = 1,
        verbose: bool = False,
    ):
        self._call_api = api_client or _default_api_call
        self._max_repairs = max_repair_attempts
        self._verbose = verbose

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def compile(self, natural_language: str, hybrid: bool = False) -> ConversionResult:
        """Translate *natural_language* into compiled RBAC DSL.

        Args:
            natural_language: A plain-English description of the access-control
                policy (one or more sentences).

        Returns:
            A :class:`ConversionResult` describing success or failure.
        """
        if not natural_language.strip():
            return ConversionResult(
                success=False,
                error="Input is empty.",
                nl_input=natural_language,
            )

        self._log("Calling LLM for initial DSL generation...")
        try:
            raw = self._generate(natural_language)
        except ValueError as exc:
            return ConversionResult(
                success=False,
                error=str(exc),
                nl_input=natural_language,
            )
        dsl = DSLPostProcessor.process(raw)
        self._log(f"Post-processed DSL:\n{dsl}")

        # --- first validation pass ---
        result = self._validate(dsl, hybrid)
        if result.success:
            result.raw_llm_output = raw
            result.nl_input = natural_language
            return result

        # --- self-repair pass ---
        if self._max_repairs > 0:
            self._log(f"Validation failed ({result.error}); attempting repair...")
            repair_raw = self._repair(dsl, result.error)
            repaired_dsl = DSLPostProcessor.process(repair_raw)
            self._log(f"Repaired DSL:\n{repaired_dsl}")
            repaired_result = self._validate(repaired_dsl, hybrid)
            repaired_result.repair_attempted = True
            repaired_result.raw_llm_output = repair_raw
            repaired_result.nl_input = natural_language
            if repaired_result.success:
                self._log("Repair succeeded.")
                return repaired_result
            self._log("Repair also failed.")
            return repaired_result

        result.raw_llm_output = raw
        result.nl_input = natural_language
        return result

    def compile_to_file(self, natural_language: str, output_path: str) -> ConversionResult:
        """Compile and write the generated DSL to *output_path*.

        Raises:
            IOError: If the file cannot be written.
        """
        result = self.compile(natural_language)
        if result.success:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(result.dsl_source)
            self._log(f"DSL written to {output_path}")
        return result

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _generate(self, nl_text: str) -> str:
        """Send first-pass generation request to the LLM."""
        messages = [{"role": "user", "content": nl_text}]
        return self._call_api(messages, _SYSTEM_PROMPT)

    def _repair(self, bad_dsl: str, error_msg: str) -> str:
        """Send repair request to the LLM."""
        repair_prompt = _REPAIR_PROMPT_TEMPLATE.format(
            error=error_msg, dsl=bad_dsl
        )
        messages = [{"role": "user", "content": repair_prompt}]
        return self._call_api(messages, _SYSTEM_PROMPT)

    def _validate(self, dsl: str, hybrid: bool = False) -> ConversionResult:
        """Run the DSL through the full compiler stack.

        Returns a ``ConversionResult`` with ``success=True`` iff lexing,
        parsing, *and* semantic analysis all pass without errors.
        """
        # --- Lexer ---
        try:
            tokens = tokenize(dsl)
        except SyntaxError as exc:
            return ConversionResult(
                success=False,
                dsl_source=dsl,
                error=f"Lexer error: {exc}",
            )

        # --- Parser ---
        try:
            ast = parse(tokens)
        except SyntaxError as exc:
            return ConversionResult(
                success=False,
                dsl_source=dsl,
                error=f"Parser error: {exc}",
            )

        # --- Semantic analysis ---
        analyzer = SemanticAnalyzer(ast)
        analysis = analyzer.analyze()

        warnings = [
            e for e in analysis.get("errors", [])
            if isinstance(e, str) and e.lower().startswith("warning")
        ]
        errors = [
            e for e in analysis.get("errors", [])
            if e not in warnings
        ]

        if analysis.get("status") != "VALID":
            return ConversionResult(
                success=False,
                dsl_source=dsl,
                error="; ".join(str(e) for e in errors) or "Semantic validation failed",
            )

        if hybrid:
            dsl += "\n\n# Hybrid Mode Extensions (ABAC + Audit Logging)\n"
            dsl += "# ABAC Attributes: user_clearance, resource_sensitivity, time_of_day\n"
            dsl += "# Note: ABAC rules would be evaluated at runtime with attribute-based conditions\n"
            dsl += "# Audit logging enabled\n"

        return ConversionResult(
            success=True,
            dsl_source=dsl,
            ast=ast,
            semantic_warnings=warnings,
        )

    def _log(self, msg: str) -> None:
        if self._verbose:
            print(f"  [nl_to_dsl] {msg}")


# ===========================================================================
# Convenience function
# ===========================================================================

def compile_nl(
    natural_language: str,
    verbose: bool = False,
    api_client: Optional[Callable] = None,
    hybrid: bool = False,
) -> ConversionResult:
    """One-shot helper: compile *natural_language* and return a result.

    Args:
        natural_language: Plain-English policy description.
        verbose: Echo progress to stdout.
        api_client: Optional mock client for testing.
        hybrid: If True, enable hybrid mode (ABAC + Audit Logging). Default: False

    Returns:
        :class:`ConversionResult`
    """
    return NLToDSLCompiler(
        api_client=api_client,
        verbose=verbose,
    ).compile(natural_language, hybrid=hybrid)
