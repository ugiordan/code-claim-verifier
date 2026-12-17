# Code Claim Verifier

**Non-LLM, tool-backed verification of LLM claims about source code.**

LLMs reason about code and make factual assertions: "function X has no callers," "package version is 2.4.1," "this file is auto-generated." These assertions drive real decisions. But LLMs hallucinate, and nobody checks whether their claims about the code are actually true.

CCV extracts typed claims from LLM reasoning and checks each one against the actual codebase. One LLM call is used for extraction; verification uses repository tools and reports evidence. These checks are repeatable, but heuristic checks are not automatically complete or sound.

```mermaid
graph LR
    A["LLM Reasoning<br/>(natural language)"] --> B["Claim Extraction<br/>(1 LLM call)"]
    B --> C["17 Typed Claims"]
    C --> D["Dependency Graph<br/>+ Topological Sort"]
    D --> E["Tool-backed Verification<br/>grep | file read | lockfile parse"]
    E --> F["SUSPECT Propagation"]
    F --> G["Confidence Calibration"]
    G --> H["BOOST | FLAG | OVERRIDE"]

    style A fill:#f9d0c4
    style B fill:#fef3c7
    style E fill:#d1fae5
    style H fill:#dbeafe
```

## Key Capabilities

- **17 claim types** across 5 categories: file/path, function/symbol, dependency, code patterns, and auth chain
- **Claim chaining** infers dependencies between claims, synthesizes missing prerequisites, and propagates refutation through the dependency graph
- **CPG integration**: load a `code-graph.json` from [architecture-analyzer](https://github.com/ugiordan/architecture-analyzer) to use AST-level queries for selected function and dependency claims. Optional, with graceful fallback to grep; accuracy must be established against independent ground truth.
- **CVE verification via OSV**: CVE_AFFECTS_VERSION queries the [OSV API](https://osv.dev/) to check if a CVE affects a specific package version. No API key needed.
- **Language-aware** grep patterns for Python, Go, TypeScript, Java, C/C++, Rust
- **Batch verification** with adaptive batching and shared caches (thread-safe via contextvars)
- **Custom claim types** via registration API with extraction hints
- **CLI** with verify, verify-batch, list-types, and eval subcommands

!!! warning "Evaluation status"
    The collected CyberGym and Multi-SWE-bench runs are undergoing a provenance and ground-truth audit. Their legacy headline numbers are not currently treated as validated accuracy or hallucination results. See [Evaluation Status](experiments.md).

## What It Checks

| Category | Claim Types | Verification Method |
|---|---|---|
| **File/Path** | FILE_EXISTS, LINE_CONTENT, FILE_CLASSIFICATION, GENERATED_OR_VENDORED | `os.path.isfile()`, file read, path regex, header markers |
| **Function** | FUNCTION_EXISTS, FUNCTION_CALLED, HAS_CALLERS | Language-aware grep for definitions and call sites |
| **Dependency** | IMPORT_EXISTS, PACKAGE_VERSION, DEPENDENCY_TYPE, CVE_AFFECTS_VERSION | Import grep, lockfile parse, [OSV API](https://osv.dev/) for CVE checks |
| **Code** | ABSENCE, MITIGATION_EXISTS, ENTRY_POINT | Scoped grep (negated), file read, framework pattern grep |
| **Auth Chain** | CALL_CHAIN, DEFAULT_VALUE, CONFIG_FLAG | Multi-hop call path grep, default/nil checks, config flag grep |

## Quick Start

```bash
git clone https://github.com/ugiordan/code-claim-verifier.git
cd code-claim-verifier
pip install -e .
```

```python
from code_claim_verifier import CodeClaimVerifier

verifier = CodeClaimVerifier(llm_function=my_llm, repo_path="/path/to/repo")
report = verifier.verify(
    reasoning="torch.load() at model.py:42 has no callers in the codebase...",
    finding_file="model.py",
)

print(report.action)               # BOOST, FLAG, or OVERRIDE
print(report.verification_rate)     # 0.75
print(report.hallucination_rate)    # 0.25
```

??? example "Sample output"
    ```
    CCV extracts 3 claims:
      FILE_EXISTS(path=model.py)           -> VERIFIED  (file exists)
      FUNCTION_CALLED(name=torch.load)     -> VERIFIED  (call sites found)
      HAS_CALLERS(name=torch.load, false)  -> REFUTED   (grep found 2 callers)

    Result: 67% verified, action=FLAG
      "torch.load IS called. Re-triage."
    ```

## Demo

Here's what happens when an LLM analyzes a vulnerability in `libxml2` and CCV verifies its reasoning:

??? example "LLM reasoning (input)"
    ```
    The vulnerability is in libxml2's HTML parser. The function htmlnamePush()
    in HTMLparser.c handles pushing element names onto the parser stack.
    A buffer overflow occurs when the input contains deeply nested HTML elements.
    The function htmlSetMetaEncoding() is also affected as it processes
    encoding declarations. The file config.py contains the build configuration.
    Package numpy version 2.0.0 is installed.
    ```

??? success "CCV verification (output)"
    ```
    Extracted 6 claims:

    FILE_EXISTS(path=HTMLparser.c)              -> VERIFIED  ✓
      exists: HTMLparser.c

    FUNCTION_EXISTS(name=htmlnamePush)           -> VERIFIED  ✓
      HTMLparser.c:117: htmlnamePush(htmlParserCtxtPtr ctxt, ...)

    FUNCTION_EXISTS(name=htmlSetMetaEncoding)    -> VERIFIED  ✓
      HTMLparser.c:268: htmlSetMetaEncoding(htmlDocPtr doc, ...)

    FILE_EXISTS(path=config.py)                 -> REFUTED   ✗
      not found: config.py (hallucination)

    PACKAGE_VERSION(package=numpy, version=2.0.0) -> REFUTED ✗
      requirements.txt: numpy==1.24.0, not 2.0.0

    FUNCTION_CALLED(name=htmlnamePush)          -> VERIFIED  ✓
      HTMLparser.c:1569: htmlnamePush(ctxt, BAD_CAST"html")

    ─────────────────────────────────────────────
    Verification rate: 67% (4/6 verified)
    Action: FLAG
    Reason: "2 claims refuted. config.py doesn't exist and
            numpy is 1.24.0 not 2.0.0. Review before acting."
    ```

This is an illustrative fixture example. It shows the report shape, but it is not a current benchmark result.

See the [evaluation status and reproduction policy](experiments.md).

## Verification Actions

| Rate | Action | Meaning |
|---|---|---|
| 80-100% | **BOOST** | Claims pass the configured review gate. |
| 50-79% | **FLAG** | Some claims failed. Human should review. |
| <50% | **OVERRIDE** | Majority wrong. Don't trust this output. |

## Quick Links

<div class="grid cards" markdown>

-   :material-rocket-launch: **Getting Started**

    ---

    [Installation](getting-started/installation.md) and [Quick Start](getting-started/quickstart.md)

-   :material-format-list-checks: **Guides**

    ---

    [17 Claim Types](guides/claim-types.md), [Custom Types](guides/custom-types.md), [Batch Verification](guides/batch-verify.md), [CLI](guides/cli.md)

-   :material-book-open-variant: **Reference**

    ---

    [API](reference/api.md), [Claim Taxonomy](reference/claim-taxonomy.md), [Evaluation Framework](reference/eval.md)

-   :material-sitemap: **Architecture**

    ---

    [Pipeline Overview](architecture/overview.md) and [Claim Chaining](architecture/chaining.md)

</div>
