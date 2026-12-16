# typesec (Python)

Type-level security for AI agents: an OxCaml policy core (RBAC / ODRL / graph)
behind a deny-by-default tool-call guard that speaks the wire shapes of
OpenAI, Anthropic, LangChain, Pydantic AI, and MCP.

```python
from typesec import ToolGate, guard

gate = ToolGate.from_file("policy.yaml", [
    {"tool": "read_report", "action": "read", "resource": "reports/unspecified",
     "resource_arg": "report"},
])

result = guard(gate, "agent:analyst", completion.model_dump(), "openai")
for call in result.allowed:
    ...  # run the tool
messages.extend(result.denials)  # framework-shaped refusals for blocked calls
```

Per-SDK helpers live in `typesec.adapters.{openai,anthropic,langchain,
pydantic_ai,mcp}`. Tools without a declared binding are **denied by default**;
bindings can scope the resource per call (`resource_arg`), require arguments,
and constrain argument values with globs.

The native layer is the OxCaml runtime (`oxcaml/` in the repository), loaded
with `ctypes`. Install with `pip install typesec`. Source builds require
the `5.4.0+ox` opam switch with Dune 3.22+ and re. Set `TYPESEC_OPAM_SWITCH`
to select another OxCaml switch. Build from source with `pip install crates/typesec-python` from
a checkout of the
[typesec repository](https://github.com/querygraph/typesec); the full guide is
`docs/agent-interop.md` there.
