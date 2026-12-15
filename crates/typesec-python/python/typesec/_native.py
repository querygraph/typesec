"""The native layer of :mod:`typesec`, backed by the OxCaml runtime.

This module replaces the former PyO3 extension with a thin ``ctypes``
binding to ``typesec_native.so`` (built from ``oxcaml/`` with dune on the
OxCaml switch). Its public surface — :class:`Decision`, :class:`TypesecGate`,
:class:`ToolGate`, :class:`MemoryGate`, :func:`check`, :func:`validate` — keeps
the PyO3 module's signatures, return types, exception classes and messages,
so the rest of the package is unchanged.

The shared object is located, in order, at ``$TYPESEC_NATIVE_LIB``, next to
this file as ``typesec_native.so``, or in the dune build tree of a source
checkout.
"""

from __future__ import annotations

import ctypes
import json
import os
import unicodedata
from pathlib import Path
from typing import Any, Optional

__all__ = ["Decision", "MemoryGate", "ToolGate", "TypesecGate", "check", "validate"]


def _library_path() -> str:
    env = os.environ.get("TYPESEC_NATIVE_LIB")
    if env:
        return env
    here = Path(__file__).resolve().parent
    candidates = [here / "typesec_native.so"]
    for parent in here.parents:
        candidates.append(parent / "oxcaml" / "_build" / "default" / "native" / "typesec_native.so")
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise ImportError(
        "typesec_native.so not found: build it with "
        "`opam exec --switch 5.4.0+ox -- dune build` in oxcaml/, "
        "or set TYPESEC_NATIVE_LIB"
    )


# PyDLL keeps the GIL held across a call; the C side also takes the OCaml
# runtime lock, so calls are serialized either way.
_lib = ctypes.PyDLL(_library_path())
_lib.typesec_call.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
_lib.typesec_call.restype = ctypes.c_void_p
_lib.typesec_free.argtypes = [ctypes.c_void_p]
_lib.typesec_free.restype = None

_ERRORS = {"ValueError": ValueError, "PermissionError": PermissionError}


def _call(op: str, **request: Any) -> Any:
    payload = json.dumps(request).encode("utf-8")
    raw = _lib.typesec_call(op.encode("ascii"), payload)
    try:
        reply = json.loads(ctypes.string_at(raw).decode("utf-8"))
    finally:
        _lib.typesec_free(raw)
    if "err" in reply:
        err = reply["err"]
        raise _ERRORS.get(err["type"], RuntimeError)(err["msg"])
    return reply["ok"]


# ---- argument conversion, as PyO3 extracts (TypeError on a wrong type) ------


def _str(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError(
            f"argument '{name}': '{type(value).__name__}' object cannot be converted to 'PyString'"
        )
    value.encode("utf-8")  # a lone surrogate fails here, as PyO3's &str does
    return value


def _opt_str(name: str, value: Any) -> Optional[str]:
    return None if value is None else _str(name, value)


def _str_map(name: str, value: Any) -> dict:
    if not isinstance(value, dict):
        raise TypeError(f"argument '{name}': '{type(value).__name__}' object cannot be converted to 'PyDict'")
    return {_str(name, k): _str(name, v) for k, v in value.items()}


def _opt_str_map(name: str, value: Any) -> Optional[dict]:
    return None if value is None else _str_map(name, value)


def _str_list(name: str, value: Any) -> list:
    if isinstance(value, str):
        raise TypeError(f"argument '{name}': Can't extract `str` to `Vec`")
    try:
        items = list(value)
    except TypeError:
        raise TypeError(
            f"argument '{name}': '{type(value).__name__}' object cannot be converted to 'Sequence'"
        ) from None
    return [_str(name, item) for item in items]


def _read_policy(path: Any) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except UnicodeDecodeError:
        raise ValueError("failed to read policy: stream did not contain valid UTF-8") from None
    except OSError as err:
        raise ValueError(f"failed to read policy: {err.strerror} (os error {err.errno})") from None


# ---- Decision ---------------------------------------------------------------


def _rust_debug(value: str) -> str:
    """Quote a string the way Rust's ``{:?}`` does."""
    out = ['"']
    for ch in value:
        if ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\0":
            out.append("\\0")
        else:
            category = unicodedata.category(ch)
            if (category[0] in "CZ" and ch != " ") or category in ("Mn", "Me"):
                out.append("\\u{%x}" % ord(ch))
            else:
                out.append(ch)
    out.append('"')
    return "".join(out)


class Decision:
    """The outcome of a policy decision. Immutable."""

    __slots__ = ("_allowed", "_subject", "_action", "_resource", "_reason")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("No constructor defined for Decision")

    @classmethod
    def _make(cls, data: dict) -> "Decision":
        self = object.__new__(cls)
        object.__setattr__(self, "_allowed", data["allowed"])
        object.__setattr__(self, "_subject", data["subject"])
        object.__setattr__(self, "_action", data["action"])
        object.__setattr__(self, "_resource", data["resource"])
        object.__setattr__(self, "_reason", data["reason"])
        return self

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"attribute '{name}' of 'builtins.Decision' objects is not writable")

    allowed = property(lambda self: self._allowed, doc="Whether the request is allowed.")
    subject = property(lambda self: self._subject, doc="The subject the decision is about.")
    action = property(lambda self: self._action, doc="The action that was checked.")
    resource = property(lambda self: self._resource, doc="The resource that was checked.")
    reason = property(lambda self: self._reason, doc="Why the request was denied, if it was.")

    def __repr__(self) -> str:
        verdict = "ALLOW" if self._allowed else "DENY"
        fields = (
            f"Decision({verdict}, subject={_rust_debug(self._subject)}, "
            f"action={_rust_debug(self._action)}, resource={_rust_debug(self._resource)}"
        )
        if self._reason is not None:
            fields += f", reason={_rust_debug(self._reason)}"
        return fields + ")"


# ---- gates --------------------------------------------------------------------


class _Handle:
    __slots__ = ("_handle",)

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None and _lib is not None:
            try:
                _call("free", handle=handle)
            except Exception:
                pass


class TypesecGate(_Handle):
    """A compiled policy answering subject/action/resource decisions."""

    def __init__(self, policy_yaml: str, format: Optional[str] = None) -> None:
        self._handle = _call("gate_new", policy=_str("policy_yaml", policy_yaml), format=_opt_str("format", format))

    @staticmethod
    def from_file(path: str, format: Optional[str] = None) -> "TypesecGate":
        return TypesecGate(_read_policy(_str("path", path)), format)

    def check(self, subject: str, action: str, resource: str, purpose: Optional[str] = None, context: Optional[dict] = None) -> Decision:
        return Decision._make(
            _call("gate_check", handle=self._handle, subject=_str("subject", subject), action=_str("action", action),
                  resource=_str("resource", resource), purpose=_opt_str("purpose", purpose),
                  context=_opt_str_map("context", context))
        )

    def require(self, subject: str, action: str, resource: str, purpose: Optional[str] = None, context: Optional[dict] = None) -> Decision:
        decision = self.check(subject, action, resource, purpose, context)
        if decision.allowed:
            return decision
        raise PermissionError(decision.reason if decision.reason is not None else "access denied")


class ToolGate(_Handle):
    """Deny-by-default guarding of framework tool calls."""

    def __init__(self, policy_yaml: str, tools: list, format: Optional[str] = None) -> None:
        policy = _str("policy_yaml", policy_yaml)
        if isinstance(tools, str):
            raise TypeError("argument 'tools': Can't extract `str` to `Vec`")
        specs = [_str_map("tools", spec) for spec in tools]
        self._handle = _call("tool_new", policy=policy, tools=specs, format=_opt_str("format", format))

    @staticmethod
    def from_file(path: str, tools: list, format: Optional[str] = None) -> "ToolGate":
        return ToolGate(_read_policy(_str("path", path)), tools, format)

    def check_tool(self, subject: str, tool_name: str, arguments_json: Optional[str] = None, purpose: Optional[str] = None, context: Optional[dict] = None) -> Decision:
        return Decision._make(
            _call("tool_check", handle=self._handle, subject=_str("subject", subject), tool=_str("tool_name", tool_name),
                  arguments_json=_opt_str("arguments_json", arguments_json), purpose=_opt_str("purpose", purpose),
                  context=_opt_str_map("context", context))
        )

    def guard_json(self, subject: str, payload_json: str, dialect: str, purpose: Optional[str] = None, context: Optional[dict] = None) -> str:
        return _call("tool_guard", handle=self._handle, subject=_str("subject", subject), payload=_str("payload_json", payload_json),
                     dialect=_str("dialect", dialect), purpose=_opt_str("purpose", purpose), context=_opt_str_map("context", context))

    def filter_tools(self, subject: str, tools_json: str, dialect: str, purpose: Optional[str] = None, context: Optional[dict] = None) -> str:
        return _call("tool_filter", handle=self._handle, subject=_str("subject", subject), tools=_str("tools_json", tools_json),
                     dialect=_str("dialect", dialect), purpose=_opt_str("purpose", purpose), context=_opt_str_map("context", context))


class MemoryGate(_Handle):
    """Capability-secured memory: remember / recall / forget, policy-gated."""

    def __init__(self, policy_yaml: str, format: Optional[str] = None) -> None:
        self._handle = _call("mem_new", policy=_str("policy_yaml", policy_yaml), format=_opt_str("format", format))

    @staticmethod
    def from_file(path: str, format: Optional[str] = None) -> "MemoryGate":
        return MemoryGate(_read_policy(_str("path", path)), format)

    def remember(self, subject: str, space: str, text: str, kind: Optional[str] = None) -> str:
        return _call("mem_remember", handle=self._handle, subject=_str("subject", subject), space=_str("space", space),
                     text=_str("text", text), kind=_opt_str("kind", kind))

    def recall(self, subject: str, space: str, query: Optional[str] = None, clearance: Optional[str] = None, purpose: Optional[str] = None) -> str:
        return _call("mem_recall", handle=self._handle, subject=_str("subject", subject), space=_str("space", space),
                     query=_opt_str("query", query), clearance=_opt_str("clearance", clearance), purpose=_opt_str("purpose", purpose))

    def forget(self, subject: str, space: str, ids: list) -> list:
        return _call("mem_forget", handle=self._handle, subject=_str("subject", subject), space=_str("space", space),
                     ids=_str_list("ids", ids))


def check(policy_yaml: str, subject: str, action: str, resource: str, format: Optional[str] = None, purpose: Optional[str] = None, context: Optional[dict] = None) -> Decision:
    """Compile ``policy_yaml`` and decide one request."""
    return Decision._make(
        _call("check", policy=_str("policy_yaml", policy_yaml), subject=_str("subject", subject), action=_str("action", action),
              resource=_str("resource", resource), format=_opt_str("format", format), purpose=_opt_str("purpose", purpose),
              context=_opt_str_map("context", context))
    )


def validate(policy_yaml: str, format: Optional[str] = None) -> None:
    """Compile ``policy_yaml``; raise :class:`ValueError` if it does not load."""
    _call("validate", policy=_str("policy_yaml", policy_yaml), format=_opt_str("format", format))
