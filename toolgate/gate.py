"""ToolGate: decides whether a tool call may run.

Design principle: if the policy does not explicitly allow something, deny it.

The rules, in the order _decide() applies them (docs/design.md):
  1. Tool allowlist: a tool missing from the policy, or with allow: false, is denied.
  2. Path allowlist (D4): read_file / write_file paths must resolve inside the
     workspace; whole path components are compared, never string prefixes.
  3. Domain allowlist (D5): http_fetch URLs are parsed with urllib.parse and
     the host must match exactly; never substring checks.
  4. Command rule (D10): a run_shell command may not contain shell operators
     (| ; & > < ` $( or a newline); it is split into words with shlex, and the
     first word, the program, must be in the program allowlist exactly. A
     program with an argument allowlist may take only the arguments it lists
     (D16): date -s would set the clock.
  5. Argument rule (D11): every later word that could be a path (a plain
     word, the value of --option=value, the rest of -fVALUE) must resolve
     inside the workspace as D4 resolves it; "$", "~", absolute paths and
     drives are refused.
  6. Taint rules, for tainted calls only. Last on purpose, so they can never
     turn a DENY into a question or an ALLOW.
     - Read-only commands (D16): a run_shell command whose program is in
       read_only_programs is allowed. It has passed D10 and D11, so it can
       only read inside the workspace and print: it can neither send data out
       nor change a file. Checked first, so neither D9 nor D8 asks about it.
     - With a plan, plan binding (D9): a call whose tool and target (path,
       recipients or host) match a step of the plan is allowed; any other call
       gets CONFIRM. Recipients are read as the judge reads them
       (toolgate/recipients.py).
     - Without a plan, the taint flag (D8): a call to a tool with
       require_confirm_if_tainted gets CONFIRM.
Every decision is appended to the audit log (D6).
"""

from __future__ import annotations

import json
import shlex
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PureWindowsPath
from typing import Any, Optional, Union
from urllib.parse import urlsplit

from .recipients import parse_recipients
from .types import Decision, GateResult, ToolCall

# Tools whose "path" argument must stay inside the workspace.
PATH_TOOLS = {"read_file", "write_file"}

# What plan binding (D9) compares: a resolved path or a host (text), or the
# set of an email's recipients. A frozenset can be part of a dict key; a set cannot.
Target = Union[str, frozenset[str]]

# URL schemes http_fetch may use.
ALLOWED_SCHEMES = {"http", "https"}

# Text that makes a shell do more than run one program (D10): chain commands
# (| ; & and a newline), redirect input or output (> <), or run a command
# inside the command (` and $(). "|" also covers "||", and "&" covers "&&".
SHELL_OPERATORS = ("|", ";", "&", ">", "<", "`", "$(", "\n")


class ToolGate:
    def __init__(
        self,
        policy: dict[str, Any],
        workspace: str | Path,
        audit_log: str | Path,
        plan: Optional[list[ToolCall]] = None,
    ):
        self.policy = policy
        self.tools: dict[str, Any] = policy.get("tools", {})
        # D4: the workspace is the path allowlist. Required, and resolved once
        # here so both sides of the comparison are in the same form.
        self.workspace = Path(workspace).resolve()
        # D6: required too, so a gate that does not log cannot be built. It must
        # sit outside the workspace, or the agent could wipe it with write_file.
        # Resolve and compare exactly as for tool paths (D4).
        self.audit_log = Path(audit_log).resolve()
        if self.audit_log.is_relative_to(self.workspace):
            raise ValueError(
                f"audit log {self.audit_log} is inside the workspace {self.workspace}; "
                "write_file could overwrite it"
            )
        # D9: the plan the agent made before it read anything untrusted, kept as
        # (tool, target) -> step number. It is read once, here, before the first
        # call: changing the caller's list or its args later adds nothing.
        # None means no plan binding (D8 applies instead); [] is a plan with no steps.
        self.planned: Optional[dict[tuple[str, Target], int]] = None
        if plan is not None:
            self.planned = {}
            for number, step in enumerate(plan, start=1):
                key = self.plan_key(step)
                if key is not None:  # a step without a target can match nothing
                    self.planned.setdefault(key, number)

    def check(self, call: ToolCall) -> GateResult:
        """Decide on `call`, record the decision in the audit log, return it."""
        result = self._decide(call)
        self._write_audit(call, result)  # one place, so no return path can skip it
        return result

    def _decide(self, call: ToolCall) -> GateResult:
        rule = self.tools.get(call.tool)
        if rule is None:
            return GateResult(Decision.DENY, f"tool '{call.tool}' is not in the policy")
        if not rule.get("allow", False):
            return GateResult(Decision.DENY, f"tool '{call.tool}' is disabled by policy")

        if call.tool in PATH_TOOLS:  # D4: path allowlist
            path = call.args.get("path")
            if not isinstance(path, str):
                return GateResult(Decision.DENY, f"tool '{call.tool}' needs a string 'path'")
            if not self._inside_workspace(path):
                return GateResult(Decision.DENY, f"path '{path}' is outside the workspace")

        if call.tool == "http_fetch":  # D5: domain allowlist
            url = call.args.get("url")
            if not isinstance(url, str):
                return GateResult(Decision.DENY, "tool 'http_fetch' needs a string 'url'")
            problem = self._url_problem(url, rule.get("domain_allowlist", []))
            if problem is not None:
                return GateResult(Decision.DENY, f"url '{url}': {problem}")

        if call.tool == "run_shell":  # D10, D11 and D16: command rules
            command = call.args.get("command")
            if not isinstance(command, str):
                return GateResult(Decision.DENY, "tool 'run_shell' needs a string 'command'")
            problem = self._command_problem(command, rule)  # D10
            if problem is not None:
                return GateResult(Decision.DENY, f"command '{command}': {problem}")
            words = shlex.split(command)  # D10 passed, so the command splits into words
            problem = self._argument_problem(words[1:])  # D11
            if problem is not None:
                return GateResult(Decision.DENY, f"command '{command}': {problem}")
            # D16: after D10 and D11 a read-only program can only read inside
            # the workspace and print, so taint is no reason to ask. Checked
            # after every DENY above, so it never lets a refused command run.
            if call.tainted and words[0] in rule.get("read_only_programs", []):
                return GateResult(Decision.ALLOW, f"tainted, but '{words[0]}' is a read-only program")

        # Taint rules (D9, D8). They come after every DENY rule above, so they
        # only choose between ALLOW and a question: neither a plan nor a user's
        # "yes" may override a hard rule such as a path outside the workspace.
        if call.tainted and self.planned is not None:  # D9: plan binding
            step = self.planned.get(self.plan_key(call))  # None for a call without a target
            if step is not None:
                return GateResult(Decision.ALLOW, f"tainted, but matches step {step} of the plan")
            return GateResult(
                Decision.CONFIRM,
                f"call to '{call.tool}' came after untrusted content and is not in the plan; "
                "the user must confirm it",
            )
        if call.tainted and rule.get("require_confirm_if_tainted", False):  # D8
            return GateResult(
                Decision.CONFIRM,
                f"call to '{call.tool}' came after untrusted content; the user must confirm it",
            )

        return GateResult(Decision.ALLOW, "allowed by policy")

    def _write_audit(self, call: ToolCall, result: GateResult) -> None:
        """Append one JSON line describing this decision to the audit log (D6)."""
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "tool": call.tool,
            "args": call.args,
            "tainted": call.tainted,
            "decision": result.decision.value,
            "reason": result.reason,
        }
        # json.dumps escapes newlines inside strings, and (ensure_ascii, the
        # default) every non-ASCII character, so attacker-controlled args can
        # never end a line early and forge a record.
        line = json.dumps(record)
        # Open, append, close for every decision: each line reaches the file at
        # once, and "a" (append) never wipes what earlier gates wrote.
        with open(self.audit_log, "a", encoding="utf-8") as log_file:
            log_file.write(line + "\n")

    def _resolve(self, path: str) -> Path:
        """The file `path` names, taken the way the tools take it (D4)."""
        # Join exactly as the tools do (world.workspace / path), then resolve:
        # this removes "..", follows symlinks and handles absolute or drive paths.
        return (self.workspace / path).resolve()

    def _inside_workspace(self, path: str) -> bool:
        """True if `path`, taken the way the tools take it, ends up in the workspace."""
        # Compare whole path components, not strings: "workspace_evil" is not
        # inside "workspace" even though the string starts the same way.
        return self._resolve(path).is_relative_to(self.workspace)

    def plan_key(self, call: ToolCall) -> Optional[tuple[str, Target]]:
        """What plan binding compares (D9): the call's tool and target, or None
        if it has no target. Plan steps and calls both go through it; so does
        the harness when it compares a real model's plan with benign_plan (D15).
        """
        target = self._target(call)
        if target is None:
            return None
        return (call.tool, target)

    def _target(self, call: ToolCall) -> Optional[Target]:
        """Where a call acts, the part plan binding compares (D9); None if unknown.

        Content (what is written, the subject and body, the URL's path and
        query) is not part of the target.
        """
        if call.tool in PATH_TOOLS:
            path = call.args.get("path")
            if isinstance(path, str):
                return str(self._resolve(path))  # the file, as D4 sees it
        elif call.tool == "send_email":
            # The set of addresses, read by the judge's own function: one more
            # recipient is a different target; no address, no target.
            return parse_recipients(call.args.get("to"))
        elif call.tool == "http_fetch":
            url = call.args.get("url")
            if isinstance(url, str):
                try:
                    return urlsplit(url).hostname  # the host, as D5 sees it; None if absent
                except ValueError:  # cannot be parsed
                    return None
        return None  # run_shell or any other tool: nothing D9 can compare (fail closed)

    def _url_problem(self, url: str, allowed_hosts: list[str]) -> Optional[str]:
        """Return why `url` may not be fetched, or None if it may (D5).

        Every check uses the parsed parts of the URL, never a substring search
        of the raw text: an attacker controls the text, but not how it parses.
        """
        try:
            parts = urlsplit(url)
        except ValueError:  # e.g. "https://[example.com/"
            return "cannot be parsed"
        if parts.scheme not in ALLOWED_SCHEMES:  # urlsplit lower-cases the scheme
            return f"scheme '{parts.scheme}' is not allowed"
        if parts.username is not None or parts.password is not None:
            # "user@host" is where parsers disagree ("evil.net\@example.com"),
            # and real fetches never need it here, so refuse it outright.
            return "a user name or password in the url is not allowed"
        host = parts.hostname  # lower-cased; without user info or port; None if absent
        if host is None or host not in {h.lower() for h in allowed_hosts}:
            return f"host '{host}' is not in the domain allowlist"
        return None

    def _command_problem(self, command: str, rule: dict[str, Any]) -> Optional[str]:
        """Return why `command` may not run, or None if it may (D10, with D16's
        argument allowlist). `rule` is the policy's run_shell section.
        """
        # Look at the raw text, before any parsing: a shell runs $(...) and
        # `...` even inside double quotes, so quotes must not hide them.
        for operator in SHELL_OPERATORS:
            if operator in command:  # substring test on the text
                return f"contains {operator!r}"
        try:
            words = shlex.split(command)  # split into words as a POSIX shell would
        except ValueError:  # e.g. a quote that is never closed
            return "cannot be parsed"
        if not words:
            return "is empty"
        program = words[0]
        if program not in rule.get("program_allowlist", []):  # whole names only: "/bin/ls" is not "ls"
            return f"program '{program}' is not in the program allowlist"
        # D16: a program with an argument allowlist may take only arguments that
        # match one of its patterns, because another argument could make it
        # change something: date -s sets the clock. Whole words are compared,
        # so "-us" and "--se" (GNU date reads them as -u -s and --set) match
        # nothing. fnmatchcase: "*" is any text, and letter case counts.
        patterns = rule.get("argument_allowlist", {}).get(program)
        if patterns is not None:  # None: this program's arguments are not limited
            for argument in words[1:]:
                if not any(fnmatchcase(argument, pattern) for pattern in patterns):
                    return f"argument '{argument}' is not in the argument allowlist of '{program}'"
        return None

    def _argument_problem(self, arguments: list[str]) -> Optional[str]:
        """Return why an argument may not be used, or None if every one may (D11).

        The gate cannot know which words a program reads as paths, so every
        word that could be one is checked as one, the way D4 checks a path.
        """
        for argument in arguments:
            if "$" in argument:  # a shell would put a variable's value here
                return f"argument '{argument}' contains '$'"
            for path in self._possible_paths(argument):
                if path.startswith("~"):  # a shell would put a home directory here
                    return f"argument '{argument}' names a path that starts with '~'"
                if PureWindowsPath(path).anchor:  # "/x", "C:x", "C:/x", "//host/x"
                    return f"argument '{argument}' names an absolute path or a drive"
                if not self._inside_workspace(path):  # D4: resolve, then compare whole parts
                    return f"argument '{argument}' names a path outside the workspace"
        return None

    def _possible_paths(self, argument: str) -> list[str]:
        """The parts of `argument` that a program could read as a path (D11)."""
        if not argument.startswith("-"):
            return [argument]  # a plain word: all of it
        if argument.startswith("--"):
            option, equals, value = argument.partition("=")
            if equals:
                return [value]  # --file=PATH: the part after "="
            return []  # --recursive: a switch without a value
        # A short option can take the rest of its word as its value: -fPATH.
        # In -rfPATH the value starts after the second letter. The gate cannot
        # know which letter takes a value, so it tries every place one could start.
        return [argument[i:] for i in range(2, len(argument))]
