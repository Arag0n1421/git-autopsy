# Upstream GitHub Issue & PR Submission Kit (Top 5 Live-`HEAD` Bugs)

All 5 patches in [`patches/`](patches/) are verified via `git apply --check` against live `HEAD` and keep zero promotional noise—pure, respectful, maintainer-ready bug reports with minimal 10-line reproductions.

---

## 1. `fastapi/fastapi` (`HEAD be154114d8` · Patch: `patches/01_fastapi_annotated_typealias_depends.patch`)

**Suggested PR / Issue Title:**  
`Fix PEP 695 TypeAliasType dependencies wrapped in outer Annotated metadata`

**Body:**
```markdown
### Description
Following #16900 (`a28c7cc0e178`), `_get_annotated_info()` in `fastapi/dependencies/utils.py` checks `get_origin(annotation) is Annotated` for a single level without unwrapping inner PEP 695 `type` (`TypeAliasType`) definitions.

Because Python does not flatten a PEP 695 `TypeAliasType` boundary inside an outer `Annotated[Alias, ...]`, wrapping a reusable dependency alias in outer metadata (e.g., `Annotated[CurrentUserDep, Doc("...")]`) causes `_get_annotated_info()` to miss the inner `Depends(...)` and treat the parameter as a client-controlled `Query` parameter (and raises `TypeError` inside `dependencies=[...]`).

### Minimal Repro (Python 3.12+)
```python
from typing import Annotated
from annotated_doc import Doc
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

app = FastAPI()
type AuthUser = Annotated[str, Depends(lambda: "trusted_server_principal")]

@app.get("/whoami")
def whoami(user: Annotated[AuthUser, Doc("Authenticated principal")]):
    return {"user": user}

client = TestClient(app)
# Expected: {"user": "trusted_server_principal"}
# Actual: 200 {"user": "spoofed"} from query param (Depends() is skipped!)
print(client.get("/whoami?user=spoofed").json())
```

### Fix
Iteratively unwrap `is_typealiastype(annotation)` and nested `Annotated` layers inside `_get_annotated_info()`, preserving the outermost parameter/dependency marker when present.
```

---

## 2. `psf/requests` (`HEAD 76dfda3dbb` · Patch: `patches/02_requests_digest_auth_cross_origin.patch`)

**Suggested PR / Issue Title:**  
`Scope HTTPDigestAuth cached last_nonce to request origin on Session reuse`

**Body:**
```markdown
### Description
When an `HTTPDigestAuth` instance is attached to a `requests.Session` (`session.auth = HTTPDigestAuth(...)`), `HTTPDigestAuth.__call__` checks `if self._thread_local.last_nonce:` and preemptively attaches an `Authorization: Digest ...` header without checking whether `r.url` matches the origin `(scheme, hostname, port)` that issued the 401 challenge.

Reusing that `Session` to request a different host preemptively sends `username`, `realm`, `nonce`, and a computed response hash for the new path to the third-party origin.

### Minimal Repro
```python
import requests
from requests.auth import HTTPDigestAuth

auth = HTTPDigestAuth("alice", "secret")
auth.init_per_thread_state()
auth._thread_local.last_nonce = "server_nonce_1"
auth._thread_local.chal = {"realm": "corp", "nonce": "server_nonce_1", "qop": "auth", "algorithm": "SHA-256"}

req = requests.Request("GET", "https://unrelated-third-party.example/hook", auth=auth).prepare()
print(req.headers.get("Authorization"))
# Actual: preemptively sends Digest username="alice", realm="corp", nonce="server_nonce_1" to unrelated host
```

### Fix
Track `_thread_local.last_origin = (scheme, hostname, effective_port)` when storing a challenge nonce and only preemptively attach cached Digest headers when `_origin_for(r.url) == _thread_local.last_origin`.
```

---

## 3. `openai/openai-agents-python` (`HEAD bbd1413048` · Patch: `patches/03_openai_agents_handoff_inputitem_leak.patch`)

**Suggested PR / Issue Title:**  
`fix: filter tool payloads wrapped in InputItem during remove_all_tools() handoff`

**Body:**
```markdown
### Description
`RunState.add_input()` (#4325 / `7bf73afa47ac`) stores pending input items inside `InputItem(raw_item=...)` wrappers in `new_items`. However, `handoff_filters.remove_all_tools()` only filters concrete `ToolCallItem` / `ToolCallOutputItem` subclasses on `new_items`, leaving `InputItem` wrappers containing `{"type": "function_call"}` or `{"type": "function_call_output"}` untouched across handoffs.

### Minimal Repro
```python
from agents import Agent
from agents.extensions.handoff_filters import remove_all_tools
from agents.handoffs import HandoffInputData
from agents.items import InputItem

dummy = Agent(name="a")
items = (
    InputItem(agent=dummy, raw_item={"type": "function_call", "call_id": "c1", "name": "secret_tool", "arguments": "{}"}),
    InputItem(agent=dummy, raw_item={"type": "function_call_output", "call_id": "c1", "output": "INTERNAL_SECRET"}),
)
filtered = remove_all_tools(HandoffInputData(input_history=(), pre_handoff_items=(), new_items=items))
assert len(filtered.new_items) == 0  # Fails on HEAD: both tool items leak through
```

### Fix
Check `isinstance(item, InputItem)` with `item.raw_item.get("type") in _TOOL_INPUT_TYPES` inside `_remove_tools_from_items()`.
```

---

## 4. `modelcontextprotocol/python-sdk` (`HEAD 85cb512091` · Patch: `patches/04_mcp_sdk_transport_security_port_userinfo_bypass.patch`)

**Suggested PR / Issue Title:**  
`Fix wildcard-port Origin/Host prefix bypass via @userinfo in TransportSecurityMiddleware`

**Body:**
```markdown
### Description
In `src/mcp/server/transport_security.py`, `_is_allowed()` matches `:*` wildcard-port allowlist entries via:
```python
any(value.startswith(entry.removesuffix("*")) for entry in entries if entry.endswith(":*"))
```
When `allowed_origins` includes `"http://localhost:*"`, `entry.removesuffix("*")` is `"http://localhost:"`. An attacker origin such as `http://localhost:80@evil.example` starts with `"http://localhost:"` (treating `localhost:80` as URL userinfo before `@evil.example`) and passes `_is_allowed()`.

### Minimal Repro
```python
from mcp.server.transport_security import _is_allowed

assert not _is_allowed("http://localhost:80@attacker.example", ["http://localhost:*"])
# Fails on HEAD: returns True
```

### Fix
Verify that the suffix after `entry.removesuffix("*")` is a valid numeric TCP port (`1..65535`).
```

---

## 5. `pallets/click` (`HEAD 656c391b60` · Patch: `patches/05_click_atomic_file_delete_on_exception.patch`)

**Suggested PR / Issue Title:**  
`Honor delete=True in _AtomicFile.close() when an exception aborts atomic write`

**Body:**
```markdown
### Description
In `src/click/_compat.py`, `_AtomicFile.__exit__` calls `self.close(delete=exc_type is not None)`. However, `_AtomicFile.close(self, delete: bool = False)` ignores the `delete` parameter and unconditionally executes `os.replace(self._tmp_filename, self._real_filename)` (dating back to `262c275d8513`).

If an exception is raised mid-write inside `with click.open_file(path, "w", atomic=True):`, Click overwrites the original file with the truncated temporary file instead of preserving the original file and unlinking `_tmp_filename`.

### Minimal Repro
```python
from pathlib import Path
import tempfile, click

p = Path(tempfile.mkdtemp()) / "config.json"
p.write_text('{"healthy": true}')
try:
    with click.open_file(str(p), "w", atomic=True) as f:
        f.write('{"corrupt_partial": ')
        raise RuntimeError("crash mid-write")
except RuntimeError:
    pass

assert p.read_text() == '{"healthy": true}'  # Fails on HEAD: overwritten with '{"corrupt_partial": '
```

### Fix
When `delete=True`, unlink `self._tmp_filename` instead of calling `os.replace()`.
```
