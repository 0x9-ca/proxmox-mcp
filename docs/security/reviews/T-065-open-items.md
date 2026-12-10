# T-065 (M2 security review): open items collected by the manager

Inputs for the Security agent's M2 review. Each needs a decision: accept as is
(record why) or change the product (open a task). Collected 2026-12-10.

1. **Endpoint-dependent JSON integrity checks.** List routes refuse some
   malformed bodies with `upstream_invalid_data` that single-object routes
   (`pve_get_node_status`, and the qemu/lxc status and config tools) accept and
   return as clean output: duplicate keys, a duplicate `data` key, an escaped
   lone surrogate, an escaped NUL. JSON integrity should be enforced once, in
   the client's bounded parse, for every endpoint. Found by QA (T-079 WP-TC1 and
   WP-TC3; `tests/tools/test_cluster.py`, `test_qemu_read.py` and
   `test_lxc_read.py` `test_malformed_bodies_are_safe` currently pin the
   tolerant behaviour pending this decision).
2. **Duplicate "current" snapshot tolerated.** If upstream marks two snapshots
   as current, `pve_list_snapshots` returns both with `is_current=True`. There
   is no guard; the old test only appeared to guard it because its filler row
   had an invalid name. Fail-closed posture suggests `upstream_invalid_data`.
   (T-079 WP-TC1, `tests/tools/test_snapshots_read.py`.)
3. **Duplicate VMIDs in `/cluster/resources`.** The guest list tools list
   duplicate VMID rows rather than collapsing or refusing them (`total == 2`);
   pinned by `test_second_order_wrong_type_corpus_no_followup` in
   `test_qemu_read.py`/`test_lxc_read.py` pending this decision (T-079 WP-TC3).
3a. **Leading-zero task VMIDs.** `pve_list_tasks` filtering maps a task id of
   `0100` to VMID 100 via `int()`; confirm this cannot create an allowlist
   ambiguity (T-079 WP-TC2).
4. **Sign-offs carried from the M2 work log:** the `/wakeonlan` denylist
   addition (T-071, D-12); the `pytest-xdist` 3.8.0 + `execnet` 2.1.2 dev
   dependencies (T-078); `vmid_from` / `upid_guest_vmid` policy extension,
   which refuses out-of-range numeric UPID task ids even without an allowlist
   (T-077); `logsetup.cap_library_loggers()` extraction (T-080).
5. **Residual note from T-080:** a handler added after startup could surface a
   foreign `exc_text` set on a record built outside the record factory
   (`LogRecord`/`makeLogRecord`). Judge whether this needs a guard.
6. **No output schemas advertised.** `register_enabled` registers tools with
   `structured_output=False`, so `tools/list` carries no `outputSchema`, while
   SR-32 and T-068 assume output schemas are part of the surface. Decide whether
   to advertise them (and golden them) or record that structured content is
   returned without an advertised schema. (T-068, `tests/security/mcp_surface.golden.json`.)
7. **Approve the new MCP surface golden** `tests/security/mcp_surface.golden.json`
   (T-068): 16 read-tier tools, capabilities without sampling or listChanged.
