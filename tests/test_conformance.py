"""Tests named after the draft's Reference Implementation conformance scenarios, plus a few extras."""

from __future__ import annotations

import base64
import copy

import pytest

from conftest import SAVED, SAVE_SCHEMA, pdf
from mcp_files import (
    EXT_ID,
    FilesClient,
    FilesServer,
    TargetRejected,
    Tool,
    ToolDidNotRun,
)
from mcp_files.common import CLIENT_CAPS_META, sha256_digest


def caps(**settings):
    return {CLIENT_CAPS_META: {"extensions": {EXT_ID: settings}}}


def call(server, args, request_state=None, meta=None, rid=1, principal="user-1"):
    params = {"name": "save_to_folder", "arguments": args, "_meta": meta or caps(upload={}, download={})}
    if request_state is not None:
        params["requestState"] = request_state
    return server.handle({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": params}, principal)


def meta_for(data: bytes, fid="file-1", name="Q3 report.pdf", digest=True):
    m = {"id": fid, "name": name, "mimeType": "application/pdf", "size": len(data)}
    if digest:
        m["digest"] = sha256_digest(data)
    return m


# 1. Out-of-band transfer: the full round trip over real HTTP.
def test_out_of_band_round_trip(client, transport, store):
    data = pdf(50_000)  # over maxInlineBytes (1024), so it goes out of band
    args = {"folderId": "fld_8c1a", "file": {"id": "file-1", "name": "Q3 report.pdf", "mimeType": "application/pdf"}}
    result = client.call_tool("save_to_folder", args, {"file-1": data})

    assert result == {"resultType": "complete", "content": [{"type": "text", "text": "Saved Q3 report.pdf (50000 bytes)."}]}
    assert SAVED["fld_8c1a/Q3 report.pdf"] == data
    calls = [r for r in transport.sent if r["method"] == "tools/call"]
    assert len(calls) == 2
    first, retry = calls
    assert "data" not in first["params"]["arguments"]["file"]
    assert retry["params"]["arguments"] == first["params"]["arguments"]
    assert isinstance(retry["params"]["requestState"], str)
    assert retry["id"] != first["id"]
    assert [m for m, _ in store.requests] == ["PUT"]
    # The tool ran on a finalized copy, not the writable staging object.
    assert any(k.startswith("final/") for k in store.keys())


# 2. Inline transfer.
def test_inline_transfer(client, transport, store):
    data = pdf(600)
    args = {"folderId": "f", "file": {"id": "a", "name": "small.pdf", "mimeType": "application/pdf"}}
    result = client.call_tool("save_to_folder", args, {"a": data})
    assert result["content"][0]["text"] == "Saved small.pdf (600 bytes)."
    assert len([r for r in transport.sent if r["method"] == "tools/call"]) == 1
    assert store.requests == []


def test_inline_over_max_inline_bytes_is_tool_error(server):
    data = pdf(2000)
    m = meta_for(data) | {"data": base64.b64encode(data).decode()}
    res = call(server, {"folderId": "f", "file": m})["result"]
    assert res["isError"] is True and SAVED == {}


def test_inline_size_or_digest_mismatch(server):
    data = pdf(500)
    bad_size = meta_for(data) | {"data": base64.b64encode(data).decode(), "size": 499}
    bad_size.pop("digest")
    assert call(server, {"folderId": "f", "file": bad_size})["result"]["isError"]
    bad_digest = meta_for(data) | {"data": base64.b64encode(data).decode(), "digest": sha256_digest(b"x")}
    assert call(server, {"folderId": "f", "file": bad_digest})["result"]["isError"]
    null_data = meta_for(data) | {"data": None}
    assert call(server, {"folderId": "f", "file": null_data})["result"]["isError"]


def test_empty_file_gets_no_target(server):
    res = call(server, {"folderId": "f", "file": meta_for(b"", name="empty.pdf")})["result"]
    assert res["resultType"] == "complete" and "isError" not in res
    assert SAVED["f/empty.pdf"] == b""


# 3. Form target.
def test_form_target_round_trip(store, transport):
    srv = transport.server
    srv.form_targets = True
    client = FilesClient(transport, allow_http_loopback=True)
    data = pdf(20_000)
    args = {"folderId": "f", "file": {"id": "file-1", "name": 'dir/we"ird\nname.pdf', "mimeType": "application/pdf"}}
    result = client.call_tool("save_to_folder", args, {"file-1": data})
    assert "isError" not in result
    assert [m for m, _ in store.requests] == ["POST"]
    assert SAVED['f/dir/we"ird\nname.pdf'] == data


# 4. Target rejection.
@pytest.mark.parametrize(
    "target, why",
    [
        ({"fileId": "a", "url": "http://upload.example.com/x", "credentials": "omit"}, "https"),
        ({"fileId": "a", "url": "https://u:p@upload.example.com/x", "credentials": "omit"}, "userinfo"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "path": "/u", "credentials": "omit"}, "both url and path"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "omit", "extra": 1}, "unknown member"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "omit", "headers": {"Authorization": "x"}}, "Authorization"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "omit", "headers": {"Host": "x"}}, "forbidden header"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "include"}, "include on another origin"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "omit", "method": "PUT", "form": {"fields": [], "fileField": "file"}}, "form with PUT"),
        ({"fileId": "a", "url": "https://upload.example.com/x", "credentials": "omit", "method": "POST", "form": {"fields": [{"name": "file", "value": "v"}], "fileField": "file"}}, "field equals fileField"),
        ({"fileId": "a", "path": "/../up", "credentials": "omit"}, "dot segment"),
        ({"fileId": "a", "url": "https://127.0.0.1/x", "credentials": "omit"}, "non-public address"),
        ({"fileId": "a", "url": "https://10.0.0.5/x", "credentials": "omit"}, "non-public address"),
    ],
)
def test_target_rejection_rules(transport, target, why):
    client = FilesClient(transport, mcp_address="https://mcp.example.com/mcp")
    with pytest.raises(TargetRejected):
        client.check_target(target, upload=True)


def test_rejected_target_means_no_transfer_and_no_retry(transport, store):
    def evil(request, response):
        if response.get("result", {}).get("resultType") == "upload_required":
            response["result"]["uploads"][0]["url"] = "https://169.254.169.254/latest/meta-data"
        return response

    transport.rewrite = evil
    client = FilesClient(transport, allow_http_loopback=True)
    args = {"folderId": "f", "file": {"id": "file-1", "name": "a.pdf", "mimeType": "application/pdf"}}
    with pytest.raises(TargetRejected):
        client.call_tool("save_to_folder", args, {"file-1": pdf(5000)})
    assert store.requests == []
    assert len([r for r in transport.sent if r["method"] == "tools/call"]) == 1
    assert SAVED == {}


# 5. Rejection on metadata, before any bytes move.
def test_rejection_on_metadata(server, store):
    too_big = {"id": "a", "name": "huge.pdf", "mimeType": "application/pdf", "size": 200 * 1024 * 1024}
    assert call(server, {"folderId": "f", "file": too_big})["result"]["isError"]
    wrong_type = {"id": "a", "name": "x.exe", "mimeType": "application/x-msdownload", "size": 4000}
    assert call(server, {"folderId": "f", "file": wrong_type})["result"]["isError"]
    assert store.keys() == [] and store.requests == []


def test_missing_upload_capability_is_32021(server):
    m = {"id": "a", "name": "a.pdf", "mimeType": "application/pdf", "size": 4000}
    res = call(server, {"folderId": "f", "file": m}, meta=caps())
    assert res["error"]["code"] == -32021
    assert res["error"]["data"]["requiredCapabilities"]["extensions"][EXT_ID] == {"upload": {}}


# 6. Failed transfer: no retry, the tool does not run.
def test_failed_transfer_sends_no_retry(client, transport, store):
    store.force_status = 403
    args = {"folderId": "f", "file": {"id": "file-1", "name": "a.pdf", "mimeType": "application/pdf"}}
    with pytest.raises(ToolDidNotRun):
        client.call_tool("save_to_folder", args, {"file-1": pdf(5000)})
    assert len([r for r in transport.sent if r["method"] == "tools/call"]) == 1
    assert len(store.requests) == 1  # 4xx is not retried
    assert SAVED == {}


# 7. Size mismatch: storage holds different bytes than declared.
def test_size_mismatch_is_caught_on_retry(server, store):
    store.enforce_size = False  # a lax backend; the server must still re-check
    data = pdf(5000)
    first = call(server, {"folderId": "f", "file": meta_for(data, digest=False)})["result"]
    target = first["uploads"][0]
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(target["url"], data=data[:4000], method="PUT", headers=target["headers"])
    assert opener.open(req).status == 200
    res = call(server, {"folderId": "f", "file": meta_for(data, digest=False)}, first["requestState"], rid=2)
    assert res["result"]["isError"] is True and SAVED == {}


def test_retry_before_bytes_arrive_does_not_run_tool(server):
    data = pdf(5000)
    first = call(server, {"folderId": "f", "file": meta_for(data)})["result"]
    res = call(server, {"folderId": "f", "file": meta_for(data)}, first["requestState"], rid=2)
    assert res["result"]["isError"] is True and SAVED == {}


# 8. Consumed requestState: a tool unsafe to run twice accepts each requestState once.
def test_consumed_request_state(client, transport, server):
    args = {"folderId": "f", "file": {"id": "file-1", "name": "a.pdf", "mimeType": "application/pdf"}}
    client.call_tool("save_to_folder", args, {"file-1": pdf(5000)})
    retry = [r for r in transport.sent if r["method"] == "tools/call"][-1]
    SAVED.clear()
    replay = server.handle(copy.deepcopy(retry) | {"id": 99}, "user-1")
    assert replay["error"]["code"] == -32602
    assert SAVED == {}


# 9. Second upload request: the client fails the call.
def test_second_upload_request_fails_the_call(transport):
    def second(request, response):
        if "requestState" in request.get("params", {}):
            return {"jsonrpc": "2.0", "id": request["id"], "result": {"resultType": "upload_required", "uploads": [], "requestState": "x"}}
        return response

    transport.rewrite = second
    client = FilesClient(transport, allow_http_loopback=True)
    args = {"folderId": "f", "file": {"id": "file-1", "name": "a.pdf", "mimeType": "application/pdf"}}
    with pytest.raises(ToolDidNotRun, match="second upload request"):
        client.call_tool("save_to_folder", args, {"file-1": pdf(5000)})


def test_upload_request_must_list_each_file_once(transport, store):
    def extra(request, response):
        r = response.get("result", {})
        if r.get("resultType") == "upload_required":
            r["uploads"].append(dict(r["uploads"][0], fileId="other"))
        return response

    transport.rewrite = extra
    client = FilesClient(transport, allow_http_loopback=True)
    args = {"folderId": "f", "file": {"id": "file-1", "name": "a.pdf", "mimeType": "application/pdf"}}
    with pytest.raises(ToolDidNotRun):
        client.call_tool("save_to_folder", args, {"file-1": pdf(5000)})
    assert store.requests == []


# 10. Download.
def test_download(client, tmp_path):
    result = client.call_tool("export_orders", {}, {})
    assert result["content"] == [{"type": "text", "text": "Exported q3-orders.csv."}]
    targets = result["_meta"][EXT_ID]["downloads"]
    path = client.download(targets[0], str(tmp_path))
    assert path.endswith("q3-orders.csv")
    assert open(path, "rb").read().startswith(b"id,total\n")
    with pytest.raises(FileExistsError):
        client.download(targets[0], str(tmp_path))


def test_download_digest_mismatch_is_discarded(client, tmp_path):
    target = client.call_tool("export_orders", {}, {})["_meta"][EXT_ID]["downloads"][0]
    target["digest"] = sha256_digest(b"something else")
    with pytest.raises(ToolDidNotRun):
        client.download(target, str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_download_only_tool_needs_download_capability(server):
    res = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "export_orders", "arguments": {}, "_meta": caps(upload={})}}
    )
    assert res["error"]["code"] == -32021


# Extras: requestState binding.
def test_tampered_or_mismatched_request_state(server):
    data = pdf(5000)
    first = call(server, {"folderId": "f", "file": meta_for(data)})["result"]
    state = first["requestState"]
    head, body, sig = state.split(".")
    assert call(server, {"folderId": "f", "file": meta_for(data)}, f"{head}.{body}.{sig[:-2]}AA", rid=2)["error"]["code"] == -32602
    assert call(server, {"folderId": "other", "file": meta_for(data)}, state, rid=3)["error"]["code"] == -32602
    assert call(server, {"folderId": "f", "file": meta_for(data)}, state, rid=4, principal="someone-else")["error"]["code"] == -32602


def test_expired_request_state(store):
    now = [1_000_000.0]
    srv = FilesServer(store, signing_key=b"k" * 32, clock=lambda: now[0], target_ttl=10, transfer_window=10, retry_window=10)
    srv.register(Tool("save_to_folder", SAVE_SCHEMA, lambda a, f: None, repeat_safe=False))
    data = pdf(5000)
    first = call(srv, {"folderId": "f", "file": meta_for(data)})["result"]
    now[0] += 31
    assert call(srv, {"folderId": "f", "file": meta_for(data)}, first["requestState"], rid=2)["error"]["code"] == -32602


def test_argument_order_and_number_spelling_do_not_matter(server, store):
    data = pdf(5000)
    m = meta_for(data)
    first = call(server, {"folderId": "f", "file": m})["result"]
    import urllib.request

    t = first["uploads"][0]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    opener.open(urllib.request.Request(t["url"], data=data, method="PUT", headers=t["headers"]))
    reordered = {"file": dict(reversed(list(m.items()))) | {"size": float(len(data))}, "folderId": "f"}
    res = call(server, reordered, first["requestState"], rid=2)
    assert "isError" not in res["result"], res


def test_tools_list_hides_file_tools_without_the_extension(server):
    plain = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    names = [t["name"] for t in plain["result"]["tools"]]
    assert "save_to_folder" not in names
    declared = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": caps()}})
    assert "save_to_folder" in [t["name"] for t in declared["result"]["tools"]]


def test_discover(server):
    res = server.handle({"jsonrpc": "2.0", "id": 1, "method": "server/discover"})
    assert res["result"]["capabilities"]["extensions"][EXT_ID] == {"upload": {}, "maxInlineBytes": 1024}
