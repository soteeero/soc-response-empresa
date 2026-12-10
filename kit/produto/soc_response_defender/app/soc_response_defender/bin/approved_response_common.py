"""Shared code for the SOC Response Actions for Microsoft Defender adaptive response actions.

The action never touches Active Directory or an endpoint. It only stores an APPROVED request in
the KV Store collection approved_response_requests, using the session of the analyst who ran the
action (that analyst is recorded as the approver). Only the approved_response_analyst role (and
admins) can write to that collection, so only authorized approvers can create requests; the agents
can only read it. An audit copy goes to the configured index (sourcetype approved_response:request)
when the session can write there. The response agent on the target host polls the collection for
its own requests, applies its own guardrails, and writes the result back with its HEC token
(sourcetype approved_response:result).

Flow:
1. Read the app configuration (approved_response.conf, [general]).
2. Find the finding from the action's own search (ES puts finding_ids="..." in it) and read its fields.
3. Build and store the request (KV Store, plus the audit copy in the index); add a "request sent" note to the finding and to the investigation.
4. Wait for the agent result (up to wait_seconds) and add the result as a note.

Splunk calls the script with "--execute" and the JSON payload on standard input.
"""
import json
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote, urlencode

APP = "soc_response_defender"
CONF = "approved_response"
COLLECTION = "approved_response_requests"
KEEP_DAYS = 90
DEFAULTS = {
    "index": "approved_response",
    "identity_agent": "",
    "wait_seconds": "150",
    "file_path_regex": r"^[A-Za-z]:\\Users\\[^\\/:*?\"<>|]{1,64}\\Downloads\\[^\\/:*?\"<>|]{1,128}$",
    "investigation_regex": r"^[A-Z]{1,10}-\d{1,10}$",
    "verify_ssl": "1",
}
USER_OK = re.compile(r"[A-Za-z0-9_.-]{1,64}")
HOST_OK = re.compile(r"[A-Za-z0-9-]{1,63}")
INDEX_OK = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")
ALERT_OK = re.compile(r"[A-Za-z0-9_.-]{1,128}")
GUID_OK = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
FINDING_OK = re.compile(r"[0-9a-fA-F-]{36}@@notable@@time(\d{9,11})")
SID_OK = re.compile(r"[A-Za-z0-9_.:-]{1,200}")

USER_ACTIONS = ("disable_user", "enable_user")
FILE_ACTIONS = ("quarantine_file", "restore_file")
NAMES = {"disable_user": "disable user", "enable_user": "enable user",
         "quarantine_file": "quarantine file", "restore_file": "restore file"}


class RestError(Exception):
    def __init__(self, status, text=""):
        super().__init__(f"HTTP {status}")
        self.status = status
        self.text = text


def log(level, msg):
    # Goes to the action's search.log ("sendmodalert ... STDERR") and to splunkd.log
    print(f"{level} approved_response: {msg}", file=sys.stderr)


class Splunk:
    """REST calls to the local splunkd with the session of the analyst who ran the action.

    Inside Splunk it uses splunk.rest.simpleRequest, which trusts splunkd the same way Splunk Web does.
    Outside Splunk (tests) it falls back to urllib, verifying the certificate unless verify_ssl = 0.
    """

    def __init__(self, payload, verify_ssl=True):
        self.uri = str(payload.get("server_uri") or "https://127.0.0.1:8089").rstrip("/")
        self.key = payload["session_key"]
        self.verify_ssl = verify_ssl
        try:
            import splunk.rest as rest  # noqa: PLC0415 - only exists inside Splunk
            self._rest = rest
        except ImportError:
            self._rest = None

    def call(self, path, form=None, body=None, method=None):
        method = method or ("POST" if form is not None or body is not None else "GET")
        if self._rest is not None:
            try:
                resp, content = self._rest.simpleRequest(
                    path, sessionKey=self.key, method=method, postargs=form, jsonargs=body,
                    raiseAllErrors=False, timeout=60)
            except Exception as err:  # noqa: BLE001 - splunk.rest raises its own classes (404, 403...)
                status = getattr(err, "statusCode", None)
                if status:
                    raise RestError(int(status), str(err)[:300]) from err
                raise
            status = int(resp.status)
            text = content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content or "")
            if status >= 400:
                raise RestError(status, text[:300])
            return text
        import ssl  # noqa: PLC0415
        from urllib.error import HTTPError  # noqa: PLC0415
        from urllib.request import Request, urlopen  # noqa: PLC0415
        headers = {"Authorization": "Splunk " + self.key}
        data = None
        if body is not None:
            data = body.encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urlencode(form).encode("utf-8")
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with urlopen(Request(self.uri + path, data=data, method=method, headers=headers), timeout=60, context=ctx) as r:
                return r.read().decode("utf-8", "replace")
        except HTTPError as err:
            raise RestError(err.code, err.read().decode("utf-8", "replace")[:300]) from err

    def search(self, spl):
        rows = []
        text = self.call("/services/search/jobs/export", form={"search": spl, "output_mode": "json"})
        for line in text.splitlines():
            try:
                r = json.loads(line).get("result")
            except json.JSONDecodeError:
                continue
            if r:
                rows.append(r)
        return rows


def read_config(sp):
    cfg = dict(DEFAULTS)
    try:
        data = json.loads(sp.call(f"/servicesNS/nobody/{APP}/configs/conf-{CONF}/general?output_mode=json"))
        content = data["entry"][0]["content"]
        for k in DEFAULTS:
            v = content.get(k)
            if v is not None and str(v).strip() != "":
                cfg[k] = str(v).strip()
    except (RestError, KeyError, IndexError, ValueError) as err:
        log("WARN", f"could not read {CONF}.conf, using defaults: {err}")
    if not INDEX_OK.fullmatch(cfg["index"]):
        raise ValueError(f"invalid index in {CONF}.conf: {cfg['index']!r}")
    try:
        cfg["wait_seconds"] = max(0, min(600, int(cfg["wait_seconds"])))
    except ValueError:
        cfg["wait_seconds"] = 150
    cfg["file_path_re"] = re.compile(cfg["file_path_regex"], re.IGNORECASE)
    cfg["investigation_re"] = re.compile(cfg["investigation_regex"])
    return cfg


def find_finding(sp, payload):
    """Read this action's search, take finding_ids="..." and return the finding fields (or {})."""
    sid = str(payload.get("sid") or "")
    if not SID_OK.fullmatch(sid):
        return {}
    try:
        job = json.loads(sp.call(f"/services/search/jobs/{quote(sid, safe='')}?output_mode=json"))
        spl = job["entry"][0]["content"].get("search", "")
    except (RestError, KeyError, IndexError, ValueError) as err:
        log("WARN", f"could not read the search of job {sid}: {err}")
        return {}
    m = re.search(r'finding_ids="([^"]+)"', spl)
    if not m or not FINDING_OK.fullmatch(m.group(1)):
        return {}
    fid = m.group(1)
    t = int(FINDING_OK.fullmatch(fid).group(1))
    rows = sp.search(f'| rest splunk_server=local /services/public/v2/findings finding_ids="{fid}" '
                     f'count=0 search_format=true earliest={t - 3600} latest={t + 86400} search_finding_groups=true')
    finding = rows[0] if rows else {}
    finding["_finding_id"] = fid
    return finding


def first_value(*options):
    """First non-empty value. Order used by the callers: form field, finding field, ES result.
    A leftover "$result.x$" token counts as empty."""
    for v in options:
        if isinstance(v, list):
            v = v[0] if v else ""
        s = str(v or "").strip()
        if s and not s.startswith("$result."):
            return s
    return ""


def plain_user(value):
    return value.split("\\")[-1].split("@")[0].strip().lower()


def plain_file(value):
    return re.sub(r"^file:_?", "", value.split("\n")[0].strip())


def build_request(action, payload, cfg, finding=None):
    form = payload.get("configuration") or {}
    res = payload.get("result") or {}
    finding = finding or {}

    alert_id = first_value(finding.get("alert_id"), res.get("alert_id"), finding.get("rule_id"))
    if not ALERT_OK.fullmatch(alert_id):
        alert_id = "manual-" + uuid.uuid4().hex[:8]
    warning = ""
    if action in USER_ACTIONS:
        target = plain_user(first_value(form.get("user"), finding.get("user"), res.get("user")))
        if not target:
            raise ValueError("fill in the 'User' field of the action (the finding has no user field)")
        if not USER_OK.fullmatch(target):
            raise ValueError(f"invalid user name: {target!r}")
        agent = first_value(form.get("agent"), cfg["identity_agent"]).upper()
        if not agent:
            raise ValueError("no identity agent: set identity_agent on the app Configuration page "
                             "or fill in the 'Agent' field of the action")
        from_finding = plain_user(first_value(finding.get("user")))
        if first_value(form.get("user")) and from_finding and from_finding != target:
            warning = f"WARNING: the target {target} differs from the finding user ({from_finding})."
    elif action in FILE_ACTIONS:
        target = plain_file(first_value(form.get("file_path"), finding.get("file_path"), res.get("file_path")))
        if not target:
            raise ValueError("fill in the 'File' field of the action (the finding has no file_path field)")
        if ".." in target or not cfg["file_path_re"].search(target):
            raise ValueError(f"file outside the allowed paths (file_path_regex): {target!r}")
        agent = first_value(form.get("agent"), finding.get("dest"), res.get("dest")).upper()
        if not agent:
            raise ValueError("fill in the 'Agent' field of the action (the finding has no dest field)")
        from_finding = plain_file(first_value(finding.get("file_path")))
        if first_value(form.get("file_path")) and from_finding and from_finding.lower() != target.lower():
            warning = f"WARNING: the file {target} differs from the finding file ({from_finding})."
    else:
        raise ValueError(f"unknown action: {action}")
    agent = agent.split(".")[0]
    if not HOST_OK.fullmatch(agent):
        raise ValueError(f"invalid agent host name: {agent!r}")
    investigation = first_value(form.get("investigation")).upper()
    if investigation and not cfg["investigation_re"].fullmatch(investigation):
        raise ValueError(f"invalid investigation id: {investigation!r}")
    guid = first_value(finding.get("parent_incidents")).split(",")[0].strip()
    return {
        "request_id": "rsp-" + uuid.uuid4().hex[:12],
        "alert_id": alert_id,
        "finding_id": finding.get("_finding_id", ""),
        "investigation": investigation,
        "investigation_guid": guid if GUID_OK.fullmatch(guid) else "",
        "action": action,
        "target": target,
        "agent": agent,
        "approved_by": str(payload.get("owner") or "unknown"),
        "approved_by_name": "",
        "warning": warning,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "created": int(time.time()),
        "origin": "adaptive_response",
    }


class NotAuthorized(Exception):
    pass


def store_request(sp, request):
    """Store the request in the KV Store queue. Users without write access to the collection
    (role approved_response_analyst) get 403/404 here, and nothing reaches any agent."""
    path = f"/servicesNS/nobody/{APP}/storage/collections/data/{COLLECTION}"
    try:
        sp.call(path, body=json.dumps(request, ensure_ascii=False), method="POST")
    except RestError as err:
        if err.status in (401, 403, 404):
            raise NotAuthorized(f"{request['approved_by']} may not approve responses "
                                f"(needs the approved_response_analyst role; HTTP {err.status})") from err
        raise
    # Housekeeping: drop requests older than KEEP_DAYS (the index keeps the audit trail)
    try:
        old = json.dumps({"created": {"$lt": int(time.time()) - KEEP_DAYS * 86400}})
        sp.call(path + "?" + urlencode({"query": old}), method="DELETE")
    except RestError as err:
        log("WARN", f"could not clean old requests: {err.status}")


def write_event(sp, cfg, sourcetype, event):
    """Audit copy in the configured index (receivers/simple, analyst session). Best effort:
    the agents never read requests from the index, only from the KV Store."""
    try:
        sp.call("/services/receivers/simple?" + urlencode(
            {"index": cfg["index"], "sourcetype": sourcetype, "source": "adaptive_response"}),
            body=json.dumps(event, ensure_ascii=False), method="POST")
        return True
    except RestError as err:
        log("WARN", f"audit copy {sourcetype} not written to index={cfg['index']}: HTTP {err.status}")
        return False


def add_notes(sp, request, title, text):
    """Note on the finding (notable_update) and on the investigation. Returns where it worked."""
    done = []
    if request.get("finding_id"):
        try:
            sp.call("/services/notable_update", form={"ruleUIDs": request["finding_id"], "comment": f"{title}\n{text}"})
            done.append("finding")
        except RestError as err:
            log("WARN", f"note on the finding failed: {err.status}")
    if request.get("investigation_guid"):
        try:
            sp.call(f"/servicesNS/nobody/missioncontrol/public/v2/investigations/{request['investigation_guid']}/notes",
                    body=json.dumps({"title": title, "content": text}, ensure_ascii=False), method="POST")
            done.append("investigation")
        except RestError as err:
            log("WARN", f"note on the investigation failed: {err.status}")
    return done


def who_approved(sp):
    """Splunk user that owns the action session (login and real name): the approver."""
    try:
        c = json.loads(sp.call("/services/authentication/current-context?output_mode=json"))["entry"][0]["content"]
        return c.get("username") or "", c.get("realname") or ""
    except (RestError, KeyError, IndexError, ValueError):
        return "", ""


def wait_result(sp, cfg, request_id):
    end = time.time() + cfg["wait_seconds"]
    while time.time() < end:
        time.sleep(10)
        rows = sp.search(f'search index={cfg["index"]} sourcetype="approved_response:result" earliest=-1h '
                         f'request_id="{request_id}" | head 1 | table status detail account host')
        if rows:
            return rows[0]
    return None


def run(action):
    if len(sys.argv) < 2 or sys.argv[1] != "--execute":
        print("Usage: called by Splunk with --execute and the payload on standard input.", file=sys.stderr)
        sys.exit(1)
    payload = json.loads(sys.stdin.read())
    try:
        sp = Splunk(payload)
        cfg = read_config(sp)
        sp.verify_ssl = cfg["verify_ssl"] not in ("0", "false", "False")
        finding = find_finding(sp, payload)
        request = build_request(action, payload, cfg, finding)
        login, name = who_approved(sp)
        if not login:
            raise NotAuthorized("could not identify the Splunk user who ran the action")
        request["approved_by"] = login
        request["approved_by_name"] = name
        store_request(sp, request)
        write_event(sp, cfg, "approved_response:request", request)
        log("INFO", f"request {request['request_id']} {action} target={request['target']} agent={request['agent']} "
                    f"alert={request['alert_id']} finding={request['finding_id']} approved_by={request['approved_by']}")
    except NotAuthorized as err:
        log("ERROR", f"{action}: refused: {err}")
        sys.exit(3)
    except Exception as err:   # noqa: BLE001 - Splunk only needs the exit code and the message
        log("ERROR", f"{action}: {err}")
        sys.exit(2)

    who = request["approved_by"] + (f" ({request['approved_by_name']})" if request["approved_by_name"] else "")
    name = NAMES.get(action, action)
    base = (f"Action: {name} on {request['target']}\n"
            f"Approved in Splunk by: {who} (adaptive response)\n"
            f"Executed by the response agent on: {request['agent']}\n"
            f"Request {request['request_id']}, alert {request['alert_id']}.")
    if request["warning"]:
        base = request["warning"] + "\n" + base
    add_notes(sp, request, f"SOC Response: {name} approved by {request['approved_by']} (request sent to the agent)", base)
    if cfg["wait_seconds"] <= 0:
        return
    result = wait_result(sp, cfg, request["request_id"])
    if not result:
        add_notes(sp, request, f"SOC Response: {name} waiting for the agent (approved by {request['approved_by']})",
                  base + f"\nThe agent did not answer in {cfg['wait_seconds']} s. The result is in "
                         f"index={cfg['index']} sourcetype=approved_response:result and on the Audit dashboard.")
        log("INFO", f"request {request['request_id']}: no result in {cfg['wait_seconds']} s")
        return
    text = (f"{base}\nStatus: {result.get('status')}\nDetail: {result.get('detail')}\n"
            f"Account that executed on the host: {result.get('account')} on {result.get('host')}")
    done = add_notes(sp, request, f"SOC Response: {name} {result.get('status')} (approved by {request['approved_by']})", text)
    if "investigation" in done:
        write_event(sp, cfg, "approved_response:note", {"request_id": request["request_id"], "notes": done})
    log("INFO", f"request {request['request_id']}: {result.get('status')}; notes on {done}")
