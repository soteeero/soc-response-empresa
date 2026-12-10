"""Offline tests of the request validation (no Splunk needed): python tests/test_build_request.py"""
import configparser
import os
import re
import sys

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "soc_response_defender")
sys.path.insert(0, os.path.join(APP, "bin"))
import approved_response_common as c  # noqa: E402

cp = configparser.RawConfigParser(interpolation=None)
cp.read(os.path.join(APP, "default", "approved_response.conf"), encoding="utf-8")
cfg = dict(cp["general"])
cfg["identity_agent"] = "mgmt01"
cfg["file_path_re"] = re.compile(cfg["file_path_regex"], re.IGNORECASE)
cfg["investigation_re"] = re.compile(cfg["investigation_regex"])
ok = 0


def expect(desc, fn, err=None):
    global ok
    try:
        r = fn()
        assert err is None, f"{desc}: should fail"
        ok += 1
        return r
    except ValueError as e:
        assert err and err in str(e), f"{desc}: {e}"
        ok += 1


p = {"owner": "ana", "configuration": {}, "result": {}}
r = expect("user from finding", lambda: c.build_request("disable_user", p, cfg, {"user": "KIRO\\Paulo.Botas", "_finding_id": "x"}))
assert r["target"] == "paulo.botas" and r["agent"] == "MGMT01", r
r = expect("form user differs", lambda: c.build_request("disable_user", {**p, "configuration": {"user": "maria"}}, cfg, {"user": "paulo"}))
assert r["warning"].startswith("WARNING"), r
expect("no identity agent", lambda: c.build_request("enable_user", p, {**cfg, "identity_agent": ""}, {"user": "x"}), "no identity agent")
expect("bad user", lambda: c.build_request("disable_user", p, cfg, {"user": "a b"}), "invalid user")
r = expect("file ok", lambda: c.build_request("quarantine_file", p, cfg, {"file_path": "file:_C:\\Users\\bob\\Downloads\\x.ps1", "dest": "pc01.corp.local"}))
assert r["target"] == "C:\\Users\\bob\\Downloads\\x.ps1" and r["agent"] == "PC01", r
expect("file outside", lambda: c.build_request("quarantine_file", p, cfg, {"file_path": "C:\\Windows\\x.exe", "dest": "pc01"}), "outside")
expect("traversal", lambda: c.build_request("restore_file", p, cfg, {"file_path": "C:\\Users\\bob\\Downloads\\..\\x", "dest": "pc01"}), "outside")
expect("investigation bad", lambda: c.build_request("disable_user", {**p, "configuration": {"investigation": "x;y"}}, cfg, {"user": "u"}), "investigation")
r = expect("investigation ok", lambda: c.build_request("disable_user", {**p, "configuration": {"investigation": "es-00020"}}, cfg, {"user": "u"}))
assert r["investigation"] == "ES-00020"
expect("leftover token", lambda: c.build_request("disable_user", {**p, "result": {"user": "$result.user$"}}, cfg, {}), "fill in")
print(f"{ok} casos ok")
