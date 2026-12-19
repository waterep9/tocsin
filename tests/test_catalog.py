import pytest

from conftest import BASE_NOW
from helpers import fetch, make_catalog
from tocsin.errors import Conflict, Invalid, NotFound
from tocsin.security import hash_secret, parse_token


# ------------------------------------------------------------------ 人员
def test_user_create_get_list_update(box):
    svc, now = box.svc, BASE_NOW
    user = svc.create_user("林夏", "LinXia@Example.com", "Asia/Shanghai", "", actor="admin", now=now)
    assert user["email"] == "linxia@example.com"
    assert user["active"] is True and user["webhook_url"] == ""
    assert svc.get_user(user["id"])["name"] == "林夏"
    updated = svc.update_user(user["id"], {"name": "林夏（SRE）", "active": False}, actor="admin", now=now + 1)
    assert updated["name"] == "林夏（SRE）" and updated["active"] is False
    assert svc.list_users()[0]["id"] == user["id"]
    audit = svc.audit_list()["items"]
    assert audit[0]["action"] == "user.updated" and audit[-1]["action"] == "user.created"


def test_user_validation_and_duplicates(box):
    svc, now = box.svc, BASE_NOW
    svc.create_user("甲", "a@example.com", actor="t", now=now)
    with pytest.raises(Conflict) as exc:
        svc.create_user("另一个", "A@example.com", actor="t", now=now)
    assert exc.value.code == "email_exists"
    for kwargs, code in [
        ({"name": "", "email": "b@example.com"}, "invalid_name"),
        ({"name": "x" * 81, "email": "b@example.com"}, "invalid_name"),
        ({"name": "乙", "email": "not-an-email"}, "invalid_email"),
        ({"name": "乙", "email": "b@example.com", "timezone": "Mars/Phobos"}, "invalid_timezone"),
    ]:
        with pytest.raises(Invalid) as exc:
            svc.create_user(actor="t", now=now, **kwargs)
        assert exc.value.code == code


def test_webhook_url_allowlist_and_updates(box):
    svc, now = box.svc, BASE_NOW
    user = svc.create_user("甲", "a@example.com", webhook_url="http://127.0.0.1:9000/hook", actor="t", now=now)
    assert user["webhook_url"] == "http://127.0.0.1:9000/hook"
    for bad in ["https://evil.example.com/hook", "ftp://127.0.0.1/x", "http://user:pass@127.0.0.1/x",
                "http://127.0.0.1.attacker.com/x", "127.0.0.1:9000/hook", "http:///nohost", ""]:
        if bad == "":
            continue
        with pytest.raises(Invalid) as exc:
            svc.create_user("乙", "b@example.com", webhook_url=bad, actor="t", now=now)
        assert exc.value.code in ("invalid_webhook_url", "webhook_host_not_allowed"), bad
    # localhost / ::1 也是回环白名单
    assert svc.update_user(user["id"], {"webhook_url": "http://localhost:9000/x"}, actor="t", now=now)["webhook_url"].endswith("/x")
    assert svc.update_user(user["id"], {"webhook_url": "https://[::1]:9443/x"}, actor="t", now=now)["webhook_url"].startswith("https://[::1]")
    cleared = svc.update_user(user["id"], {"webhook_url": None}, actor="t", now=now)
    assert cleared["webhook_url"] == ""
    with pytest.raises(Invalid) as exc:
        svc.update_user(user["id"], {"name": None}, actor="t", now=now)
    assert exc.value.code == "invalid_name"
    with pytest.raises(Invalid) as exc:
        svc.update_user(user["id"], {"active": "yes"}, actor="t", now=now)
    assert exc.value.code == "invalid_active"
    with pytest.raises(Invalid) as exc:
        svc.update_user(user["id"], {"email": "x@example.com"}, actor="t", now=now)
    assert exc.value.code == "invalid_fields"
    with pytest.raises(Invalid) as exc:
        svc.update_user(user["id"], {}, actor="t", now=now)
    assert exc.value.code == "no_changes"
    with pytest.raises(NotFound):
        svc.update_user("usr_missing", {"name": "x"}, actor="t", now=now)


def test_webhook_allow_hosts_extension(tmp_path):
    from conftest import make_service
    b = make_service(tmp_path, webhook_allow_hosts=frozenset({"hooks.example.com"}))
    try:
        u = b.svc.create_user("甲", "a@example.com", webhook_url="https://hooks.example.com/tocsin", actor="t", now=BASE_NOW)
        assert u["webhook_url"] == "https://hooks.example.com/tocsin"
        with pytest.raises(Invalid) as exc:
            b.svc.create_user("乙", "b@example.com", webhook_url="https://evil.example.com/x", actor="t", now=BASE_NOW)
        assert exc.value.code == "webhook_host_not_allowed"
    finally:
        b.db.close()


# ------------------------------------------------------------------ 策略
def test_policy_create_update_revision(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    p = svc.get_policy(cat["policy"]["id"])
    assert p["revision"] == 1 and p["rounds"] == 2
    updated = svc.update_policy(p["id"], {"rounds": 3, "steps": [{"target_type": "user", "target_id": cat["users"][0]["id"], "wait_sec": 60}]},
                                actor="t", now=now + 5)
    assert updated["revision"] == 2 and updated["rounds"] == 3 and updated["steps"][0]["wait_sec"] == 60
    assert svc.update_policy(p["id"], {"name": "新名字"}, actor="t", now=now + 6)["revision"] == 3
    with pytest.raises(Invalid) as exc:
        svc.update_policy(p["id"], {}, actor="t", now=now)
    assert exc.value.code == "no_changes"
    with pytest.raises(Invalid) as exc:
        svc.update_policy(p["id"], {"unknown": 1}, actor="t", now=now)
    assert exc.value.code == "invalid_fields"
    with pytest.raises(NotFound):
        svc.update_policy("pol_missing", {"rounds": 1}, actor="t", now=now)


def test_policy_validation(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    uid, sid = cat["users"][0]["id"], cat["schedule"]["id"]
    bad = [
        ([], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 60}] * 11, 1, "invalid_steps"),
        ([{"target_type": "team", "target_id": uid, "wait_sec": 60}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 0}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 86401}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": True}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 60, "extra": 1}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": uid}], 1, "invalid_steps"),
        ([{"target_type": "user", "target_id": "usr_nope", "wait_sec": 60}], 1, "target_not_found"),
        ([{"target_type": "schedule", "target_id": "sch_nope", "wait_sec": 60}], 1, "target_not_found"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 60}], 0, "invalid_rounds"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 60}], 6, "invalid_rounds"),
        ([{"target_type": "user", "target_id": uid, "wait_sec": 60}], True, "invalid_rounds"),
    ]
    for steps, rounds, code in bad:
        with pytest.raises(Invalid) as exc:
            svc.create_policy("P", steps, rounds=rounds, actor="t", now=now)
        assert exc.value.code == code, (steps, rounds, exc.value.code)
    steps = [{"target_type": "user", "target_id": uid, "wait_sec": 60},
             {"target_type": "schedule", "target_id": sid, "wait_sec": 120}]
    svc.create_policy("好策略", steps, rounds=1, actor="t", now=now)
    with pytest.raises(Conflict) as exc:
        svc.create_policy("好策略", steps, rounds=1, actor="t", now=now)
    assert exc.value.code == "policy_name_exists"
    other = svc.create_policy("另一个", steps, rounds=1, actor="t", now=now)
    with pytest.raises(Conflict) as exc:
        svc.update_policy(other["id"], {"name": "好策略"}, actor="t", now=now)
    assert exc.value.code == "policy_name_exists"


# ------------------------------------------------------------------ 服务
def test_service_crud_and_validation(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    pid = cat["policy"]["id"]
    svc2 = svc.create_service("ledger", "账务库", pid, "critical", actor="t", now=now + 20)
    assert svc2["enabled"] is True and svc2["default_severity"] == "critical"
    assert [s["name"] for s in svc.list_services()] == ["checkout", "ledger"]
    updated = svc.update_service(svc2["id"], {"enabled": False, "default_severity": "low", "description": "新"}, actor="t", now=now + 21)
    assert updated["enabled"] is False and updated["default_severity"] == "low" and updated["description"] == "新"
    with pytest.raises(Conflict) as exc:
        svc.create_service("checkout", "", pid, actor="t", now=now)
    assert exc.value.code == "service_name_exists"
    with pytest.raises(Invalid) as exc:
        svc.create_service("x", "", "pol_nope", actor="t", now=now)
    assert exc.value.code == "policy_not_found"
    with pytest.raises(Invalid) as exc:
        svc.create_service("x", "", pid, "urgent", actor="t", now=now)
    assert exc.value.code == "invalid_severity"
    with pytest.raises(Invalid) as exc:
        svc.update_service(svc2["id"], {"enabled": 1}, actor="t", now=now)
    assert exc.value.code == "invalid_enabled"
    with pytest.raises(Invalid) as exc:
        svc.update_service(svc2["id"], {"unknown": 1}, actor="t", now=now)
    assert exc.value.code == "invalid_fields"
    with pytest.raises(Conflict) as exc:
        svc.update_service(svc2["id"], {"name": "checkout"}, actor="t", now=now)
    assert exc.value.code == "service_name_exists"
    with pytest.raises(NotFound):
        svc.get_service("svc_missing")


# ------------------------------------------------------------------ Key
def test_key_create_authenticate_revoke(box):
    svc, now = box.svc, BASE_NOW
    cat = make_catalog(svc, now)
    public, token = svc.create_key("演示管理员", ["*", "read"], actor="root", now=now + 30)
    assert token.startswith("sk_" + public["prefix"] + ".")
    assert public["scopes"] == ["*"]
    assert parse_token(token) == (public["prefix"], token.split(".", 1)[1])
    assert "digest" not in public and "token" not in public
    row = fetch("api_keys", box.db_path, "prefix=?", (public["prefix"],))[0]
    assert row["digest"] == hash_secret(token.split(".", 1)[1])
    assert token.split(".", 1)[1] not in str(row)
    principal = svc.authenticate(token)
    assert principal is not None and principal.allows(("admin",)) and principal.actor == "key:" + public["prefix"]
    assert svc.authenticate(token + "x") is None
    assert svc.authenticate("garbage") is None
    assert svc.authenticate("sk_zzzzzzzz.secret") is None
    listed = svc.list_keys()
    assert len(listed) == 1 and "digest" not in listed[0]

    bound, btoken = svc.create_key("林夏响应", ["read", "respond"], user_id=cat["users"][0]["id"], actor="root", now=now + 31)
    bp = svc.authenticate(btoken)
    assert bp is not None and bp.actor == cat["users"][0]["id"]
    assert not bp.allows(("admin",))
    assert bp.allows(("read",)) and bp.allows(("respond",))
    revoked = svc.revoke_key(bound["prefix"], actor="root", now=now + 32)
    assert revoked["active"] is False and svc.authenticate(btoken) is None
    with pytest.raises(Conflict) as exc:
        svc.revoke_key(bound["prefix"], actor="root", now=now + 33)
    assert exc.value.code == "key_already_revoked"
    # 最后一个管理员 Key 不可吊销
    with pytest.raises(Conflict) as exc:
        svc.revoke_key(public["prefix"], actor="root", now=now + 34)
    assert exc.value.code == "last_admin_key"
    svc.create_key("第二管理员", ["admin"], actor="root", now=now + 35)
    assert svc.revoke_key(public["prefix"], actor="root", now=now + 36)["active"] is False


def test_key_validation_errors(box):
    svc, now = box.svc, BASE_NOW
    with pytest.raises(Invalid) as exc:
        svc.create_key("x", ["nope"], actor="t", now=now)
    assert exc.value.code == "invalid_scopes"
    with pytest.raises(Invalid) as exc:
        svc.create_key("x", [], actor="t", now=now)
    assert exc.value.code == "invalid_scopes"
    with pytest.raises(Invalid) as exc:
        svc.create_key("x", ["read"], user_id="usr_missing", actor="t", now=now)
    assert exc.value.code == "user_not_found"
    with pytest.raises(Invalid) as exc:
        svc.create_key("", ["read"], actor="t", now=now)
    assert exc.value.code == "invalid_name"
    with pytest.raises(NotFound):
        svc.revoke_key("deadbeef", actor="t", now=now)
    public, _token = svc.create_key("多作用域", ["metrics", "read", "read"], actor="t", now=now)
    assert public["scopes"] == ["metrics", "read"]
