"""Sandbox (Feature 7) without Docker: spec lock-down, archive, tool guards, playbooks,
and the Validation Agent against an in-process fake app."""

import io
import json
import re
import tarfile

import pytest
from django.utils import timezone

from agents.models import AgentTask, TaskType
from sandbox import lifecycle, playbooks
from sandbox.models import SandboxRun
from tools.executor import execute_tool
from tools.impl import runtime

pytestmark = pytest.mark.django_db


# --- container spec ---------------------------------------------------------------------------


def test_container_spec_is_locked_down(scan):
    run = SandboxRun.objects.create(scan=scan, purpose="validation")
    spec = lifecycle._spec(run, network="vibeshield_sandbox_run", phase="run")
    assert spec["privileged"] is False
    assert spec["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in spec["security_opt"]
    assert spec["user"] == "1000:1000"
    assert spec["pids_limit"] == 256 and spec["mem_limit"] == "1024m"
    assert spec["nano_cpus"] == 1_000_000_000
    for forbidden in (
        "volumes",
        "binds",
        "mounts",
        "devices",
        "ports",
        "cap_add",
        "network_mode",
        "pid_mode",
        "ipc_mode",
        "userns_mode",
    ):
        assert forbidden not in spec
    assert not any(k.lower().endswith(("key", "token", "password")) for k in spec["environment"])


def test_workspace_archive_skips_vcs_dependencies_and_links(tmp_path):
    root = tmp_path / "ws"
    (root / ".git").mkdir(parents=True)
    (root / "node_modules" / "x").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "src" / "app.js").write_text("ok")
    (root / ".git" / "config").write_text("token")
    (root / "node_modules" / "x" / "i.js").write_text("dep")
    try:
        (root / "link").symlink_to("/etc/passwd")
    except OSError:
        pass
    with tarfile.open(fileobj=io.BytesIO(lifecycle._workspace_archive(root))) as tar:
        names = tar.getnames()
        assert all(m.uid == 1000 for m in tar.getmembers())
    assert "app/src/app.js" in names
    assert not any(".git" in n or "node_modules" in n or n.endswith("link") for n in names)


def test_start_command_rejects_shell_operators():
    with pytest.raises(lifecycle.SandboxError):
        lifecycle.sandbox_command("npm start && curl evil")


# --- fake app + fake sandbox ------------------------------------------------------------------

ORDERS = {101: (1, "Mechanical keyboard"), 201: (2, "Noise-cancelling headphones")}
TOKENS = {"tok-alice": 1, "tok-bob": 2}


def fake_orders_app(fixed: bool):
    def handle(base_url, method, path, headers, data):
        def reply(status, body):
            return {
                "status": status,
                "headers": {},
                "body": json.dumps(body),
                "truncated": False,
                "elapsed_ms": 1,
            }

        if path == "/api/login" and method == "GET":  # like Express: no GET handler
            return reply(404, {})
        if path == "/api/login":
            creds = json.loads(data)
            token = {"alice": "tok-alice", "bob": "tok-bob"}.get(creds["username"])
            return reply(200, {"token": token}) if token else reply(401, {})
        user = TOKENS.get((headers.get("authorization") or "").removeprefix("Bearer "))
        if user is None:
            return reply(401, {"error": "auth"})
        if path == "/api/orders":
            return reply(
                200, [{"id": i, "item": item} for i, (o, item) in ORDERS.items() if o == user]
            )
        match = re.match(r"^/api/orders/(\d+)$", path)
        if match and int(match[1]) in ORDERS:
            owner, item = ORDERS[int(match[1])]
            if fixed and owner != user:
                return reply(403, {"error": "forbidden"})
            return reply(200, {"id": int(match[1]), "item": item})
        return reply(404, {})

    return handle


@pytest.fixture
def fake_sandbox(monkeypatch, scan):
    state = {"fixed": False, "started": 0, "destroyed": 0}
    scan.project.scan_settings = {
        "test_accounts": {
            "users": [{"username": "alice", "password": "a"}, {"username": "bob", "password": "b"}]
        }
    }
    scan.project.save()

    def start(run, workspace, **kwargs):
        state["started"] += 1
        run.status = "running"
        run.started_at = timezone.now()
        run.runtime = {"base_url": "http://vs-sbx-test:3000", "container": "c", "sessions": {}}
        run.save()
        return run

    def destroy(run):
        state["destroyed"] += 1
        run.destroyed_at = timezone.now()
        run.status = "succeeded"
        run.save()
        return run

    monkeypatch.setattr(lifecycle, "start", start)
    monkeypatch.setattr(lifecycle, "destroy", destroy)
    monkeypatch.setattr(runtime, "_http", lambda *a: fake_orders_app(state["fixed"])(*a))
    return state


def runtime_task(scan, finding=None):
    from scans.workspace import repo_dir

    repo_dir(scan.pk).mkdir(parents=True, exist_ok=True)
    return AgentTask.objects.create(
        scan=scan,
        finding=finding,
        type=TaskType.VALIDATE_FINDING,
        queue="validation_queue",
        attempt=1,
    )


# --- runtime tool guards ----------------------------------------------------------------------


def test_requests_need_a_running_sandbox(scan):
    task = runtime_task(scan)
    result = execute_tool("send_http_request", {"path": "/"}, caller="validation", agent_task=task)
    assert result.status == "denied" and "start_sandbox" in result.error["message"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": "http://169.254.169.254/latest/meta-data"},
        {"path": "/x\r\nHost: evil"},
        {"path": "/", "headers": {"Host": "evil.example"}},
        {"path": "/", "headers": {"X-Test": "a\r\nb"}},
        {"path": "/", "method": "TRACE"},
    ],
)
def test_request_arguments_are_validated(scan, fake_sandbox, arguments):
    task = runtime_task(scan)
    assert execute_tool("start_sandbox", {}, caller="validation", agent_task=task).ok
    assert (
        execute_tool("send_http_request", arguments, caller="validation", agent_task=task).status
        == "denied"
    )


def test_session_injection_and_redaction(scan, fake_sandbox):
    task = runtime_task(scan)
    execute_tool("start_sandbox", {}, caller="validation", agent_task=task)
    result = execute_tool(
        "send_http_request",
        {"path": "/api/orders", "as_user": "bob"},
        caller="validation",
        agent_task=task,
    )
    assert result.ok and "Noise-cancelling" in result.output["response"]["body"]
    assert result.output["request"]["headers"]["authorization"] == "<session of bob>"
    assert (
        execute_tool(
            "send_http_request",
            {"path": "/", "as_user": "mallory"},
            caller="validation",
            agent_task=task,
        ).status
        == "denied"
    )


def test_only_runtime_agents_use_runtime_tools(scan):
    task = runtime_task(scan)
    for caller in ["mapper", "security_analyzer", "investigation", "remediation"]:
        assert execute_tool("start_sandbox", {}, caller=caller, agent_task=task).status == "denied"


def test_start_is_idempotent_and_stop_destroys(scan, fake_sandbox):
    task = runtime_task(scan)
    first = execute_tool("start_sandbox", {}, caller="validation", agent_task=task)
    second = execute_tool("start_sandbox", {}, caller="validation", agent_task=task)
    assert first.output["sandbox_run_id"] == second.output["sandbox_run_id"]
    assert fake_sandbox["started"] == 1
    assert execute_tool("stop_sandbox", {}, caller="validation", agent_task=task).output["stopped"]
    assert fake_sandbox["destroyed"] == 1


# --- playbooks --------------------------------------------------------------------------------

USERS = [{"username": "alice", "role": "user"}, {"username": "bob", "role": "user"}]


def test_idor_playbook_confirms_and_replays(scan, fake_sandbox):
    task = runtime_task(scan)
    execute_tool("start_sandbox", {}, caller="validation", agent_task=task)
    driver = playbooks.Driver(task)
    outcome = playbooks.object_level(driver, "/api/orders/:id", "GET", USERS)
    assert outcome.outcome == "confirmed"
    assert outcome.regression_check == {
        "login_as": "alice",
        "method": "GET",
        "path": "/api/orders/201",
        "vulnerable_if": {"status": [200], "body_contains": "Noise-cancelling headphones"},
    }
    assert playbooks.replay(driver, outcome.regression_check)["vulnerable"]
    fake_sandbox["fixed"] = True  # the patched app now returns 403
    replay = playbooks.replay(driver, outcome.regression_check)
    assert replay == {"vulnerable": False, "status": 403, "body_excerpt": '{"error": "forbidden"}'}


def test_idor_playbook_on_fixed_app_is_not_reproduced(scan, fake_sandbox):
    fake_sandbox["fixed"] = True
    task = runtime_task(scan)
    execute_tool("start_sandbox", {}, caller="validation", agent_task=task)
    outcome = playbooks.object_level(playbooks.Driver(task), "/api/orders/:id", "GET", USERS)
    assert outcome.outcome == "not_reproduced"


def test_playbook_helpers():
    assert playbooks.collection_path("/api/orders/:id") == "/api/orders"
    assert playbooks.collection_path("/api/notes/search") == "/api/notes"
    assert playbooks.collection_path("/api/orders/:pk/") == "/api/orders/"  # Django
    assert playbooks.query_params("const q = String(req.query.q || '')") == ["q"]
    assert playbooks.as_items({"data": [{"id": 1}]}) == [{"id": 1}]


# --- Validation Agent end to end (fake sandbox, mock LLM) -------------------------------------


def test_validation_agent_confirms_idor(scan, finding, fake_sandbox):
    from agents.definitions.validation import validate_finding
    from findings.models import Evidence

    task = runtime_task(scan, finding)
    result = validate_finding(task)
    assert result.output["outcome"] == "confirmed"
    assert result.output["regression_check"]["path"] == "/api/orders/201"
    exploit = Evidence.objects.get(finding=finding, kind="http_exchange", supports="for")
    assert exploit.content["response"]["status"] == 200
    assert exploit.content["phase"] == "before_fix"
    assert fake_sandbox["destroyed"] == 1  # stop_sandbox always runs


def test_validation_without_test_accounts_is_not_validatable(scan, finding, fake_sandbox):
    from agents.definitions.validation import validate_finding

    scan.project.scan_settings = {}
    scan.project.save()
    result = validate_finding(runtime_task(scan, finding))
    assert result.output["outcome"] == "not_validatable" and fake_sandbox["destroyed"] == 1


def test_unreplayable_llm_claim_is_rejected(scan, finding, fake_sandbox):
    from agents.definitions.validation import validate_finding
    from vibeshield.llm.mock import clear_scripts, respond, set_script

    fake_sandbox["fixed"] = True  # playbook cannot reproduce
    set_script(
        "validation",
        [
            respond(
                tool_calls=[
                    (
                        "submit_result",
                        {
                            "status": "succeeded",
                            "confidence": 0.99,
                            "output": {
                                "outcome": "confirmed",
                                "reason": "trust me",
                                "regression_check": {
                                    "login_as": "alice",
                                    "path": "/api/orders/201",
                                    "vulnerable_if": {"status": [200]},
                                },
                            },
                        },
                    )
                ]
            )
        ],
    )
    try:
        result = validate_finding(runtime_task(scan, finding))
    finally:
        clear_scripts()
    assert result.output["outcome"] == "not_reproduced"
    assert "did not reproduce on replay" in result.output["reason"]


def test_sandbox_failure_is_not_validatable(scan, finding, monkeypatch):
    from agents.definitions.validation import validate_finding

    def broken(run, workspace, **kwargs):
        raise lifecycle.SandboxError("npm ci failed")

    monkeypatch.setattr(lifecycle, "start", broken)
    result = validate_finding(runtime_task(scan, finding))
    assert result.output["outcome"] == "not_validatable"
    assert "npm ci failed" in result.output["reason"]


def test_route_styles_are_normalized():
    from agents.definitions.validation import normalize_route

    assert normalize_route("/api/orders/{id}") == "/api/orders/:id"
    assert normalize_route("/api/orders/[orderId]/items") == "/api/orders/:orderId/items"
    assert normalize_route("/api/orders/:id") == "/api/orders/:id"


def test_service_env_and_placeholders(scan):
    run = SandboxRun.objects.create(scan=scan, purpose="validation")
    env = lifecycle.app_env(
        run, {"services": ["postgres", "redis"], "env": {"DB_HOST": "{postgres}", "SECRET": "x"}}
    )
    host = f"vs-sbx-{run.pk}-postgres"
    assert env["DATABASE_URL"] == f"postgresql://vibeshield:vibeshield@{host}:5432/app"
    assert env["REDIS_URL"] == f"redis://vs-sbx-{run.pk}-redis:6379"
    assert env["DB_HOST"] == host and env["SECRET"] == "x"


def test_cookie_session_login(scan, monkeypatch):
    from sandbox.models import SandboxRun as Run

    scan.project.scan_settings = {
        "test_accounts": {
            "login_path": "/auth/login",
            "login_mode": "cookie",
            "username_field": "email",
            "users": [{"username": "alice@x.test", "password": "pw"}],
        }
    }
    scan.project.save()
    task = runtime_task(scan)
    Run.objects.create(
        scan=scan,
        agent_task=task,
        purpose="validation",
        status="running",
        runtime={"base_url": "http://sbx", "sessions": {}},
    )
    seen = []

    def fake_http(base_url, method, path, headers, data):
        seen.append((path, headers, data))
        if path == "/auth/login" and method == "GET":  # CSRF pre-check: none here
            return {
                "status": 404,
                "headers": {},
                "body": "",
                "truncated": False,
                "elapsed_ms": 1,
                "set_cookies": [],
            }
        if path == "/auth/login":
            assert json.loads(data) == {"email": "alice@x.test", "password": "pw"}
            return {
                "status": 200,
                "headers": {},
                "body": "{}",
                "truncated": False,
                "elapsed_ms": 1,
                "set_cookies": ["connect.sid=s%3Aabc; Path=/; HttpOnly"],
            }
        return {
            "status": 200,
            "headers": {},
            "body": "[]",
            "truncated": False,
            "elapsed_ms": 1,
            "set_cookies": [],
        }

    monkeypatch.setattr(runtime, "_http", fake_http)
    result = execute_tool(
        "send_http_request",
        {"path": "/api/invoices", "as_user": "alice@x.test"},
        caller="validation",
        agent_task=task,
    )
    assert result.ok
    assert seen[-1][1]["cookie"] == "connect.sid=s%3Aabc"
    assert result.output["request"]["headers"]["cookie"] == "<session of alice@x.test>"
    assert "set_cookies" not in result.output["response"]


def test_django_csrf_session_login(scan, monkeypatch):
    """Django: GET the login form for csrftoken, POST it back, keep the rotated token (D-043)."""
    from urllib.parse import parse_qs

    from sandbox.models import SandboxRun as Run

    scan.project.scan_settings = {
        "test_accounts": {
            "login_path": "/accounts/login/",
            "login_mode": "cookie",
            "login_format": "form",
            "users": [{"username": "alice", "password": "pw"}],
        }
    }
    scan.project.save()
    task = runtime_task(scan)
    Run.objects.create(
        scan=scan,
        agent_task=task,
        purpose="validation",
        status="running",
        runtime={"base_url": "http://sbx", "sessions": {}},
    )
    seen = []

    def reply(status=200, body="", cookies=()):
        return {
            "status": status,
            "headers": {},
            "body": body,
            "truncated": False,
            "elapsed_ms": 1,
            "set_cookies": list(cookies),
        }

    def fake_http(base_url, method, path, headers, data):
        seen.append((method, path, headers, data))
        if path == "/accounts/login/" and method == "GET":
            form = '<input type="hidden" name="csrfmiddlewaretoken" value="formtok">'
            return reply(body=form, cookies=["csrftoken=cookietok; Path=/"])
        if path == "/accounts/login/":
            assert parse_qs(data.decode())["csrfmiddlewaretoken"] == ["formtok"]
            assert headers["x-csrftoken"] == "formtok"
            assert headers["cookie"] == "csrftoken=cookietok"
            return reply(302, cookies=["csrftoken=newtok; Path=/", "sessionid=s1; HttpOnly"])
        return reply(body="{}")

    monkeypatch.setattr(runtime, "_http", fake_http)
    result = execute_tool(
        "send_http_request",
        {"method": "POST", "path": "/api/orders/2/", "as_user": "alice"},
        caller="validation",
        agent_task=task,
    )
    assert result.ok, result.error
    method, path, headers, _ = seen[-1]
    assert headers["cookie"] == "csrftoken=newtok; sessionid=s1"
    assert headers["x-csrftoken"] == "newtok"  # unsafe method: the post-login token is sent
    assert result.output["request"]["headers"]["x-csrftoken"] == "<csrf token>"
