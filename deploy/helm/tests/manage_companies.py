#!/usr/bin/env python3
"""Lets the tenant admin tool create, change and remove companies, and checks that it can do nothing else.

Acceptance criteria: plan/specs/tenant-admin.md, section 11. The companies are compared with the checks of isolation.py.

    python deploy/helm/tests/manage_companies.py --context kind-kind --older-tag 1.0.0 --tag 1.1.0

Both tags need all three images. The portal images can be the same ones: what is checked is which tag and which chart run.
"""
import base64
import collections
import hashlib
import http.client
import json
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

PREFIX = "company-mgtest"
if "--older-tag" not in sys.argv[:-1]:
    sys.exit("--older-tag is required: the version that the companies are upgraded from.")
position = sys.argv.index("--older-tag")
OLDER = sys.argv[position + 1]
sys.argv[position:position + 2] = ["--prefix", PREFIX]
import isolation  # noqa: E402  Reads the options above.
from isolation import args, check, kubectl, run  # noqa: E402

TOOL = "tromba-operator"
CHARTS = isolation.CHART.parent
ACCOUNT = f"system:serviceaccount:{TOOL}:{TOOL}"
QUIET = {f"BackgroundJobs__{job}__Enabled": "false" for job in ("FeedSync", "ActiveScan", "PackageHealthSync")}
RESTRICTED = {"pod-security.kubernetes.io/enforce": "restricted"}


class Tool:
    def __init__(self):
        self.password = secrets.token_urlsafe(24)
        self.tunnel = None
        self.answers = []
        self.log = ""

    def install(self):
        kubectl(TOOL, "create", "namespace", TOOL)
        kubectl(TOOL, "label", "namespace", TOOL, "pod-security.kubernetes.io/enforce=restricted")
        isolation.create_secret(TOOL, "database", {"database-admin-password": self.password})
        self.apply(OLDER)

    def apply(self, tag):
        run("helm", "--kube-context", args.context, "-n", TOOL, "upgrade", "--install", TOOL, str(CHARTS / TOOL), "-f", "-",
            "--wait", "--timeout", "2m", stdin=json.dumps({
                "image": {"tag": tag, "pullPolicy": "Never"},
                "database": {"host": f"postgres.{PREFIX}-db.svc.cluster.local", "user": "cloudadmin", "secretName": "database", "sslMode": "Require"},
                "companies": {"domain": f"{PREFIX}.test", "values": {"extraEnv": QUIET}},
            }))
        self.connect()

    def _open_tunnel(self):
        if self.tunnel:
            self.tunnel.kill()
            self.tunnel.wait()
        self.tunnel, self.port = isolation.port_forward(TOOL, f"deployment/{TOOL}", 8080)

    def connect(self):
        self._open_tunnel()

        def ready():
            try:
                status, body = self.call("GET", "")
                return status == 200 and body["management"].get("problem") is None
            except (OSError, http.client.HTTPException):
                self._open_tunnel()
                return False

        wait_for("the tool can change companies", ready)

    def call(self, method, path, body=None, origin=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        headers = {"Content-Type": "application/json", "Origin": origin or f"http://127.0.0.1:{self.port}"}
        connection.request(method, "/api/companies" + path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        content = response.read().decode()
        self.answers.append(content)
        return response.status, json.loads(content) if content else None

    def download(self, name, backup):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        connection.request("GET", f"/api/companies/{name}/backups/{backup}")
        return connection.getresponse().read()

    def backups(self, name):
        return self.call("GET", f"/{name}/backups")[1]

    def do(self, action, name):
        """One operation from start to end, or the refusal."""
        status, answer = self.call("POST", f"/{name}/{action}")
        return self.finish(name) if status == 202 else (status, answer.get("detail"))

    def die(self, name, moment, ready):
        """Kills the tool in the middle of an operation, and starts it again."""
        wait_for(moment, ready)
        self.keep_log()
        old_pods = set(kubectl(TOOL, "get", "pods", "-l", f"app.kubernetes.io/name={TOOL}",
                               "-o", "jsonpath={.items[*].metadata.name}").stdout.split())
        kubectl(TOOL, "delete", "pod", "-l", f"app.kubernetes.io/name={TOOL}", "--force", "--grace-period=0")

        def replacement_ready():
            pods = json.loads(kubectl(TOOL, "get", "pods", "-l", f"app.kubernetes.io/name={TOOL}", "-o", "json").stdout)["items"]
            return any(
                pod["metadata"]["name"] not in old_pods
                and not pod["metadata"].get("deletionTimestamp")
                and any(c.get("type") == "Ready" and c.get("status") == "True" for c in pod.get("status", {}).get("conditions", []))
                for pod in pods
            )

        wait_for("a replacement operator pod is ready", replacement_ready)
        kubectl(TOOL, "rollout", "status", f"deployment/{TOOL}", "--timeout=60s")
        self.connect()
        check("the interruption is shown", self.company(name)["lastOperation"]["result"], "Interrupted")

    def keep_log(self):
        """A pod takes its log with it."""
        self.log += kubectl(TOOL, "logs", f"deployment/{TOOL}").stdout
        return self.log

    def create(self, name):
        return self.call("POST", "", {"name": name, "adminEmail": f"admin@{name}.test"})

    def company(self, name):
        return next((c for c in self.call("GET", "")[1]["companies"] if c["name"] == name), None)

    def finish(self, name):
        """The result of its last operation, once that has ended."""
        wait_for(f"the operation of {name}", lambda: self.company(name)["lastOperation"]["result"] != "Running", 400)
        last = self.company(name)["lastOperation"]
        return last["result"], last.get("error")


def wait_for(what, ready, seconds=60):
    deadline = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > deadline:
            sys.exit(f"Waited {seconds} seconds for: {what}")
        time.sleep(0.5)


def short(letter):
    return f"{PREFIX}-{letter}".removeprefix("company-")


def created_company(letter):
    company = isolation.Company(letter)
    company.database = company.namespace.replace("-", "_")
    company.hostname = f"{short(letter)}.{PREFIX}.test"
    company.email = f"admin@{short(letter)}.test"
    return company


def secret(namespace, key):
    return base64.b64decode(kubectl(namespace, "get", "secret", "tromba-portal", "-o", f"jsonpath={{.data.{key}}}").stdout).decode()


def query(sql):
    return kubectl(f"{PREFIX}-db", "exec", "postgres", "--", "psql", "-U", "postgres", "-Atc", sql).stdout.split()


def verify_creating(tool, companies):
    print("\nCreating")
    for company in companies:
        status, answer = tool.create(short(company.name))
        check(f"{company.name}: is accepted", status, 202)
        company.admin_password = answer["adminPassword"]
        check(f"{company.name}: a second request is refused while the first one runs", tool.create(short(company.name))[0], 409)
    for company in companies:
        check(f"{company.name}: is created", tool.finish(short(company.name)), ("Succeeded", None))
        company.database_password = secret(company.namespace, "database-password")
        found = tool.company(short(company.name))
        check(f"{company.name}: runs", (found["state"], found["version"], found["address"]), ("Running", OLDER, f"https://{company.hostname}"))
        check(f"{company.name}: cannot be created again", tool.create(short(company.name))[0], 409)


def verify_interruption(tool):
    print("\nAn interrupted creation")
    company = created_company("z")
    name = short("z")
    password = tool.create(name)[1]["adminPassword"]
    release = lambda: kubectl(company.namespace, "get", "secret", "-l", "owner=helm", "-o", "jsonpath={.items[*].metadata.labels.status}", may_fail=True).stdout
    tool.die(name, "Helm has started", lambda: release() == "pending-install")
    status, answer = tool.create(name)
    check("can be repeated, without showing the password again", (status, answer.get("adminPassword")), (202, None))
    check("then succeeds", tool.finish(name), ("Succeeded", None))
    check("leaves one release", release(), "deployed")
    check("leaves one database", query("select datname from pg_database where datname like '%mgtest_z%'"), [company.database])
    check("keeps the first password", secret(company.namespace, "bootstrap-admin-password") == password, True)
    check("gives its access back", kubectl(company.namespace, "get", "rolebinding", "tromba-company", may_fail=True).returncode != 0, True)
    company.admin_password = password
    company.connect()
    company.sign_in()
    company.tunnel.kill()
    return company


def verify_suspending(tool, x):
    print("\nSuspending and resuming")
    name = short(x.name)
    projects = x.everything_settled()["projects"]
    check("suspend", (tool.call("POST", f"/{name}/suspend")[0], tool.finish(name)), (202, ("Succeeded", None)))
    check("no API is left", kubectl(x.namespace, "get", "pods", "-l", "app.kubernetes.io/component=backend", "-o", "name").stdout, "")
    check("it is shown", tool.company(name)["state"], "Suspended")
    check("not twice", tool.call("POST", f"/{name}/suspend")[0], 409)
    check("resume", (tool.call("POST", f"/{name}/resume")[0], tool.finish(name)), (202, ("Succeeded", None)))
    x.connect()
    check("its data is still there", x.everything_settled()["projects"], projects)
    check("the history has all three", [o["action"] for o in tool.call("GET", f"/{name}/operations")[1]], ["Resume", "Suspend", "Create"])


def verify_older_version(tool):
    """A company that was installed by hand, with an older chart and an image that this tool does not know."""
    print("\nSuspending an older company")
    old = created_company("old")
    create_namespace(old.namespace, RESTRICTED)
    isolation.create_secret(old.namespace, "tromba-portal", {"database-password": "x", "bootstrap-admin-password": "x" * 12})
    with tempfile.TemporaryDirectory() as folder:
        chart = pathlib.Path(folder) / "tromba-portal"
        shutil.copytree(isolation.CHART, chart)
        for file, before, after in (("Chart.yaml", "version: 0.1.0", "version: 0.0.9"), ("templates/web.yaml", "periodSeconds: 20", "periodSeconds: 21")):
            text = (chart / file).read_text(encoding="utf-8")
            assert before in text, file
            (chart / file).write_text(text.replace(before, after), encoding="utf-8")
        run("helm", "--kube-context", args.context, "-n", old.namespace, "install", "byhand", str(chart), "-f", "-", stdin=json.dumps({
            "hostname": old.hostname, "image": {"tag": "0.0.9", "pullPolicy": "Never"}, "secretName": "tromba-portal",
            "bootstrapAdminEmail": old.email, "database": {"host": "nowhere.test"}}))
    manifest = lambda: run("helm", "--kube-context", args.context, "-n", old.namespace, "get", "manifest", "byhand").stdout
    secrets_as_tool = lambda: kubectl(old.namespace, "get", "secrets", f"--as={ACCOUNT}", may_fail=True).returncode == 0
    before = manifest()
    check("before the first change, its passwords are closed to the tool", secrets_as_tool(), False)
    check("suspend", (tool.call("POST", f"/{short('old')}/suspend")[0], tool.finish(short("old"))), (202, ("Succeeded", None)))
    # Without the order, because this computer can have another version of Helm than the tool.
    lines = lambda text: collections.Counter(line.strip() for line in text.splitlines() if line.strip() and not line.startswith(("#", "---")))
    check("nothing but the number of API pods changed", (lines(before) - lines(after := manifest()), lines(after) - lines(before)),
          (collections.Counter(["replicas: 1"]), collections.Counter(["replicas: 0"])))
    check("afterwards, its passwords are closed again", secrets_as_tool(), False)
    release = json.loads(run("helm", "--kube-context", args.context, "-n", old.namespace, "list", "-o", "json").stdout)
    check("the chart is the old one", [r["chart"] for r in release], ["tromba-portal-0.0.9"])

    print("\nKeeping the tool out of a company")
    run("helm", "--kube-context", args.context, "-n", old.namespace, "upgrade", "byhand", str(isolation.CHART), "--reuse-values",
        "--set", "operatorAccess=false")
    wait_for("the company is closed", lambda: tool.company(short("old"))["state"] == "NoAccess", 15)
    check("it cannot be changed", tool.call("POST", f"/{short('old')}/resume")[0], 409)


def manifest(company):
    return run("helm", "--kube-context", args.context, "-n", company.namespace, "get", "manifest", "tromba").stdout


def installed(company):
    """The chart of the newest revision, and the image that the API really has."""
    revisions = json.loads(run("helm", "--kube-context", args.context, "-n", company.namespace, "history", "tromba", "-o", "json").stdout)
    image = kubectl(company.namespace, "get", "deployment", "backend", "-o", "jsonpath={..containers[0].image}").stdout
    return revisions[-1]["chart"], image.split(":")[-1]


def verify_backup_and_upgrade(tool, x, y, z):
    old, new = (f"tromba-portal-{OLDER}", OLDER), (f"tromba-portal-{args.tag}", args.tag)
    name = short("x")
    print("\nA backup of an older company")
    tool.keep_log()
    tool.apply(args.tag)
    check("it is behind the new tool", tool.company(name)["versionStatus"], "Behind")
    before = manifest(x)
    # More than the tool copies at once.
    kubectl(x.namespace, "exec", "deployment/backend", "--", "sh", "-c", "mkdir -p /var/lib/tromba/reports; head -c 40000000 /dev/urandom > /var/lib/tromba/reports/big")
    check("backup", tool.do("backup", name), ("Succeeded", None))
    check("its chart, images and settings are the same", (manifest(x) == before, installed(x)), (True, old))
    check("the maintenance pod is gone", kubectl(x.namespace, "get", "pods", "-l", "app.kubernetes.io/component=maintenance", "-o", "name").stdout, "")
    backup = tool.backups(name)[0]
    content = tool.download(name, backup["id"])
    check("it is a large one", backup["size"] > 40_000_000, True)
    check("the download is complete", (hashlib.sha256(content).hexdigest(), len(content), backup["version"]), (backup["sha256"], backup["size"], OLDER))

    print("\nAn upgrade whose backup fails")
    query(f"alter role {x.database} nologin")
    result, error = tool.do("upgrade", name)
    query(f"alter role {x.database} login")
    check("fails, and says why", (result, "not permitted to log in" in (error or "")), ("Failed", True))
    check("changed nothing", (manifest(x) == before, installed(x), len(tool.backups(name))), (True, old, 1))

    print("\nA restore by hand after the failed upgrade")
    maintenance = lambda on, *options: run("helm", "--kube-context", args.context, "-n", x.namespace, "upgrade", "tromba", str(isolation.CHART), "--reuse-values",
                                        "--set", f"maintenance.enabled={on}", *options)
    maintenance("true", "--wait")
    status, reason = tool.do("upgrade", name)
    check("the tool refuses an upgrade meanwhile", (status, "maintenance pod" in (reason or "")), (409, True))
    check("the pod of the owner still runs", kubectl(x.namespace, "get", "pod", "maintenance-0", "-o", "jsonpath={.status.phase}").stdout, "Running")
    # Without waiting: the pod needs up to 30 seconds to stop, and must not be in the way of the upgrade meanwhile.
    maintenance("false")

    print("\nAn upgrade")
    x.connect()
    projects = x.everything_settled()["projects"]
    check("upgrade", tool.do("upgrade", name), ("Succeeded", None))
    check("the new version runs", (installed(x), tool.company(name)["versionStatus"]), (new, "Current"))
    check("it made a backup first", [b["version"] for b in tool.backups(name)], [OLDER, OLDER])
    x.connect()
    check("the data is still there", x.everything_settled()["projects"], projects)
    check("not twice", tool.do("upgrade", name)[0], 409)
    check("the others are unchanged", [installed(company) for company in (y, z)], [old, old])

    for company, then in ((y, "upgrade"), (z, "suspend")):
        print(f"\nAn interrupted upgrade, and then: {then}")
        name = short(company.name)
        check("is accepted", tool.call("POST", f"/{name}/upgrade")[0], 202)
        tool.die(name, "the new version starts", lambda: installed(company)[1] == args.tag)
        check(then, tool.do(then, name), ("Succeeded", None))
        # The new version may have changed the database, so the old one must not come back.
        check("the new version stays", installed(company), new)
        check("the only backup is the one from before", [b["version"] for b in tool.backups(name)], [OLDER])


def verify_removing(tool, x, y):
    print("\nRemoving")
    name = short("y")
    remove = lambda typed=name: tool.call("DELETE", f"/{name}", {"name": typed, "skipBackup": False})
    changed = lambda before, after: {path: isolation.difference(before[path], after[path]) for path in before if before[path] != after[path]}
    y.connect()
    x_before, y_before = x.everything_settled(), y.everything_settled()
    check("not while it runs", remove()[0], 409)
    check("suspend", tool.do("suspend", name), ("Succeeded", None))
    check("not with a wrong name", remove(short("x"))[0], 400)
    query(f"create database {y.database}_old owner {y.database}")
    check("not while an old database of it exists", remove()[0], 409)
    check("then nothing is gone", query(f"select count(*) from pg_database where datname like '{y.database}%'"), ["2"])
    query(f"drop database {y.database}_old")
    check("is accepted", remove()[0], 202)
    wait_for("the end of the removal", lambda: tool.call("GET", f"/{name}/operations")[1][0]["result"] != "Running", 300)
    last = tool.call("GET", f"/{name}/operations")[1][0]
    check("succeeds, and stays in the history", (last["action"], last["result"], last.get("error")), ("Remove", "Succeeded", None))
    check("it is not in the list", tool.company(name), None)
    check("no database and no user is left", query(f"select datname from pg_database where datname like '{y.database}%' "
                                                   f"union all select rolname from pg_roles where rolname like '{y.database}%'"), [])
    check("no namespace is left", kubectl("default", "get", "namespace", y.namespace, may_fail=True).returncode != 0, True)
    check("its backups are left", tool.call("GET", "")[1]["removedWithBackups"], [name])
    check("a new company cannot get them", tool.create(name)[0], 409)
    check("x is unchanged", changed(x_before, x.everything_settled()), {})

    print("\nRestoring it from the last backup, the way the operations guide says")
    last_backup = tool.backups(name)[0]
    check("the last backup has the version that ran", last_backup["version"], args.tag)
    isolation.create_database(y)
    y.install(suspended=True, maintenance=True)
    with tempfile.TemporaryDirectory() as folder:
        (pathlib.Path(folder) / "backup.tar").write_bytes(tool.download(name, last_backup["id"]))
        # A relative path, because kubectl takes the colon of a Windows path for a pod name.
        run("kubectl", "--context", args.context, "-n", y.namespace, "cp", "backup.tar", "maintenance-0:/backup/backup.tar", cwd=folder)
    y.maintain("restore")
    y.apply()
    y.connect()
    check("everything is back", changed(y_before, y.everything_settled()), {})
    for backup in tool.backups(name):
        check("a backup can be deleted", tool.call("DELETE", f"/{name}/backups/{backup['id']}")[0], 204)
    check("then none is left", tool.backups(name), [])


def create_namespace(name, labels, *options):
    return kubectl("default", "create", "-f", "-", *options, may_fail=bool(options), stdin=json.dumps(
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}))


def verify_refusals(tool, x):
    print("\nWhat is refused")
    check("a page from elsewhere", tool.call("POST", f"/{short('x')}/suspend", origin="https://evil.example")[0], 403)
    check("a name with other characters", tool.call("POST", "", {"name": "a;b", "adminEmail": "a@b.test"})[0], 400)
    query("create database company_mgtest_left")
    check("the database of a removed company", tool.create("mgtest-left")[0], 409)
    check("a namespace that the tool did not create", tool.create(short("db"))[0], 409)
    check("an address in use", tool.call("POST", "", {"name": "mgtest-other", "hostname": x.hostname, "adminEmail": "a@b.test"})[0], 409)

    # Real requests, because `kubectl auth can-i` does not know the admission policy.
    as_tool = (f"--as={ACCOUNT}", "--dry-run=server")
    refused = lambda result: result.returncode != 0 and re.search("forbidden|denied|attempting to grant", result.stderr) is not None
    bind = lambda namespace, role: kubectl(namespace, "create", "rolebinding", "test", f"--clusterrole={role}", f"--serviceaccount={TOOL}:{TOOL}",
                                           *as_tool, may_fail=True)
    check("the account may create a company", create_namespace(f"{PREFIX}-new", RESTRICTED, *as_tool).returncode, 0)
    check("no namespace of another name", refused(create_namespace("mgtest", RESTRICTED, *as_tool)), True)
    check("no company without the restricted label", refused(create_namespace(f"{PREFIX}-new", {}, *as_tool)), True)
    check("no company with a weaker label", refused(create_namespace(f"{PREFIX}-new", {"pod-security.kubernetes.io/enforce": "baseline"}, *as_tool)), True)
    check("may let itself into a company, for an operation", bind(x.namespace, "tromba-company").returncode, 0)
    for namespace in ("kube-system", "default", TOOL, f"{PREFIX}-db"):
        check(f"not into {namespace}", refused(bind(namespace, "tromba-company")), True)
    check("no other role", refused(bind(x.namespace, "cluster-admin")), True)
    check("no rights for the whole cluster", refused(kubectl("default", "create", "clusterrolebinding", "test", "--clusterrole=tromba-company",
                                                              f"--serviceaccount={TOOL}:{TOOL}", *as_tool, may_fail=True)), True)
    check("no role with more rights", refused(kubectl(x.namespace, "create", "role", "test", "--verb=create", "--resource=pods/exec",
                                                       *as_tool, may_fail=True)), True)
    check("no weaker label for a company", refused(kubectl(x.namespace, "label", "--overwrite", "namespace", x.namespace,
                                                            "pod-security.kubernetes.io/enforce=privileged", *as_tool, may_fail=True)), True)
    # The options go before the command that a pod would run.
    attempt = lambda namespace, *command: run("kubectl", "--context", args.context, f"--as={ACCOUNT}", "-n", namespace, *command, may_fail=True)
    check("between two operations it cannot remove a company", refused(attempt("default", "delete", "namespace", x.namespace, "--dry-run=server")), True)

    # From here on as during an operation. Without the binding, most of this would be refused for that reason alone.
    kubectl(x.namespace, "create", "rolebinding", "tromba-company", "--clusterrole=tromba-company", f"--serviceaccount={TOOL}:{TOOL}")
    wait_for("the binding is in force", lambda: attempt(x.namespace, "get", "secrets").returncode == 0)
    check("during one it can", attempt("default", "delete", "namespace", x.namespace, "--dry-run=server").returncode, 0)
    for namespace, *command in (("kube-system", "get", "secrets"), (TOOL, "get", "secrets"), (f"{PREFIX}-db", "get", "secrets"),
                                (x.namespace, "logs", "deployment/web"), (x.namespace, "exec", "deployment/web", "--", "true"),
                                (x.namespace, "delete", "pvc", "portal-data", "--dry-run=server"),
                                (x.namespace, "create", "role", "test", "--verb=get", "--resource=pods/log", "--dry-run=server"),
                                (x.namespace, "label", "--overwrite", "namespace", x.namespace, "pod-security.kubernetes.io/enforce=privileged", "--dry-run=server"),
                                ("default", "delete", "namespace", f"{PREFIX}-z", "--dry-run=server"),
                                ("default", "delete", "namespace", "kube-public", "--dry-run=server")):
        check(f"no {' '.join(command)} in {namespace}", refused(attempt(namespace, *command)), True)
    kubectl(x.namespace, "delete", "rolebinding", "tromba-company")

    connect = isolation.Company.opens_database(x, "tromba_operator")
    check("a company cannot open the history", "permission denied for database" in connect.stderr, True)


def verify_backups_without_the_server(tool, x):
    print("\nWhile the database server is away")
    name = short("x")
    kubectl(f"{PREFIX}-db", "delete", "pod", "postgres", "--force", "--grace-period=0")
    wait_for("the tool sees it", lambda: tool.call("GET", "")[1]["management"].get("problem"), 90)
    backup = tool.backups(name)[0]
    check("a backup can still be downloaded", hashlib.sha256(tool.download(name, backup["id"])).hexdigest(), backup["sha256"])


def verify_secrecy(tool, companies):
    print("\nPasswords")
    texts = {
        "the log of the tool": tool.keep_log(),
        "the log of the database server": kubectl(f"{PREFIX}-db", "logs", "postgres").stdout,
        "the history": kubectl(f"{PREFIX}-db", "exec", "postgres", "--", "pg_dump", "-U", "postgres", "tromba_operator").stdout,
    }
    check("the tool logs what it did", "Create mgtest-x succeeded" in texts["the log of the tool"], True)
    check("the server logs who creates a user", "CREATE ROLE company_mgtest_x" in texts["the log of the database server"], True)
    passwords = [tool.password] + [secret(c.namespace, key) for c in companies for key in ("database-password", "bootstrap-admin-password")]
    for place, text in texts.items():
        check(f"none in {place}", any(password in text for password in passwords), False)
    counts = [sum(password in answer for answer in tool.answers) for password in passwords]
    check("only the first one of an Admin is shown, once", counts, [0] + [0, 1] * len(companies))


def main():
    x, y = created_company("x"), created_company("y")
    names = [TOOL] + [f"{PREFIX}-{name}" for name in ("db", "x", "y", "z", "old")]
    existing = run("kubectl", "--context", args.context, "get", "namespaces", "-o", "name").stdout.split()
    if any(f"namespace/{name}" in existing for name in names):
        sys.exit(f"One of {', '.join(names)} exists already. Delete it first.")
    tool = Tool()
    try:
        isolation.start_database()
        kubectl(f"{PREFIX}-db", "exec", "-i", "postgres", "--", "psql", "-U", "postgres", stdin=f"alter role cloudadmin password '{tool.password}'")
        # Many managed servers log these statements. From here on this one does too.
        query("alter system set log_statement = 'ddl'")
        query("select pg_reload_conf()")
        tool.install()
        verify_creating(tool, (x, y))
        for company, commit in ((x, "1"), (y, "3")):
            company.connect()
            company.sign_in()
            company.scan(commit, f"isolation-{company.name}")
        isolation.verify(x, y)
        verify_suspending(tool, x)
        z = verify_interruption(tool)
        verify_older_version(tool)
        verify_refusals(tool, x)
        verify_backup_and_upgrade(tool, x, y, z)
        verify_removing(tool, x, y)
        verify_secrecy(tool, (x, z))
        verify_backups_without_the_server(tool, x)
    finally:
        for tunnel in (x.tunnel, y.tunnel, tool.tunnel):
            if tunnel:
                tunnel.kill()
        if not args.keep:
            run("helm", "--kube-context", args.context, "-n", TOOL, "uninstall", TOOL, may_fail=True)
            run("kubectl", "--context", args.context, "delete", "namespace", "--ignore-not-found", "--wait=false", *names, may_fail=True)
            # The next test needs this name again.
            run("kubectl", "--context", args.context, "wait", "--for=delete", f"namespace/{TOOL}", "--timeout=120s", may_fail=True)
    print(f"\n{len(isolation.failures)} failed" if isolation.failures else "\nThe tool manages companies, and nothing else.")
    sys.exit(1 if isolation.failures else 0)


if __name__ == "__main__":
    main()
