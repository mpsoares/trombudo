#!/usr/bin/env python3
"""Installs two companies with the Helm chart and proves that they share nothing.

Acceptance criteria: plan/specs/multi-tenancy.md, section 8.
Both use one PostgreSQL server, prepared with the SQL of the install guide.

    python deploy/helm/tests/isolation.py --context kind-kind --tag test
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import itertools
import json
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
CHART = HERE.parent / "tromba-portal"
GUIDE = HERE.parent / "README.md"
SHARED_PACKAGE = {"ecosystem": "npm", "name": "@isolation/grid", "version": "1.0.0"}

parser = argparse.ArgumentParser()
parser.add_argument("--context", required=True, help="kubectl context of a local test cluster")
parser.add_argument("--tag", required=True, help="tag of the two portal images, already loaded into the cluster")
parser.add_argument("--prefix", default="isolation", help="start of the names of the three namespaces it creates")
parser.add_argument("--keep", action="store_true", help="leave the namespaces for a closer look")
args = parser.parse_args()
# This creates and deletes namespaces, so a production cluster must not be reachable by a typing mistake.
if not re.fullmatch(r"kind-.+|minikube", args.context):
    sys.exit("Only a kind or minikube context is accepted.")

# These change with time alone.
VOLATILE = {"lastUsedAt", "ageDays"}

failures = []


def stable(value):
    if isinstance(value, dict):
        return {key: stable(item) for key, item in value.items() if key not in VOLATILE}
    return [stable(item) for item in value] if isinstance(value, list) else value


def difference(before, after):
    """The start of the first line that differs, so a CI log says where to look."""
    lines = [json.dumps(value, indent=1, sort_keys=True).splitlines() for value in (before, after)]
    pairs = itertools.zip_longest(*lines, fillvalue="nothing")
    return next((f"{old.strip()[:80]} became {new.strip()[:80]}" for old, new in pairs if old != new), "unchanged")


def check(name, actual, expected):
    passed = actual == expected
    print(f"{'ok  ' if passed else 'FAIL'}  {name}" + ("" if passed else f": got {actual!r}, expected {expected!r}"), flush=True)
    if not passed:
        failures.append(name)


def run(*command, stdin=None, may_fail=False, cwd=None):
    result = subprocess.run(command, input=stdin, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=300)
    if result.returncode and not may_fail:
        sys.exit(f"{' '.join(command[:6])} ... failed:\n{result.stdout}{result.stderr}")
    return result


def kubectl(namespace, *command, **options):
    return run("kubectl", "--context", args.context, "-n", namespace, *command, **options)


def port_forward(namespace, target, remote_port, timeout=30):
    """Opens a kubectl port-forward tunnel, retrying across transient pod replacement races."""
    deadline = time.monotonic() + timeout
    last_error = ""
    while True:
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr_file:
            tunnel = subprocess.Popen(
                ["kubectl", "--context", args.context, "-n", namespace, "port-forward", target, f":{remote_port}"],
                stdout=subprocess.PIPE, stderr=stderr_file, text=True)
            for line in tunnel.stdout:
                match = re.search(r":(\d+) ->", line)
                if match:
                    return tunnel, int(match.group(1))
            tunnel.wait(timeout=5)
            stderr_file.seek(0)
            last_error = stderr_file.read().strip() or f"exit code {tunnel.returncode}"
        if time.monotonic() >= deadline:
            sys.exit(f"kubectl port-forward {namespace}/{target} :{remote_port} failed after {timeout}s: {last_error}")
        time.sleep(0.5)


def create_secret(namespace, name, values, kind="generic"):
    with tempfile.TemporaryDirectory() as folder:
        for key, value in values.items():
            (pathlib.Path(folder) / key).write_text(value, encoding="utf-8", newline="")
        kubectl(namespace, "create", "secret", kind, name, f"--from-file={folder}")


class Company:
    def __init__(self, letter):
        self.name = letter
        self.namespace = f"{args.prefix}-{letter}"
        self.database = f"company_{letter}"
        self.hostname = f"{letter}.{args.prefix}.test"
        self.email = f"admin@{letter}.test"
        # The odd characters prove that a password needs no escaping.
        self.database_password = secrets.token_urlsafe(18) + "';\" $(X)="
        self.admin_password = "Aa1!" + secrets.token_urlsafe(18)
        self.cookie = None
        self.key = None
        self.tunnel = None

    def install(self, **state):
        kubectl(self.namespace, "create", "namespace", self.namespace)
        kubectl(self.namespace, "label", "namespace", self.namespace, "pod-security.kubernetes.io/enforce=restricted")
        create_secret(self.namespace, "tromba-portal", {
            "database-password": self.database_password,
            "bootstrap-admin-password": self.admin_password,
        })
        self.apply(**state)

    def apply(self, suspended=False, maintenance=False):
        values = {
            "suspended": suspended,
            "maintenance": {"enabled": maintenance},
            "hostname": self.hostname,
            "image": {"tag": args.tag, "pullPolicy": "Never"},
            "secretName": "tromba-portal",
            "bootstrapAdminEmail": self.email,
            "database": {
                "host": f"postgres.{args.prefix}-db.svc.cluster.local",
                "name": self.database,
                "user": self.database,
                "sslMode": "Require",
            },
            # Nothing may depend on the internet, and no feed may change the data between two readings.
            "extraEnv": {
                "BackgroundJobs__FeedSync__Enabled": "false",
                "BackgroundJobs__ActiveScan__Enabled": "false",
                "BackgroundJobs__PackageHealthSync__Enabled": "false",
            },
        }
        result = run("helm", "--kube-context", args.context, "-n", self.namespace, "upgrade", "--install", "tromba", str(CHART),
                     "-f", "-", "--wait", "--timeout", "3m", stdin=json.dumps(values), may_fail=True)
        if result.returncode:
            self.give_up(f"Installing {self.namespace} failed:\n{result.stderr}")

    def give_up(self, reason):
        sys.exit(f"{reason}\n"
                 + kubectl(self.namespace, "get", "pods", may_fail=True).stdout
                 + kubectl(self.namespace, "logs", "deployment/backend", "--tail=30", may_fail=True).stdout)

    def maintain(self, script, may_fail=False):
        return kubectl(self.namespace, "exec", "maintenance-0", "--", "sh", f"/scripts/{script}.sh", may_fail=may_fail)

    def connect(self):
        if self.tunnel:
            self.tunnel.kill()
            self.tunnel.wait()
        self.tunnel, self.port = port_forward(self.namespace, "service/web", 80)
        # The network of the cluster follows about a second after the API is ready. Until then nginx answers 502.
        deadline = time.monotonic() + 30
        while (status := self.first_answer()) != 200:
            if time.monotonic() > deadline:
                self.give_up(f"The API of {self.name} is not reachable through its web pod: {status}")
            time.sleep(0.5)

    def first_answer(self):
        try:
            return self.call("GET", "/api/v1/auth/config")[0]
        except OSError as error:
            return error

    def call(self, method, path, body=None, cookie=None, key=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {name.replace("_", "-"): value for name, value in headers.items()}
        headers |= {"Host": self.hostname, "Origin": f"https://{self.hostname}"}
        if cookie:
            headers["Cookie"] = cookie
        if key:
            headers["X-Api-Key"] = key
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        content = response.read()
        if response.getheader("Set-Cookie"):
            self.last_cookie = response.getheader("Set-Cookie").split(";")[0]
        try:
            return response.status, json.loads(content)
        except ValueError:
            return response.status, content[:200]

    def must(self, method, path, body=None, **options):
        status, content = self.call(method, path, body, **({"cookie": self.cookie} | options))
        if status >= 300:
            sys.exit(f"{self.name}: {method} {path} answered {status}: {content}")
        return content

    def sign_in(self):
        self.must("POST", "/api/v1/auth/login", {"email": self.email, "password": self.admin_password})
        self.cookie = self.last_cookie
        self.must("POST", "/api/v1/auth/change-password",
                  {"currentPassword": self.admin_password, "newPassword": "Zz9!" + secrets.token_urlsafe(18)})
        self.cookie = self.last_cookie
        self.key = self.must("POST", "/api/v1/api-keys", {"name": "pipeline"})["rawKey"]

    def scan(self, commit, vulnerable_package):
        return self.must("POST", "/api/v1/scans", {
            "projectSlug": "web", "projectName": f"Web of {self.name}", "defaultBranch": "main", "repositoryUrl": None,
            "branch": "main", "commitSha": commit * 40, "createProject": True,
            "packages": [SHARED_PACKAGE, {"ecosystem": "npm", "name": vulnerable_package, "version": "1.0.0", "license": "MIT"}],
            "findings": [{"ecosystem": "npm", "packageName": vulnerable_package, "packageVersion": "1.0.0",
                          "type": "Vulnerability", "externalId": f"CVE-2026-{commit * 4}", "severity": "Critical"}],
        }, key=self.key, cookie=None)

    def shared_package(self):
        """The license and the permission that a pipeline of this company gets for the package both use."""
        answer = self.must("POST", "/api/v1/policy/packages?project=web", {"packages": [SHARED_PACKAGE]},
                           key=self.key, cookie=None)
        return json.dumps(answer, sort_keys=True)

    def everything(self):
        """What the people and pipelines of this company can see."""
        lists = ["projects", "findings", "reports/artifacts", "notifications", "audit-logs", "license-policies",
                 "license-identification-rules", "licenses/inventory", "package-approvals", "suppressions",
                 "packages/search?name=isolation", "api-keys", "admin/users"]
        return {path: stable(self.must("GET", f"/api/v1/{path}")) for path in lists} | {"permission": self.shared_package()}

    def everything_settled(self):
        """Waits for the background work that follows its own scan."""
        deadline = time.monotonic() + 60
        previous = None
        while (current := self.everything()) != previous:
            if time.monotonic() > deadline:
                sys.exit(f"The data of {self.name} did not settle within a minute.")
            previous = current
            time.sleep(2)
        return current

    def reaches(self, host, port):
        return kubectl(self.namespace, "exec", "deployment/web", "--", "nc", "-z", "-w", "3", host, str(port),
                       may_fail=True).returncode == 0

    def opens_database(self, database):
        # Over TCP with its own password, the way its API does.
        return kubectl(f"{args.prefix}-db", "exec", "-i", "postgres", "--", "sh", "-c",
                       f'read -r PGPASSWORD; export PGPASSWORD; psql -h 127.0.0.1 -U {self.database} -d {database} -Atc "select 1"',
                       stdin=self.database_password + "\n", may_fail=True)


def start_database():
    namespace = f"{args.prefix}-db"
    kubectl(namespace, "create", "namespace", namespace)
    with tempfile.TemporaryDirectory() as folder:
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=postgres",
            "-keyout", f"{folder}/tls.key", "-out", f"{folder}/tls.crt")
        kubectl(namespace, "create", "secret", "tls", "postgres-tls", f"--cert={folder}/tls.crt", f"--key={folder}/tls.key")
    create_secret(namespace, "postgres", {"superuser-password": secrets.token_urlsafe(24)})
    kubectl(namespace, "apply", "-f", str(HERE / "postgres.yaml"))
    kubectl(namespace, "wait", "--for=condition=Ready", "pod/postgres", "--timeout=120s")
    # The admin of a managed server is not a superuser.
    kubectl(namespace, "exec", "postgres", "--", "psql", "-U", "postgres", "-c", "CREATE ROLE cloudadmin LOGIN CREATEDB CREATEROLE")


def administer(*statements):
    kubectl(f"{args.prefix}-db", "exec", "-i", "postgres", "--", "psql", "-U", "cloudadmin", "-d", "postgres",
            "-v", "ON_ERROR_STOP=1", stdin=";\n".join(statements) + ";\n")


def create_database(company):
    """Runs the SQL of the install guide."""
    block = re.search(r"```sql\n(.+?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL).group(1)
    sql = block.replace("company_acme", company.database).replace("<password>", company.database_password.replace("'", "''"))
    result = kubectl(f"{args.prefix}-db", "exec", "-i", "postgres", "--",
                     "psql", "-U", "cloudadmin", "-d", "postgres", "-v", "ON_ERROR_STOP=1", stdin=sql)
    check(f"the SQL of the guide gives {company.name} a database without a warning", result.stderr.strip(), "")


def verify(x, y):
    print("\n1, 2, 7. Keys, sessions and bypasses")
    for home, other in ((x, y), (y, x)):
        check(f"{home.name}: its key works at home", home.call("GET", "/api/v1/policy?project=web", key=home.key)[0], 200)
        check(f"{home.name}: its key is refused by {other.name}", other.call("GET", "/api/v1/policy?project=web", key=home.key)[0], 401)
        check(f"{home.name}: its key cannot upload to {other.name}", other.call("POST", "/api/v1/scans", {}, key=home.key)[0], 401)
        check(f"{home.name}: its session works at home", home.call("GET", "/api/v1/projects", cookie=home.cookie)[0], 200)
        check(f"{home.name}: its session is refused by {other.name}", other.call("GET", "/api/v1/projects", cookie=home.cookie)[0], 401)
        check(f"{home.name}: X-Dev-Role is refused", home.call("GET", "/api/v1/projects", X_Dev_Role="Admin")[0], 401)
        names = kubectl(home.namespace, "get", "deployment", "backend", "-o", "jsonpath={..env[*].name}").stdout
        check(f"{home.name}: no bootstrap API key is set", "bootstrapapikey" in names.lower(), False)

    print("\n3, 4. What happens in x stays in x")
    before = y.everything_settled()
    package_before = x.shared_package()
    x.scan("2", "isolation-only-x")
    x.must("POST", "/api/v1/license-policies", {"spdxId": "MIT", "decision": "Denied", "reason": "isolation test"})
    x.must("POST", "/api/v1/license-identification-rules", {
        "ecosystem": "npm", "namePattern": "@isolation/*", "licenseId": "LicenseRef-Isolation", "category": "Proprietary",
        "reason": "isolation test"})
    project = x.must("GET", "/api/v1/projects")["items"][0]["id"]
    report = x.must("POST", "/api/v1/reports/artifacts", {"reportType": "technical", "format": "html", "projectId": project})["id"]
    deadline = time.monotonic() + 60
    while x.call("GET", f"/api/v1/reports/artifacts/{report}/download", cookie=x.cookie)[0] != 200:
        if time.monotonic() > deadline:
            sys.exit("The report of x was not generated within a minute.")
        time.sleep(1)
    # Without this, a rule that does nothing would look like perfect isolation.
    check("x: its own rule changes the license of the package", "LicenseRef-Isolation" in x.shared_package() and package_before != x.shared_package(), True)
    after = y.everything()
    for path in before:
        check(f"y: {path}", difference(before[path], after[path]), "unchanged")
    check("y: does not know the project of x", y.call("GET", f"/api/v1/projects/{project}", cookie=y.cookie)[0], 404)
    check("y: does not have the report of x", y.call("GET", f"/api/v1/reports/artifacts/{report}/download", cookie=y.cookie)[0], 404)

    print("\n5. Database and network")
    for home, other in ((x, y), (y, x)):
        check(f"{home.name}: opens its own database", home.opens_database(home.database).stdout.strip(), "1")
        refused = home.opens_database(other.database)
        check(f"{home.name}: may not connect to the database of {other.name}", "permission denied for database" in refused.stderr, True)
        role = kubectl(f"{args.prefix}-db", "exec", "postgres", "--", "psql", "-U", "postgres", "-Atc",
                       f"select rolsuper or rolcreaterole or rolcreatedb or rolbypassrls from pg_roles where rolname = '{home.database}'").stdout.strip()
        check(f"{home.name}: its database user has no special rights", role, "f")
        address = kubectl(other.namespace, "get", "pod", "-l", "app.kubernetes.io/component=backend",
                          "-o", "jsonpath={.items[0].status.podIP}").stdout
        check(f"{other.name}: its web pod reaches its API", other.reaches(address, 8080), True)
        check(f"{home.name}: cannot reach the API of {other.name}", home.reaches(address, 8080), False)


def restore_after_loss(x, y):
    """Loses everything x has, and brings it back the way the operations guide says."""
    print("\n6. Backup and restore")
    x.must("PUT", "/api/v1/integrations/advisory-feeds", {"gitHubToken": "not-a-real-token", "clearSavedToken": False})
    report = x.must("GET", "/api/v1/reports/artifacts")["items"][0]["id"]
    x_before, y_before = x.everything_settled(), y.everything_settled()
    x.apply(maintenance=True)
    digest = x.maintain("backup").stdout.split()[0]
    check("x: is not restored over its own data", "is not empty" in x.maintain("restore", may_fail=True).stderr, True)
    with tempfile.TemporaryDirectory() as folder:
        # A relative path, because kubectl takes the colon of a Windows path for a pod name.
        copy = lambda source, target: run("kubectl", "--context", args.context, "-n", x.namespace, "cp", source, target, cwd=folder)
        copy("maintenance-0:/backup/backup.tar", "backup.tar")
        check("x: the copied backup is complete", hashlib.sha256((pathlib.Path(folder) / "backup.tar").read_bytes()).hexdigest(), digest)

        kubectl(x.namespace, "delete", "namespace", x.namespace)
        administer(f"DROP DATABASE {x.database}", f"DROP ROLE {x.database}")
        create_database(x)
        x.install(suspended=True, maintenance=True)
        copy("backup.tar", "maintenance-0:/backup/backup.tar")
    x.maintain("restore")
    x.apply()
    x.connect()
    x_after, y_after = x.everything_settled(), y.everything_settled()
    for path in x_before:
        check(f"x: {path} is back", difference(x_before[path], x_after[path]), "unchanged")
    for path in y_before:
        check(f"y: {path}", difference(y_before[path], y_after[path]), "unchanged")
    check("x: the report is back", x.call("GET", f"/api/v1/reports/artifacts/{report}/download", cookie=x.cookie)[0], 200)
    # 503 means that the encryption key is missing. GitHub refuses this token, so any other answer means it was read.
    check("x: the saved token can be decrypted", x.call("POST", "/api/v1/integrations/advisory-feeds/test", cookie=x.cookie)[0] != 503, True)


def main():
    x, y = Company("x"), Company("y")
    namespaces = [f"{args.prefix}-db", x.namespace, y.namespace]
    existing = run("kubectl", "--context", args.context, "get", "namespaces", "-o", "name").stdout.split()
    if any(f"namespace/{name}" in existing for name in namespaces):
        sys.exit(f"One of {', '.join(namespaces)} exists already. Delete it or choose another --prefix.")
    try:
        start_database()
        for company in (x, y):
            create_database(company)
        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(Company.install, (x, y)))
        for company, commit in ((x, "1"), (y, "3")):
            company.connect()
            company.sign_in()
            company.scan(commit, f"isolation-{company.name}")
        verify(x, y)
        restore_after_loss(x, y)
    finally:
        for company in (x, y):
            if company.tunnel:
                company.tunnel.kill()
        if not args.keep:
            run("kubectl", "--context", args.context, "delete", "namespace", "--ignore-not-found", "--wait=false", *namespaces, may_fail=True)
    print(f"\n{len(failures)} failed" if failures else "\nThe two companies share nothing.")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
