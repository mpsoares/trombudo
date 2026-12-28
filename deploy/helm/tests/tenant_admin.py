#!/usr/bin/env python3
"""Installs the tenant admin tool next to companies in different states and checks what it shows and what it may do.

Specification: plan/specs/tenant-admin.md, sections 5 and 7.

    python deploy/helm/tests/tenant_admin.py --context kind-kind --tag test
"""
import argparse
import concurrent.futures
import http.client
import json
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time

CHARTS = pathlib.Path(__file__).resolve().parent.parent
TOOL = "tromba-operator"
PREFIX = "company-optest-"

parser = argparse.ArgumentParser()
parser.add_argument("--context", required=True, help="kubectl context of a local test cluster")
parser.add_argument("--tag", required=True, help="tag of the two portal images and the operator image, already loaded")
parser.add_argument("--keep", action="store_true", help="leave everything installed for a closer look")
args = parser.parse_args()
# This creates and deletes namespaces, so a production cluster must not be reachable by a typing mistake.
if not re.fullmatch(r"kind-.+|minikube", args.context):
    sys.exit("Only a kind or minikube context is accepted.")

failures = []


def check(name, actual, expected):
    passed = actual == expected
    print(f"{'ok  ' if passed else 'FAIL'}  {name}" + ("" if passed else f": got {actual!r}, expected {expected!r}"), flush=True)
    if not passed:
        failures.append(name)


def run(*command, stdin=None, may_fail=False):
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=300)
    if result.returncode and not may_fail:
        sys.exit(f"{' '.join(command[:8])} ... failed:\n{result.stdout}{result.stderr}")
    return result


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


def kubectl(namespace, *command, **options):
    return run("kubectl", "--context", args.context, "-n", namespace, *command, **options)


def helm(namespace, release, chart, values, *options):
    run("helm", "--kube-context", args.context, "-n", namespace, "upgrade", "--install", release, str(CHARTS / chart),
        "-f", "-", *options, stdin=json.dumps(values))


def create_namespace(name):
    kubectl(name, "create", "namespace", name)
    kubectl(name, "label", "namespace", name, "pod-security.kubernetes.io/enforce=restricted")


def install_company(name, wait=True, **values):
    namespace = PREFIX + name
    create_namespace(namespace)
    keys = ("database-password", "bootstrap-admin-password", "postgres-superuser-password")
    kubectl(namespace, "create", "secret", "generic", "tromba-portal",
            *(f"--from-literal={key}=Aa1!{secrets.token_urlsafe(18)}" for key in keys))
    apply_company(name, wait, **values)


def apply_company(name, wait=True, **values):
    helm(PREFIX + name, "tromba", "tromba-portal", {
        "hostname": f"{name}.optest.test",
        "image": {"tag": args.tag, "pullPolicy": "Never"},
        "secretName": "tromba-portal",
        "bootstrapAdminEmail": "admin@optest.test",
        "postgresql": {"enabled": True},
        "extraEnv": {
            "BackgroundJobs__FeedSync__Enabled": "false",
            "BackgroundJobs__ActiveScan__Enabled": "false",
            "BackgroundJobs__PackageHealthSync__Enabled": "false",
        },
    } | values, *(["--wait", "--timeout", "4m"] if wait else []))


def install_suspended_company(name):
    # It has to run first: many clusters create a volume only for the first pod that uses it, and the install waits for the volume.
    install_company(name)
    apply_company(name, suspended=True)


def install_tool():
    create_namespace(TOOL)
    helm(TOOL, TOOL, "tromba-operator", {"image": {"tag": args.tag, "pullPolicy": "Never"}}, "--wait", "--timeout", "2m")


def request(port, path, host="localhost"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    connection.request("GET", path, headers={"Host": host})
    response = connection.getresponse()
    return response.status, response.read().decode()


def companies(port):
    listed = json.loads(request(port, "/api/companies")[1])["companies"]
    return {c["name"].removeprefix("optest-"): c for c in listed if c["namespace"].startswith(PREFIX)}


def verify_list(port):
    print("\nWhat it shows")
    expected = {"running": "Running", "suspended": "Suspended", "broken": "NotReady", "hidden": "NoAccess", "empty": "NoAccess"}
    deadline = time.monotonic() + 60
    while True:
        found = companies(port)
        if ({name: c["state"] for name, c in found.items()} == expected and found["broken"]["problems"]) or time.monotonic() > deadline:
            break
        time.sleep(2)
    check("every company with its state", {name: c["state"] for name, c in found.items()}, expected)
    check("the address", found["running"]["address"], "https://running.optest.test")
    check("the version", found["running"]["version"], args.tag)
    check("no problem for the running one", found["running"]["problems"], [])
    check("the reason why one is not ready", any("ErrImageNeverPull" in p for p in found["broken"]["problems"]), True)
    status, page = request(port, "/")
    check("the page", (status, '<div id="root">' in page), (200, True))


def verify_access(port):
    print("\nWho can reach it")
    for host, status in (("127.0.0.1", 200), ("evil.example", 400), (f"{TOOL}.{TOOL}.svc", 400)):
        check(f"Host {host}", request(port, "/api/companies", host)[0], status)
    from_company = PREFIX + "running"
    ip = lambda namespace, label: kubectl(namespace, "get", "pod", "-l", label, "-o", "jsonpath={.items[0].status.podIP}").stdout
    reaches = lambda address, port: kubectl(from_company, "exec", "deployment/web", "--", "nc", "-z", "-w", "3", address, str(port),
                                      may_fail=True).returncode == 0
    # The first one proves that the network between the namespaces would allow it.
    check("a pod reaches the web pod of another company", reaches(ip(PREFIX + "suspended", "app.kubernetes.io/component=web"), 80), True)
    check("a pod cannot reach the tool", reaches(ip(TOOL, "app.kubernetes.io/name=tromba-operator"), 8080), False)


def verify_rights():
    print("\nWhat its account may do")
    running, hidden = PREFIX + "running", PREFIX + "hidden"
    may = lambda namespace, *what: kubectl(namespace, "auth", "can-i", *what, f"--as=system:serviceaccount:{TOOL}:{TOOL}",
                                           may_fail=True).stdout.strip()
    for namespace, *what in ((running, "list", "namespaces"), (running, "list", "deployments.apps"), (running, "list", "pods"),
                             (running, "list", "ingresses.networking.k8s.io")):
        check(f"{' '.join(what)} in {namespace}", may(namespace, *what), "yes")
    refused = [(running, verb, "secrets") for verb in ("get", "list", "watch")]
    refused += [(running, "get", "configmaps"), (running, "get", "pods/log"), (running, "create", "pods/exec"), (running, "create", "pods/portforward"),
                (running, "create", "pods"), (running, "patch", "deployments.apps"), (running, "delete", "pods"),
                (running, "create", "rolebindings.rbac.authorization.k8s.io"), (running, "create", "namespaces"),
                (running, "delete", "namespaces"), (hidden, "list", "pods"), ("kube-system", "list", "pods"),
                ("kube-system", "get", "secrets"), (TOOL, "get", "secrets")]
    for namespace, *what in refused:
        check(f"not {' '.join(what)} in {namespace}", may(namespace, *what), "no")


def main():
    namespaces = [TOOL] + [PREFIX + name for name in ("running", "suspended", "broken", "hidden", "empty")]
    existing = run("kubectl", "--context", args.context, "get", "namespaces", "-o", "name").stdout.split()
    if any(f"namespace/{name}" in existing for name in namespaces):
        sys.exit(f"One of {', '.join(namespaces)} exists already. Delete it first.")
    tunnel = None
    try:
        with concurrent.futures.ThreadPoolExecutor() as pool:
            jobs = [
                pool.submit(install_tool),
                pool.submit(install_company, "running"),
                pool.submit(install_suspended_company, "suspended"),
                pool.submit(install_company, "broken", wait=False, image={"tag": "does-not-exist", "pullPolicy": "Never"}),
                pool.submit(install_company, "hidden", wait=False, operatorAccess=False),
                pool.submit(create_namespace, PREFIX + "empty"),
            ]
            for job in jobs:
                job.result()
        tunnel, port = port_forward(TOOL, f"deployment/{TOOL}", 8080)
        verify_list(port)
        verify_access(port)
        verify_rights()
    finally:
        if tunnel:
            tunnel.kill()
        if not args.keep:
            run("helm", "--kube-context", args.context, "-n", TOOL, "uninstall", TOOL, may_fail=True)
            run("kubectl", "--context", args.context, "delete", "namespace", "--ignore-not-found", "--wait=false", *namespaces, may_fail=True)
            # The next test needs this name again.
            run("kubectl", "--context", args.context, "wait", "--for=delete", f"namespace/{TOOL}", "--timeout=120s", may_fail=True)
    print(f"\n{len(failures)} failed" if failures else "\nThe tool shows every company and may change nothing.")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
