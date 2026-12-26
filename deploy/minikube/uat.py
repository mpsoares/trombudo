#!/usr/bin/env python3
"""A UAT environment in minikube, as close to a real one as a single computer allows. See README.md.

    python deploy/minikube/uat.py up 0.0.1        build this checkout as version 0.0.1 and install it
    python deploy/minikube/uat.py open            make it reachable, until Ctrl+C
    python deploy/minikube/uat.py trust           let this Windows user trust the certificate of all addresses
    python deploy/minikube/uat.py sign-in         show the password of the admin tool and the dashboard
    python deploy/minikube/uat.py password acme   show the first password of the Admin of acme
"""
import argparse
import base64
import json
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
HELM_CHARTS = REPOSITORY / "deploy" / "helm"
TOOL = "tromba-operator"
WEB_CERTIFICATE = "uat-ingress/web"
OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
# Always named: the current context of this computer can be a real cluster.
KUBECTL = ["kubectl", "--context", "minikube"]
ADDRESSES = """Admin tool: https://tromba-admin.localhost
Telemetry:  https://tromba-telemetry.localhost
Companies:  https://<name>.uat.localhost

The first two ask for the name admin and the password from: python deploy/minikube/uat.py sign-in
The browser warns about the certificate until you run: python deploy/minikube/uat.py trust
Ctrl+C ends this."""


def run(*command, stdin=None, may_fail=False, show=False):
    result = subprocess.run(command, input=stdin, text=True, encoding="utf-8", cwd=REPOSITORY, capture_output=not show)
    if result.returncode and not may_fail:
        sys.exit(f"{' '.join(command[:6])} ... failed:\n{result.stderr or ''}")
    return result


def kubectl(*command, **options):
    return run(*KUBECTL, *command, **options)


def secret(namespace, name, key):
    found = kubectl("-n", namespace, "get", "secret", name, "-o", "json", "--ignore-not-found").stdout
    value = json.loads(found)["data"].get(key) if found else None
    return value and base64.b64decode(value).decode()


def keep_secret(namespace, name, make, kind="Opaque"):
    """Creates it the first time only. Over stdin, because other programs can read the arguments of a command."""
    if kubectl("-n", namespace, "get", "secret", name, may_fail=True).returncode:
        kubectl("create", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "Secret", "type": kind, "stringData": make(),
                                                       "metadata": {"name": name, "namespace": namespace}}))


def password_file():
    """What nginx compares with. It never gets the password itself."""
    return {"htpasswd": "admin:" + run(OPENSSL, "passwd", "-6", "-stdin", stdin=secret(TOOL, "sign-in-password", "password") + "\n").stdout}


def web_certificate():
    """For the addresses below only. It is no certificate authority, so whoever gets its key cannot vouch for other sites."""
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        (folder / "conf").write_text("""[req]
distinguished_name = name
x509_extensions = extensions
prompt = no
[name]
CN = Tromba UAT in minikube
[extensions]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.uat.localhost, DNS:tromba-admin.localhost, DNS:tromba-telemetry.localhost
""")
        run(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "730", "-config", str(folder / "conf"),
            "-keyout", str(folder / "tls.key"), "-out", str(folder / "tls.crt"))
        return {"tls.key": (folder / "tls.key").read_text(), "tls.crt": (folder / "tls.crt").read_text()}


def serve_certificate():
    """The ingress uses it for every address without a certificate of its own, as in a real environment.

    It is a setting of minikube, because minikube overwrites a change of the deployment at its next start."""
    controller = ("-n", "ingress-nginx", "get", "deployment/ingress-nginx-controller", "-o", "jsonpath={.spec.template.spec.containers[0].args}")
    if f"--default-ssl-certificate={WEB_CERTIFICATE}" in kubectl(*controller).stdout:
        return
    run("minikube", "-p", "minikube", "addons", "configure", "ingress", stdin=WEB_CERTIFICATE + "\n")
    run("minikube", "-p", "minikube", "addons", "enable", "ingress")
    if f"--default-ssl-certificate={WEB_CERTIFICATE}" not in kubectl(*controller).stdout:
        sys.exit("minikube did not give the certificate to the ingress.")
    kubectl("-n", "ingress-nginx", "rollout", "status", "deployment/ingress-nginx-controller", "--timeout=3m")


def trust():
    crt = secret("uat-ingress", "web", "tls.crt")
    if not crt:
        sys.exit("There is no certificate yet. Run uat.py up first.")
    with tempfile.TemporaryDirectory() as folder:
        file = pathlib.Path(folder) / "uat.crt"
        file.write_text(crt)
        print(run(OPENSSL, "x509", "-in", str(file), "-noout", "-subject", "-enddate", "-fingerprint", "-sha1", "-ext", "subjectAltName").stdout)
        print("Windows now asks whether to trust it. Compare the fingerprint.")
        run("certutil", "-user", "-addstore", "Root", str(file), show=True)
    print("\nRestart the browser.")


def certificate():
    with tempfile.TemporaryDirectory() as folder:
        key, crt = pathlib.Path(folder) / "tls.key", pathlib.Path(folder) / "tls.crt"
        run(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=postgres.uat-database.svc.cluster.local",
            "-keyout", str(key), "-out", str(crt))
        return {"tls.key": key.read_text(), "tls.crt": crt.read_text()}


def build(version):
    images = {f"tromba-uat/{name}:{version}": arguments for name, arguments in {
        "tromba-portal-api": ["backend"],
        "tromba-portal-web": ["--build-arg", "VITE_ENABLE_DEV_AUTH=false", "frontend"],
        TOOL: ["--build-arg", f"VERSION={version}", "--build-context", "charts=deploy/helm", "operator"],
    }.items()}
    loaded = run("minikube", "-p", "minikube", "image", "ls").stdout
    missing = [image for image in images if not re.search(rf"(^|/){re.escape(image)}\s*$", loaded, re.MULTILINE)]
    if not missing:
        print(f"Version {version} is built already. For changed code, use a new version.")
        return
    if len(missing) < len(images):
        print(f"Version {version} was built only partly. Building the rest.")
    for image in missing:
        print(f"Building {image}")
        run("docker", "build", "-q", "-t", image, *images[image])
    print("Loading into minikube")
    run("minikube", "-p", "minikube", "image", "load", *missing)


def up(version):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        sys.exit("The version needs three numbers, such as 0.0.1, because the tool compares them.")
    if kubectl("get", "ingressclass", "nginx", may_fail=True).returncode:
        sys.exit("minikube does not run, or has no ingress. Run: minikube start --keep-context; minikube addons enable ingress")
    build(version)

    print("Installing the database server and the telemetry dashboard")
    for namespace in ("uat-database", "uat-telemetry", "uat-ingress", TOOL):
        if kubectl("get", "namespace", namespace, may_fail=True).returncode:
            kubectl("create", "namespace", namespace)
        kubectl("label", "--overwrite", "namespace", namespace, "pod-security.kubernetes.io/enforce=restricted")
    keep_secret("uat-database", "postgres", lambda: {"superuser-password": secrets.token_urlsafe(24)})
    keep_secret("uat-database", "postgres-tls", certificate, "kubernetes.io/tls")
    keep_secret(TOOL, "database", lambda: {"database-admin-password": secrets.token_urlsafe(24)})
    keep_secret(TOOL, "sign-in-password", lambda: {"password": secrets.token_urlsafe(18)})
    for namespace in (TOOL, "uat-telemetry"):
        keep_secret(namespace, "sign-in", password_file)
    keep_secret("uat-ingress", "web", web_certificate, "kubernetes.io/tls")
    serve_certificate()
    kubectl("apply", "-f", str(HERE / "services.yaml"))
    kubectl("-n", "uat-database", "rollout", "status", "statefulset/postgres", "--timeout=5m")
    kubectl("-n", "uat-telemetry", "rollout", "status", "deployment/dashboard", "--timeout=5m")
    # As on a managed server, the account of the tool is not a superuser.
    password = secret(TOOL, "database", "database-admin-password")
    kubectl("-n", "uat-database", "exec", "-i", "postgres-0", "--", "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", stdin=f"""
        SELECT 'CREATE ROLE cloudadmin' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cloudadmin') \\gexec
        ALTER ROLE cloudadmin LOGIN CREATEDB CREATEROLE PASSWORD '{password}';
        """)

    print("Installing the tenant admin tool")
    run("helm", "--kube-context", "minikube", "-n", TOOL, "upgrade", "--install", TOOL, str(HELM_CHARTS / TOOL),
        "-f", str(HERE / "operator.yaml"), "--set-string", f"image.tag={version}", "--wait", "--timeout", "5m")
    print(f"\nReady. Version {version} is installed for new companies; upgrade the others on the page of the tool."
          "\nNow run: python deploy/minikube/uat.py open")


def open_ports():
    print(ADDRESSES)
    forward = None
    try:
        while True:
            # It ends when the pod of the ingress is replaced.
            if forward is None or forward.poll() is not None:
                forward = subprocess.Popen([*KUBECTL, "-n", "ingress-nginx", "port-forward", "service/ingress-nginx-controller", "443:443"],
                                           stdout=subprocess.DEVNULL)
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        if forward:
            forward.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("up").add_argument("version")
    commands.add_parser("open")
    commands.add_parser("trust")
    commands.add_parser("sign-in")
    commands.add_parser("password").add_argument("company")
    args = parser.parse_args()
    if args.command == "up":
        up(args.version)
    elif args.command == "open":
        open_ports()
    elif args.command == "trust":
        trust()
    elif args.command == "sign-in":
        print(secret(TOOL, "sign-in-password", "password") or "Run uat.py up first.")
    else:
        print(secret(f"company-{args.company}", "tromba-portal", "bootstrap-admin-password") or f"There is no company {args.company}.")


if __name__ == "__main__":
    main()
