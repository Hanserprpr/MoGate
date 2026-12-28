"""Exercise the real piped installer against local release assets, without root."""
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
DIST = Path(os.environ.get("MOGATE_DIST_DIR") or ROOT / "dist")
SCRIPT = ROOT / "deploy/install.sh"
INSTALLER = SCRIPT.read_bytes()


def test_admin(work):
    subprocess.run(["bash", "-n", SCRIPT], check=True)
    subprocess.run(["bash", "-c", r"""
        source "$1"
        prefix=$2
        init=systemd
        interactive=false
        admin_tls=false
        admin=""
        configure_admin unit environment
        [[ $admin == 127.0.0.1:9443 && -z $tls_flag ]]
        echo 127.0.0.1:9443 > admin-addr
        echo 'ExecStart=/opt/mogate/bin/mogate -admin-addr 0.0.0.0:9443 -admin-tls-self-signed -data-dir /var/lib/mogate' > unit
        admin=""
        configure_admin unit environment
        [[ $admin == 0.0.0.0:9443 && $tls_flag == ' -admin-tls-self-signed' ]]
        echo 'ExecStart=mogate --admin-addr=[::1]:9444' > unit
        echo 'ExecReload=ignored -admin-addr :1234' >> unit
        admin_tls=false
        admin=localhost:9444
        configure_admin unit environment
        [[ $existing_admin == '[::1]:9444' && $admin == localhost:9444 && -z $tls_flag ]]
        listening() { return 0; }
        mock_ctl() { [[ $1 == status && $healthy == true ]]; }
        ctl=mock_ctl
        healthy=true
        check_admin_port
        healthy=false
        if (check_admin_port) 2>/dev/null; then exit 1; fi
        healthy=true
        port=9445
        if (check_admin_port) 2>/dev/null; then exit 1; fi
        : > unit
        echo localhost:9000 > admin-addr
        admin=""
        configure_admin unit environment
        [[ $admin == localhost:9000 ]]
        for admin in localhost:9443 '[::1]:9443' 127.0.0.1:443; do
            configure_admin unit environment
            [[ -z $tls_flag ]]
        done
        for admin in :9443 9443 0.0.0.0:9443 '[::]:9443' 192.168.0.1:443 localhost.example:443; do
            configure_admin unit environment
            [[ $tls_flag == ' -admin-tls-self-signed' ]]
        done
        for old in :9443 127.0.0.1:9443; do
            echo "ExecStart=mogate -admin-addr $old -data-dir /data" > template
            [[ $(render_systemd_unit template) == "ExecStart=mogate -admin-addr $admin$tls_flag -data-dir /data" ]]
        done
        echo 'MOGATE_ADMIN_TLS_CERT=/cert.pem' > environment
        echo 'MOGATE_ADMIN_TLS_KEY=/key.pem' >> environment
        configure_admin unit environment
        [[ -z $tls_flag ]]
        init=openrc
        configure_admin unit environment
        [[ -z $tls_flag ]]
        echo 'MOGATE_ADMIN_TLS_CERT=""' >> environment
        configure_admin unit environment
        [[ $tls_flag == ' -admin-tls-self-signed' ]]
        echo 'ExecStart=mogate -admin-tls-self-signed' > unit
        admin=127.0.0.1:9443
        configure_admin unit environment
        [[ $tls_flag == ' -admin-tls-self-signed' ]]
    """, "test-admin", SCRIPT, work], cwd=work, check=True)


def test_node_install(work):
    # Port checks and initialization use the same switch. No system account or service is touched.
    subprocess.run(["bash", "-c", r"""
        source "$1"
        new=true
        prefix=/opt/mogate
        data=/var/lib/mogate
        existing_admin=""
        admin=127.0.0.1:9443
        port=9443
        tls_flag=""
        listening() { [[ $1 == 8080 ]]; }
        runuser() { printf '%s\n' "$@"; }
        no_demo_site=false
        if (check_install_ports) 2>/dev/null; then exit 1; fi
        no_demo_site=true
        check_install_ports
        args=$(init_database -init-password-stdin)
        grep -Fxq -- -no-demo-site <<< "$args"
        grep -Fxq -- -init-password-stdin <<< "$args"
        port=8080
        if (check_install_ports) 2>/dev/null; then exit 1; fi
        port=9443
        no_demo_site=false
        new=false
        check_install_ports
        listening() { return 1; }
        new=true
        check_install_ports
        if init_database | grep -Fxq -- -no-demo-site; then exit 1; fi
    """, "test-node", SCRIPT], cwd=work, check=True)


def test_openrc(work):
    # Execute the generated service's environment handling without starting a daemon.
    template = INSTALLER.decode().split("<<'OPENRC'\n", 1)[1].split("\nOPENRC", 1)[0]
    template = template.replace("/etc/mogate/environment", "environment")
    template = template.replace("/opt/mogate/admin-addr", "admin-addr")
    (work / "admin-addr").write_text(":9443")
    (work / "environment").write_text(
        'MOGATE_ADMIN_TLS_CERT="/data/my cert.pem"\nMOGATE_ADMIN_TLS_KEY=/key.pem\n'
        'UNRELATED=$(touch executed)\n'
    )
    subprocess.run(["sh", "-ec", template + r"""
        test "$MOGATE_ADMIN_TLS_CERT" = "/data/my cert.pem"
        test "$MOGATE_ADMIN_TLS_KEY" = "/key.pem"
        test ! -e executed
    """], cwd=work, check=True)


def stub_cosign(path):
    path.write_text(r"""#!/bin/bash
set -eu
[[ $# == 8 && $1 == verify-blob && $2 == --bundle && $3 == "$8.sigstore.json" ]]
[[ $4 == --certificate-identity-regexp && $5 == "$EXPECTED_IDENTITY" ]]
[[ $6 == --certificate-oidc-issuer && $7 == "$EXPECTED_ISSUER" ]]
[[ $8 == */SHA256SUMS ]]
cmp "$8" "$RELEASE/SHA256SUMS"
cmp "$3" "$RELEASE/SHA256SUMS.sigstore.json"
echo 'cosign arguments verified'
[[ $(cat "$3") == valid ]]
""")
    path.chmod(0o755)


def stub_https(path):
    # Simulate only the expected HTTPS release directory. Loopback tests use real HTTP.
    path.write_text(r"""#!/bin/bash
set -eu
url=${@: -3:1}
dest=${@: -1}
[[ ${@: -2:1} == -o && ${url%/*} == "$EXPECTED_BASE" ]]
[[ -f "$RELEASE/${url##*/}" ]] || exit 22
cp "$RELEASE/${url##*/}" "$dest"
""")
    path.chmod(0o755)


def test_release(work):
    release = work / "release"
    release.mkdir()
    scratch = work / "tmp"
    scratch.mkdir()
    sums = (DIST / "SHA256SUMS").read_text()
    for arch in ("amd64", "arm64"):
        name = f"mogate-linux-{arch}.tar.gz"
        shutil.copyfile(DIST / name, release / name)
    (release / "SHA256SUMS").write_text(sums)
    host = "arm64" if platform.machine() in ("arm64", "aarch64") else "amd64"
    archive = release / f"mogate-linux-{host}.tar.gz"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    # Control cosign availability even on a runner that has the real CLI installed.
    tools = work / "tools"
    tools.mkdir()
    for name in ("bash", "uname", "mktemp", "mkdir", "rm", "dirname", "curl", "wget", "awk",
                 "sha256sum", "shasum", "tar", "gzip", "tr", "cat", "cmp", "cp"):
        if command := shutil.which(name):
            (tools / name).symlink_to(command)
    # If stdin is a pipe, never trust executables from the working directory.
    (work / "mogate").write_text("untrusted")
    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=release)) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            env = dict(PATH=str(tools), MOGATE_RELEASE_BASE_URL=base, MOGATE_REPO="test/mo.gate",
                       TMPDIR=str(scratch), NO_PROXY="127.0.0.1", no_proxy="127.0.0.1",
                       RELEASE=str(release), EXPECTED_ISSUER="https://token.actions.githubusercontent.com",
                       EXPECTED_IDENTITY="^https://github[.]com/test/mo[.]gate/[.]github/workflows/release[.]yml@refs/tags/.+$")

            passed = 0

            def check(args, success, message, data=INSTALLER, **extra_env):
                nonlocal passed
                result = subprocess.run(["bash", *args], cwd=work, env={**env, **extra_env}, input=data,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45)
                output = result.stdout.decode()
                if (result.returncode == 0) != success or message not in output:
                    raise RuntimeError(f"{args}: expected {message!r}, got {output}")
                if list(scratch.iterdir()):
                    raise RuntimeError("installer left temporary files")
                passed += 1

            piped = ["-s", "--", "--verify-only", "--admin-tls", "--non-interactive"]
            required = piped + ["--verify-signature"]
            unsigned = piped + ["--allow-unsigned"]
            https = work / "https"
            https.mkdir()
            stub_https(https / "curl")
            github = "https://github.com/test/mo.gate/releases/latest/download"
            direct = dict(PATH=f"{https}{os.pathsep}{tools}", MOGATE_RELEASE_BASE_URL="", EXPECTED_BASE=github)
            mirror = "https://mirror.example.org"
            mirrored = {**direct, "MOGATE_MIRROR": mirror, "EXPECTED_BASE": f"{mirror}/{github}"}
            check(piped, True, "安全提示：未安装 cosign", **direct)
            check(piped, False, "第三方下载源需要", **mirrored)
            check(piped + ["--sha256", digest], True, "发布文件检查通过", **mirrored)
            check(piped + ["--sha256", "0" * 64], False, "与指定的 SHA-256 不匹配", **mirrored)
            check(unsigned, True, "安全警告", **mirrored)
            check(piped, True, "安全警告", MOGATE_ALLOW_UNSIGNED="true", **mirrored)
            check(piped, False, "MOGATE_ALLOW_UNSIGNED 必须", MOGATE_ALLOW_UNSIGNED="yes", **mirrored)
            check(required + ["--allow-unsigned", "--sha256", digest], False, "需要安装 cosign", **mirrored)
            for remote in (mirror, "https://github.com.example.org", "https://localhost.example.org", "https://github.com@mirror.example.org"):
                custom = {**direct, "EXPECTED_BASE": remote}
                check(piped + ["--release-url", remote], False, "第三方下载源需要", **custom)
            check(piped + ["--release-url", mirror, "--sha256", digest], True, "发布文件检查通过",
                  **{**direct, "EXPECTED_BASE": mirror})
            check(piped, True, "未安装 cosign")
            check(piped, False, "MOGATE_MIRROR 必须使用 HTTPS", MOGATE_MIRROR=base)
            check(piped + ["--sha256", digest.upper()], True, "发布文件检查通过")
            check(piped + ["--sha256=" + "0" * 64], False, "与指定的 SHA-256 不匹配")
            check(piped + ["--sha256", "xyz"], False, "64 位十六进制")
            check(piped, True, "发布文件检查通过", MOGATE_SHA256=digest)
            with archive.open("ab") as stream:
                stream.write(b"tampered")
            check(piped, False, "SHA-256 校验失败", MOGATE_SHA256=digest)
            shutil.copyfile(DIST / archive.name, archive)
            (release / "SHA256SUMS").write_text(re.sub(r"[0-9a-f]{64}", "0" * 64, sums))
            check(piped, False, "SHA-256 校验失败")
            (release / "SHA256SUMS").write_text(sums + sums)
            check(piped, False, "缺少唯一有效")
            (release / "SHA256SUMS").write_text(sums)
            check(required, False, "需要安装 cosign")
            stub_cosign(tools / "cosign")
            check(required, False, "无法下载签名包")
            check(piped, False, "无法下载签名包")
            check(piped, False, "无法下载签名包", **direct)
            check(piped + ["--sha256", digest], False, "无法下载签名包", **mirrored)
            check(unsigned, True, "安全警告")
            check(required + ["--allow-unsigned"], False, "无法下载签名包")
            bundle = release / "SHA256SUMS.sigstore.json"
            bundle.touch()
            check(piped, False, "缺失或为空")
            bundle.write_text("invalid")
            check(required, False, "签名验证失败")
            check(piped, False, "签名验证失败")
            check(unsigned, True, "安全警告", **mirrored)
            check(unsigned, False, "签名验证失败", MOGATE_VERIFY_SIGNATURE="true")
            check(unsigned + ["--sha256", "0" * 64], False, "与指定的 SHA-256 不匹配", **mirrored)
            bundle.write_text("valid")
            check(required, True, "cosign arguments verified")
            check(piped, True, "cosign arguments verified")
            check(piped, True, "SHA256SUMS 签名验证通过", **mirrored)
            check(unsigned, True, "SHA256SUMS 签名验证通过", **mirrored)
            custom = {**direct, "MOGATE_REPO": "", "EXPECTED_BASE": mirror}
            check(piped + ["--release-url", mirror], False, "无法确定发布签名身份", **custom)
            check(unsigned + ["--release-url", mirror], True, "安全警告", **custom)
            check(required + ["--release-url", mirror, "--repo", "test/mo.gate"], True, "签名验证通过", **custom)
            check(required + ["--version", "v1.2+3"], True, "cosign arguments verified",
                  EXPECTED_IDENTITY=env["EXPECTED_IDENTITY"].replace(".+$", "v1[.]2[+]3$"))
            identity, issuer = "^https://ci[.]example/release$", "https://issuer.example"
            check(piped + ["--cert-identity-regexp", identity, "--cert-oidc-issuer", issuer],
                  True, "cosign arguments verified", MOGATE_VERIFY_SIGNATURE="true",
                  EXPECTED_IDENTITY=identity, EXPECTED_ISSUER=issuer)
            # A direct binary download uses the local checkout for deployment templates.
            binary = release / "mogate"
            binary.write_bytes(b"test binary")
            pin = hashlib.sha256(binary.read_bytes()).hexdigest()
            (release / "SHA256SUMS").write_text(f"{pin}  mogate\n")
            check([str(SCRIPT), "--verify-only", "--release-url", f"{base}/mogate", "--sha256", pin],
                  True, "发布文件检查通过", b"")
            binary.unlink()
            (release / "SHA256SUMS").write_text(sums)
            bundle.unlink()
            check(piped, False, "无法下载签名包", MOGATE_VERIFY_SIGNATURE="true")
            (release / "install.sh").write_bytes(INSTALLER)
            del env["MOGATE_RELEASE_BASE_URL"]
            local = [str(release / "install.sh"), "--verify-only"]
            check(local, False, "缺失或为空", b"")
            check(local + ["--allow-unsigned"], True, "发布文件检查通过", b"")
            check(local + ["--verify-signature"], False, "缺失或为空", b"")
            (tools / "cosign").unlink()
            check(local, True, "发布文件检查通过", b"")
            check(local, False, "与指定的 SHA-256 不匹配", b"", MOGATE_SHA256="0" * 64)
            (release / "SHA256SUMS").unlink()
            check(local, False, "缺少 SHA256SUMS", b"")
            check(local, False, "缺少 SHA256SUMS", b"", MOGATE_SHA256=digest)
            print(f"Passed {passed} installer release checks (including expected rejections and security notices).")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        test_admin(Path(folder))
        test_node_install(Path(folder))
        test_openrc(Path(folder))
        test_release(Path(folder))
