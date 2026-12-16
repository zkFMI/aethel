#!/usr/bin/env python3
"""Exercise the real Aethel VM on an isolated Avalanche network.

Requires already-built binaries and installed AvalancheGo/network-runner. No
downloads, public network, external provider, token transfer or mock VM involved.
The runner's name-based plugin alias identifies the unchanged Aethel executable.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.request


def rpc(endpoint, method, params):
    raw = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    with urllib.request.urlopen(urllib.request.Request(endpoint, raw, {"Content-Type": "application/json"}), timeout=35) as response:
        result = json.load(response)
    if "error" in result:
        raise RuntimeError(result["error"])
    return result["result"]


def cb58(raw):
    raw += hashlib.sha256(raw).digest()[-4:]
    number = int.from_bytes(raw, "big")
    text = ""
    while number:
        number, digit = divmod(number, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def wait_file(path, process):
    deadline = time.monotonic() + 360
    while not path.exists():
        if process.poll() is not None:
            raise RuntimeError("setup exited before producing " + str(path))
        if time.monotonic() > deadline:
            raise TimeoutError(path)
        time.sleep(0.2)


def run(args):
    # AvalancheGo launches plugins without the caller's LD_LIBRARY_PATH. Check
    # the actual loader setup before allocating a network.
    plugin_environment = dict(os.environ)
    plugin_environment.pop("LD_LIBRARY_PATH", None)
    subprocess.run([str(args.vm), "version"], env=plugin_environment, check=True, capture_output=True)
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    plugins = root / "plugins"
    plugins.mkdir()
    alias = cb58(b"aetheloutbox".ljust(32, b"\0"))
    shutil.copy2(args.vm, plugins / alias)
    logs = open(root / "runner.log", "w")
    setup_log = open(root / "setup.log", "w")
    runner = subprocess.Popen([str(args.runner), "server", "--port=:29080", "--grpc-gateway-port=:29081", "--log-dir=" + str(root / "logs")], stdout=logs, stderr=subprocess.STDOUT)
    setup = subprocess.Popen([str(args.prepare), str(root)], stdout=setup_log, stderr=subprocess.STDOUT)
    endpoint_flag = "--endpoint=localhost:29080"

    def control(*parts):
        result = subprocess.run([str(args.runner), "control", *parts, endpoint_flag, "--request-timeout=5m"], capture_output=True, text=True, timeout=330)
        with open(root / "control.log", "a") as stream:
            stream.write(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("runner control failed: " + " ".join(parts))
        return re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)

    proxy = None
    try:
        wait_file(root / "genesis.bin", setup)
        deadline = time.monotonic() + 30
        while True:
            try:
                with socket.create_connection(("127.0.0.1", 29080), timeout=1):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        control("start", "--avalanchego-path=" + str(args.avalanchego), "--plugin-dir=" + str(plugins),
                "--root-data-dir=" + str(root / "data"), "--network-id=1337", "--num-nodes=5", "--dynamic-ports",
                "--blockchain-specs=" + json.dumps([dict(vm_name="aetheloutbox", genesis=str(root / "genesis.bin"))]))
        control("wait-for-healthy")
        chains = control("list-blockchains")
        chain = re.search(r"Blockchain ID: (\S+)", chains).group(1)
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:29081/v1/control/status", b"{}", {"Content-Type": "application/json"}), timeout=30) as response:
            nodes = json.load(response)["clusterInfo"]["nodeInfos"]
        uris = [nodes[name]["uri"] for name in sorted(nodes)]
        endpoint = nodes["node1"]["uri"] + "/ext/bc/" + chain

        def wait_rpc():
            deadline = time.monotonic() + 120
            while True:
                try:
                    network = rpc(endpoint, "defmivm.network", {})
                    assert network["chainID"] == chain
                    if rpc(nodes["node1"]["uri"] + "/ext/info", "info.isBootstrapped", {"chain": chain})["isBootstrapped"]:
                        return
                    if time.monotonic() > deadline:
                        raise TimeoutError("Aethel chain is not bootstrapped")
                    time.sleep(0.5)
                except (OSError, RuntimeError):
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.5)

        wait_rpc()
        temporary = root / "endpoint.tmp"
        temporary.write_text(endpoint)
        temporary.rename(root / "endpoint.txt")
        wait_file(root / "ready.json", setup)
        if setup.wait(timeout=10):
            raise RuntimeError("setup failed")
        ready = json.loads((root / "ready.json").read_text())
        tx_id = ready["txID"]
        submitted = []

        class DropAcceptedResponse(http.server.BaseHTTPRequestHandler):
            def log_message(self, *unused):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                request = json.loads(body)
                with urllib.request.urlopen(urllib.request.Request(endpoint, body, {"Content-Type": "application/json"}), timeout=35) as response:
                    result = response.read()
                if request["method"].startswith("defmivm.issue"):
                    submitted.append(request)
                    # The real VM processes and accepts the original transaction;
                    # only the client response is dropped to simulate a lost reply.
                    deadline = time.monotonic() + 20
                    while rpc(endpoint, "defmivm.txStatus", {"txID": tx_id})["status"] != "accepted":
                        if time.monotonic() > deadline:
                            raise TimeoutError("real VM did not accept the submitted command")
                        time.sleep(0.1)
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(result)))
                self.end_headers()
                self.wfile.write(result)

        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DropAcceptedResponse)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        proxy_endpoint = f"http://127.0.0.1:{proxy.server_port}/rpc"

        def cli(command, endpoint, transaction_id=tx_id):
            return subprocess.run([str(args.client), command, str(root / "outbox"), endpoint, transaction_id, "--allow-local-http"], capture_output=True, text=True, timeout=40)

        lost = cli("send", proxy_endpoint)
        if lost.returncode == 0 or len(submitted) != 1:
            raise AssertionError("fault injection did not exercise exactly one real submission")
        (root / "lost-response.txt").write_text(lost.stderr)
        persisted = json.loads((root / "outbox" / (tx_id + ".json")).read_text())
        assert persisted["delivery"]["state"] == "submitted"
        accepted = rpc(endpoint, "defmivm.txStatus", {"txID": tx_id})
        assert accepted["status"] == "accepted"
        assert accepted["beforeRoot"] == ready["beforeRoot"]
        assert accepted["statement"] == ready["statement"]
        before_restart = rpc(endpoint, "defmivm.stateRoot", {})
        last_block = rpc(endpoint, "defmivm.lastAccepted", {})
        assert last_block["blockID"] == accepted["blockID"]
        encoded_block = base64.b64decode(last_block["blockBytes"], validate=True)
        assert encoded_block[:8] == b"QOMMBLK1"
        assert cb58(hashlib.sha256(encoded_block).digest()) == accepted["blockID"]
        assert struct.unpack(">Q", encoded_block[48:56])[0] == accepted["height"]
        offset, transactions = 58, []
        for _ in range(struct.unpack(">H", encoded_block[56:58])[0]):
            size = struct.unpack(">I", encoded_block[offset:offset + 4])[0]
            offset += 4
            transactions.append(encoded_block[offset:offset + size])
            offset += size
        assert offset == len(encoded_block)
        assert transactions.count(persisted["transaction"].encode()) == 1
        # Confirm all validators observe the same persisted acceptance.
        for uri in uris:
            peer = uri + "/ext/bc/" + chain
            deadline = time.monotonic() + 60
            while rpc(peer, "defmivm.txStatus", {"txID": tx_id}) != accepted:
                if time.monotonic() > deadline:
                    raise TimeoutError("peer acceptance differs")
                time.sleep(0.2)
        control("restart-node", "node1", "--avalanchego-path=" + str(args.avalanchego), "--plugin-dir=" + str(plugins))
        control("wait-for-healthy")
        wait_rpc()
        recovered = cli("send", endpoint)
        if recovered.returncode:
            raise RuntimeError(recovered.stderr)
        recovered = json.loads(recovered.stdout)
        assert recovered["delivery"]["receipt"] == accepted
        retry = cli("send", proxy_endpoint)
        assert retry.returncode == 0, retry.stderr
        assert len(submitted) == 1
        after_restart = rpc(endpoint, "defmivm.stateRoot", {})
        assert before_restart == after_restart
        persisted = json.loads((root / "outbox" / (tx_id + ".json")).read_text())
        assert persisted["delivery"]["receipt"] == accepted
        # A deliberately stale/unauthorized second command must remain rejected,
        # including after explicit retry; the CLI must never report it as success.
        negative_command = json.loads(persisted["transaction"])
        negative_command["params"]["params"]["request"]["operationId"] = [42] * 32
        command_file = root / "negative-command.json"
        command_file.write_text(json.dumps(negative_command))
        enqueued = cli("enqueue", endpoint, str(command_file))
        assert enqueued.returncode == 0, enqueued.stderr
        rejected_tx = json.loads(enqueued.stdout)["txID"]

        def await_rejected():
            deadline = time.monotonic() + 30
            while True:
                result = cli("reconcile", endpoint, rejected_tx)
                if result.returncode == 3:
                    return json.loads(result.stdout)
                assert result.returncode == 2, result.stdout + result.stderr
                if time.monotonic() > deadline:
                    raise TimeoutError("negative command did not become rejected")
                time.sleep(0.2)

        negative_send = cli("send", endpoint, rejected_tx)
        assert negative_send.returncode in (2, 3), negative_send.stdout + negative_send.stderr
        first_rejection = await_rejected()
        negative_retry = cli("retry-rejected", endpoint, rejected_tx)
        assert negative_retry.returncode in (2, 3), negative_retry.stdout + negative_retry.stderr
        final_rejection = await_rejected()
        assert final_rejection["submissionAttempts"] == 2
        assert final_rejection["lastRejection"]["status"] == "rejected"
        assert rpc(endpoint, "defmivm.stateRoot", {}) == after_restart
        result = dict(environment="softbank-l40s Docker / isolated Avalanche network 1337", node_count=len(uris),
                      vm_sha256=hashlib.sha256(args.vm.read_bytes()).hexdigest(),
                      vm_declared_id=subprocess.check_output([str(args.vm), "vmid"], text=True).strip(),
                      runner_plugin_alias=alias, application="aethel.v1", method="defmivm.issueAethelProvider",
                      network=rpc(endpoint, "defmivm.network", {}), receipt=accepted,
                      real_submissions=len(submitted), response_lost=True, saved_before_recovery="submitted",
                      accepted_block_contains_canonical_command=True,
                      restarted_node="node1", recovered_delivery=recovered["delivery"],
                      before_restart=before_restart, after_restart=after_restart, last_accepted_block=last_block,
                      negative_command=dict(first=first_rejection, after_retry=final_rejection, exit_code=3, state_unchanged=True),
                      limitations=["local generated identities; no external provider acceptance", "no USDC transfer or DvP exercised"])
        (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({"result": str(root / "result.json"), "txID": tx_id}))
    finally:
        if proxy:
            proxy.shutdown()
            proxy.server_close()
        try:
            control("stop")
        finally:
            runner.terminate()
            runner.wait(timeout=30)
            if setup.poll() is None:
                setup.terminate()
                setup.wait(timeout=10)
            logs.close()
            setup_log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ["vm", "client", "prepare", "runner", "avalanchego", "output"]:
        parser.add_argument("--" + option, type=Path, required=True)
    run(parser.parse_args())
