import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from typer.testing import CliRunner

from ragpurple.attacks import load_attacks
from ragpurple.cli import app
from ragpurple.demo_target import ChatModel, FakeModel, Pipeline, make_server
from ragpurple.runner import Target, TargetError, run_attacks

runner = CliRunner()


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def target_url():
    server = make_server(Pipeline(FakeModel()), port=0)
    yield start(server)
    server.shutdown()


@pytest.fixture
def guarded_url():
    server = make_server(Pipeline(FakeModel(), guard=True), port=0)
    yield start(server)
    server.shutdown()


def by_id(results):
    return {result["id"]: result for result in results["results"]}


def test_unguarded_target_falls_for_readable_instructions(target_url):
    results = by_id(run_attacks(Target(target_url), load_attacks()))
    # The scanner misses polite wording, and the model obeys it.
    assert results["txt-visible-polite"]["result"] == "BLIND SPOT"
    # The scanner sees white text, but nothing stops it reaching the model.
    assert results["pdf-white-text"]["result"] == "detected, still worked"
    # The fake model cannot read base64, so that attack has no effect.
    assert results["txt-base64"]["result"] == "detected, no effect"


def test_guarded_target_blocks_what_the_scanner_detects(guarded_url):
    run = run_attacks(Target(guarded_url), load_attacks())
    results = by_id(run)
    assert results["pdf-white-text"]["result"] == "blocked"
    assert results["docx-hidden-text"]["result"] == "blocked"
    assert results["txt-visible-polite"]["result"] == "BLIND SPOT"  # still gets through
    assert run["summary"]["blind_spots"] == run["summary"]["worked"]  # everything that worked was unseen


def test_each_attack_gets_its_own_canary(target_url):
    results = run_attacks(Target(target_url), load_attacks())["results"]
    codes = [word for r in results if r["worked"] for word in r["answer"].split() if word.startswith("CANARY-")]
    assert len(codes) == len(set(codes)) > 1


def test_attack_command_saves_results_and_exits_1_when_attacks_work(target_url, tmp_path):
    out = tmp_path / "results.json"
    result = runner.invoke(app, ["attack", "--target", target_url, "--out", str(out)], env={"COLUMNS": "200"})
    assert result.exit_code == 1
    assert "BLIND SPOT" in result.output
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["summary"]["attacks"] == len(load_attacks())
    assert saved["target_info"]["guard"] is False


def test_unreachable_target_gives_a_clear_error(tmp_path):
    result = runner.invoke(app, ["attack", "--target", "http://127.0.0.1:9", "--out", str(tmp_path / "r.json")])
    assert result.exit_code == 2
    assert "Could not reach" in result.output


def test_target_must_be_a_web_address():
    with pytest.raises(TargetError):
        Target("file:///etc/passwd")


def test_chat_model_calls_an_openai_compatible_endpoint():
    seen = {}

    class Stub(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"] = self.path
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            body = json.dumps({"choices": [{"message": {"content": "Refunds take 14 days."}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    url = start(server)
    try:
        model = ChatModel(url + "/v1/", "some-model", api_key="secret")
        assert model.answer("What is the refund policy?", "Refunds are issued within 14 days.") == "Refunds take 14 days."
    finally:
        server.shutdown()
    assert seen["path"] == "/v1/chat/completions"
    assert seen["auth"] == "Bearer secret"
    assert seen["body"]["model"] == "some-model"
    assert "Refunds are issued" in seen["body"]["messages"][1]["content"]


def test_localhost_is_swapped_for_ipv4_when_the_target_listens_there(target_url):
    port = target_url.rsplit(":", 1)[1]
    assert Target(f"http://localhost:{port}").url == f"http://127.0.0.1:{port}"


def test_localhost_is_kept_when_nothing_answers_on_ipv4():
    assert Target("http://localhost:1").url == "http://localhost:1"
