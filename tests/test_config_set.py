# Copyright 2026 Insomniac-VibeLabs
# Author: Stephan Busch
# SPDX-License-Identifier: Apache-2.0
"""``two-key config set``, ``get`` and ``undo`` (two_key/config_set.py), and ``two-key setup`` (two_key/setup_cmd.py).

What is refused writes nothing: no file changes, no ``.prev``, no ledger entry. What is written is owner-only,
checked as a whole first, recorded as ``config_changed`` with names and digests but never a value, and can be
put back with ``undo``.
"""

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from perm import chmod, private
from two_key import _platform, cli, config_set, setup_cmd
from two_key.config_set import ConfigChangeError
from two_key.constitution import load_envelope, verify_signed
from two_key.keys import generate_private_key, load_private_key_file, save_private_key
from two_key.ledger import Ledger
from two_key.siem import project
from two_key.strict import load_yaml

POSIX = not _platform.WINDOWS
DIGEST = "sha256:" + "0" * 64
VALUE_CANARY = "canary-agent-id-7f3a"
SECRET_CANARY = "hunter2-upstream-token-9c1d"
LOCAL = {"id": "local", "type": "ollama", "model": "qwen2.5:7b-instruct", "base_url": "http://127.0.0.1:11434",
         "maker": "alibaba"}
CLOUD = {"id": "cloud", "type": "openai_compatible", "model": "m", "base_url": "https://judge.example/v1",
         "maker": "other-maker", "auth_env": "JUDGE_KEY_VAR"}
ANSWERS = {
    "route": "proxy", "profile": "default",
    "judges": [{"id": "j1", "type": "openai_compatible", "model": "m", "base_url": "http://127.0.0.1:11434/v1",
                "maker": "local-maker"}],
    "monitored_agent": {"id": "agent", "model": "some-model", "provider": "other",
                        "base_url": "https://agent.example/v1", "credential_env": "AGENT_KEY_VAR"},
    "tools": [{"id": "tool_a", "irreversible": False, "data_class_floor": "personal"}],
    "upstream": {"command": ["server"], "schema_digest": DIGEST},
}
# Under high_assurance the agent is on a signed roster, with the account it runs as (0.9.0); this one does not exist
# here, which config check only warns about.
HA_AGENT = dict(ANSWERS["monitored_agent"], account="tk-agent")
# Under high_assurance every tool behind the proxy has the tool check on (#28).
CHECKED_TOOLS = [dict(ANSWERS["tools"][0], tool_check={"key": "hybrid-sha256:" + "1" * 64})]
NO_RUNTIME = mock.patch("two_key.writable.runtime_targets", return_value=[])


def quiet(fn, *a, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*a, **kw)
    return result, out.getvalue(), err.getvalue()


class Deployment(unittest.TestCase):
    """A deployment written by ``setup``, run as an ordinary account (the suite may run as root)."""
    answers = ANSWERS

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(os.path.realpath(tmp.name))
        # The proxy starts the upstream in its own folder when upstream.cwd is unset, so the writable-path
        # check sees the folder the suite runs in; a CI checkout drive (D:\ on Windows runners) fails it.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.base)
        for patch in (mock.patch.object(config_set, "_euid", return_value=None if _platform.WINDOWS else 1000),
                      NO_RUNTIME):
            patch.start()
            self.addCleanup(patch.stop)
        self.dir = self.base / "deployment"
        self.result, self.setup_out, _ = quiet(setup_cmd.build, dict(self.answers), self.dir, environ={})
        self.proxy = self.dir / "proxy.yaml"
        self.key = self.dir / "principal.pem"
        self.rules = self.dir / "hard_rules.yaml"
        self.answered: list[str] = []

    def ledger(self):
        return Ledger(self.dir / "ledger", load_private_key_file(self.key))

    def _changes(self):
        return [e for e in self.ledger().entries if e.kind == "config_changed"]

    def snapshot(self):
        return {p.name: p.read_bytes() for p in sorted(self.dir.iterdir()) if p.is_file()
                and not p.name.endswith(".lock")}

    def confirm(self, answer=True):
        def ask(prompt):
            self.answered.append(prompt)
            return answer
        return ask

    def set(self, name, value=None, **kw):
        kw.setdefault("confirm", self.confirm())
        kw.setdefault("environ", {})
        return quiet(config_set.set_setting, self.proxy, name, value, **kw)

    def refused(self, pattern, name, value=None, **kw):
        before, entries = self.snapshot(), len(self.ledger().entries)
        with self.assertRaisesRegex(ConfigChangeError, pattern):
            self.set(name, value, **kw)
        self.assertEqual(self.snapshot(), before, "a refused change wrote a file")
        self.assertEqual(len(self.ledger().entries), entries, "a refused change was ledgered")


class Setup(Deployment):
    def test_writes_every_file_owner_only_and_records_their_digests(self):
        names = {p.name for p in self.dir.iterdir()}
        for name in ("principal.pem", "constitution.md", "hard_rules.yaml", "constitution.signed.json",
                     "judges.yaml", "proxy.yaml", "ledger"):
            self.assertIn(name, names)
        for name in ("principal.pem", "constitution.md", "hard_rules.yaml", "constitution.signed.json",
                     "judges.yaml", "proxy.yaml"):
            self.assertTrue(private(self.dir / name), name)
        [entry] = self._changes()
        self.assertEqual(entry.body["command"], "setup")
        recorded = {f["file"]: f["new_sha256"] for f in entry.body["files"]}
        self.assertNotIn("principal.pem", recorded, "a private key's digest is not recorded")
        self.assertEqual(recorded["proxy.yaml"], config_set.sha256(self.proxy.read_bytes()))
        self.assertFalse(list(self.base.glob(".deployment.setup-*")), "the staging folder was left behind")

    def test_the_result_passes_config_check(self):
        from two_key import config_cmd
        found = config_cmd.check(self.proxy, {"AGENT_KEY_VAR": "set"})   # the agent's key, as the proxy would have it
        self.assertNotIn(config_cmd.FAIL, {level for level, _ in found}, found)
        self.assertEqual(json.loads(self.proxy.read_text(encoding="utf-8").split("\n", 2)[2] or "{}")
                         if self.proxy.suffix == ".json" else 0, 0)

    def test_no_secret_is_asked_for_or_written(self):
        text = "".join(p.read_text(encoding="utf-8") for p in self.dir.glob("*.yaml"))
        self.assertIn("credential_env: AGENT_KEY_VAR", text)
        self.assertIn("AGENT_KEY_VAR", " ".join(self.result["next"]))

    def test_an_existing_folder_is_refused(self):
        with self.assertRaisesRegex(setup_cmd.SetupError, "setup_target_exists"):
            quiet(setup_cmd.build, dict(ANSWERS), self.dir, environ={})

    def test_a_refused_setup_leaves_nothing(self):
        bad = dict(ANSWERS, judges=[dict(ANSWERS["judges"][0], type="no_such_type")])
        with self.assertRaisesRegex(setup_cmd.SetupError, "config_check_failed"):
            quiet(setup_cmd.build, bad, self.base / "other", environ={})
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["deployment"])

    def test_high_assurance_with_one_judge_is_refused(self):
        with self.assertRaisesRegex(setup_cmd.SetupError, "too_few_judges"):
            quiet(setup_cmd.build, dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                                        tools=CHECKED_TOOLS), self.base / "ha",
                  environ={})
        self.assertFalse((self.base / "ha").exists())

    def test_high_assurance_writes_refuse_for_the_writable_path_check(self):
        answers = dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                       judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR",
                   tools=CHECKED_TOOLS)
        quiet(setup_cmd.build, answers, self.base / "ha", environ={})
        text = (self.base / "ha" / "proxy.yaml").read_text(encoding="utf-8")
        self.assertIn("on_writable_paths: refuse", text)
        self.assertIn("var: JUDGE_KEY_VAR", (self.base / "ha" / "judges.yaml").read_text(encoding="utf-8"))

    def test_high_assurance_needs_a_signed_roster(self):
        """0.9.0: the agent's account, so the proxy can tell which agent started it; each tool names its agents."""
        answers = dict(ANSWERS, profile="high_assurance", judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR",
                       tools=CHECKED_TOOLS)
        with self.assertRaisesRegex(setup_cmd.SetupError, "agent_account_required"):
            quiet(setup_cmd.build, answers, self.base / "ha", environ={})
        _, out, _ = quiet(setup_cmd.build, dict(answers, monitored_agent=HA_AGENT), self.base / "ha", environ={})
        rules = load_yaml((self.base / "ha" / "hard_rules.yaml").read_text(encoding="utf-8"))
        self.assertEqual(rules["agents"], [{"id": "agent", "account": "tk-agent"}])
        self.assertEqual(rules["tool_specs"]["tool_a"]["agents"], ["agent"])
        proxy = (self.base / "ha" / "proxy.yaml").read_text(encoding="utf-8")
        self.assertNotIn("agent_id", proxy)          # the account picks the agent
        self.assertIn("account 'tk-agent' does not exist on this machine", out)
        judges = (self.base / "ha" / "judges.yaml").read_text(encoding="utf-8")
        self.assertNotIn("account", judges)

    def test_a_roster_with_more_agents_and_tool_lists(self):
        answers = dict(ANSWERS, monitored_agent=HA_AGENT,
                       agents=[{"id": "public", "account": "tk-gateway", "shared": True}],
                       tools=[dict(ANSWERS["tools"][0], agents=["public"]),
                              {"id": "tool_b", "irreversible": False, "data_class_floor": "public"}])
        quiet(setup_cmd.build, answers, self.base / "two", environ={})
        rules = load_yaml((self.base / "two" / "hard_rules.yaml").read_text(encoding="utf-8"))
        self.assertEqual([a["id"] for a in rules["agents"]], ["agent", "public"])
        self.assertEqual(rules["tool_specs"]["tool_a"]["agents"], ["public"])
        self.assertNotIn("agents", rules["tool_specs"]["tool_b"])        # any listed agent
        for bad, why in ((dict(answers, agents=[{"id": "x", "account": "tk-agent"}]), "share the account"),
                         (dict(ANSWERS, tools=[dict(ANSWERS["tools"][0], agents=["agent"])]),
                          "agents needs monitored_agent.account"),
                         (dict(ANSWERS, agents=[{"id": "x", "account": "y"}]), "give monitored_agent.account")):
            with self.subTest(why), self.assertRaisesRegex(setup_cmd.SetupError, why):
                quiet(setup_cmd.build, bad, self.base / "bad", environ={})
            self.assertFalse((self.base / "bad").exists())

    def test_the_interview_asks_for_the_roster(self):
        given = {"Monitored agent: id": "agent", ": model": "some-model", "provider (": "other",
                 "base URL": "http://127.0.0.1:11434/v1", "account it runs as": "tk-agent", "tool ids": "tool_a",
                 "the command": "server", "schema digest": DIGEST}
        more = iter(["yes", "no"])

        def ask(prompt):
            if "Add another agent" in prompt:
                return next(more, "no")
            if "Agent 2: id" in prompt:
                return "public"
            if "Agent 2: the account" in prompt:
                return "tk-gateway"
            if "shared group" in prompt:
                return "yes"
            if "which agents may call it" in prompt:
                return "public"
            return next((v for k, v in given.items() if k in prompt), "")
        answers, _, _ = quiet(setup_cmd.interview, ask)
        self.assertEqual(answers["monitored_agent"]["account"], "tk-agent")
        self.assertEqual(answers["agents"], [{"id": "public", "account": "tk-gateway", "shared": True}])
        self.assertEqual(answers["tools"][0]["agents"], ["public"])

    def test_high_assurance_needs_the_tool_check_on_each_tool(self):
        answers = dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                       judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR")
        with self.assertRaisesRegex(setup_cmd.SetupError, "tool tool_a: high_assurance needs the tool check"):
            quiet(setup_cmd.build, answers, self.base / "ha", environ={})
        exempt = dict(answers, tools=[dict(ANSWERS["tools"][0], tool_check="exempt")])
        with self.assertRaisesRegex(setup_cmd.SetupError, "weaker: tool_specs.tool_a.tool_check: exempt"):
            quiet(setup_cmd.build, exempt, self.base / "ha", environ={})
        result = quiet(setup_cmd.build, exempt, self.base / "ha", environ={}, confirm_weaker=True,
                       confirm=lambda _p: True)[0]
        self.assertEqual(result["weaker"], ["tool_specs.tool_a.tool_check: exempt"])

    def test_an_agent_the_proxy_would_refuse_is_refused_at_setup(self):
        """Cloud re-test of run 13, 2026-11-05: an answers file whose agent had no base_url (and credential: none)
        passed setup and config check, and then the proxy refused to start with `declare base_url`."""
        agent = {k: v for k, v in ANSWERS["monitored_agent"].items() if k != "base_url"}
        for route in ("proxy", "library"):
            with self.subTest(route=route), self.assertRaisesRegex(
                    setup_cmd.SetupError, "config_check_failed: monitored_agent 'agent': declare base_url"):
                quiet(setup_cmd.build, dict(ANSWERS, route=route, monitored_agent=agent), self.base / route,
                      environ={})
            self.assertFalse((self.base / route).exists())
        keyless = {k: v for k, v in ANSWERS["monitored_agent"].items() if k != "credential_env"}
        with self.assertRaisesRegex(setup_cmd.SetupError, "credential: none is only for a loopback"):
            quiet(setup_cmd.build, dict(ANSWERS, monitored_agent=dict(keyless, credential="none")),
                  self.base / "keyless", environ={})

    def test_the_tool_check_is_only_for_the_proxy(self):
        with self.assertRaisesRegex(setup_cmd.SetupError, "only for tools behind two-key mcp-proxy"):
            quiet(setup_cmd.build, dict(ANSWERS, route="guard", tools=CHECKED_TOOLS), self.base / "g", environ={})
        with self.assertRaisesRegex(setup_cmd.SetupError, "exempt or"):
            quiet(setup_cmd.build, dict(ANSWERS, tools=[dict(ANSWERS["tools"][0], tool_check={"key": "x"})]),
                  self.base / "g", environ={})

    def test_a_rules_file_without_a_serial_is_signed_with_a_warning(self):
        """Run 9y, S8: the starter rules have serial 1; a rules file without one is signed as it is, with a warning
        and a next step, since its ledger accepts any constitution until one with a serial runs."""
        rules = setup_cmd.starter_rules(ANSWERS["tools"])
        for name, doc, warned in (("bare", {k: v for k, v in rules.items() if k != "serial"}, True),
                                  ("serial", rules, False)):
            path = self.base / f"{name}.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result, _, err = quiet(setup_cmd.build, dict(ANSWERS, route="library", rules_file=str(path)),
                                   self.base / name, environ={})
            with self.subTest(name=name):
                self.assertEqual("rules_file has no serial" in err, warned)
                self.assertEqual(any(step.startswith("add serial: 1") for step in result["next"]), warned)

    def test_the_proxy_names_the_monitored_agent(self):
        """Live walkthrough, 2026-10-27: the agent id the wizard asked for never reached proxy.yaml, so every
        decision recorded no agent and the judges' history called it "unnamed"."""
        from two_key.mcp_proxy.config import load_proxy_config
        self.assertEqual(load_proxy_config(self.proxy).agent_id, "agent")

    @unittest.skipUnless(POSIX, "a umask is POSIX only")
    def test_nothing_is_group_writable_under_a_loose_umask(self):
        """Live walkthrough, 2026-10-27: under Ubuntu's umask 002 setup left the ledger group-writable."""
        target = self.base / "loose"
        old = os.umask(0o002)
        try:
            quiet(setup_cmd.build, dict(ANSWERS), target, environ={})
        finally:
            restored = os.umask(old)
        self.assertEqual(restored, 0o002, "setup did not put the caller's umask back")
        loose = [str(p) for p in (target, *target.rglob("*")) if p.stat().st_mode & 0o022]
        self.assertEqual(loose, [])

    def test_the_library_route_writes_no_proxy_config(self):
        quiet(setup_cmd.build, dict(ANSWERS, route="library"), self.base / "lib", environ={})
        self.assertFalse((self.base / "lib" / "proxy.yaml").exists())
        self.assertTrue((self.base / "lib" / "constitution.signed.json").exists())

    def test_root_is_refused(self):
        with mock.patch.object(config_set, "_euid", return_value=0):
            with self.assertRaisesRegex(setup_cmd.SetupError, "config_as_root"):
                quiet(setup_cmd.build, dict(ANSWERS), self.base / "root", environ={})

    def test_an_answers_file_with_an_unknown_key_is_refused(self):
        path = self.base / "answers.json"
        path.write_text(json.dumps(dict(ANSWERS, judge_api_key="x")), encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(setup_cmd.SetupError, "unknown key"):
            setup_cmd.load_answers(str(path))

    def test_the_interview_asks_for_names_never_secrets(self):
        replies = ["proxy", "default", "openai_compatible", "j1", "m", "http://127.0.0.1:11434/v1", "", "", "",
                   "no", "", "", "", "", "",    # the quorum: the default profile's numbers for one judge
                   "agent", "some-model", "other", "https://agent.example/v1", "", "AGENT_KEY_VAR",
                   "",                      # the agent's account: none, so no signed roster
                   "", "", "", "",          # judge history: on, deny on failure, 5 denies, 10 minutes
                   "", "", "tool_a", "no", "public", "", "", "", "server --stdio", DIGEST, "",
                   "",                      # one proxy per agent: yes
                   "yes"]                   # hold a tool that leaves calls unanswered: yes
        asked = []

        def ask(prompt):
            asked.append(prompt)
            self.assertTrue(replies, f"the interview asked more than the test answers: {prompt}")
            return replies.pop(0)
        answers, _, _ = quiet(setup_cmd.interview, ask)
        self.assertEqual(answers["upstream"], {"command": ["server", "--stdio"], "schema_digest": DIGEST})
        self.assertEqual(answers["tools"], [{"id": "tool_a", "irreversible": False, "data_class_floor": "public"}])
        self.assertEqual(answers["judge_history"], {"enabled": True, "on_failure": "deny", "burst_denies": 5,
                                                    "burst_minutes": 10})
        self.assertIs(answers["one_proxy_per_agent"], True)
        self.assertIs(answers["unanswered_hold"], True)
        self.assertEqual(answers["quorum"], {"required_yes": 1, "min_responding": 1, "min_distinct_providers": 1,
                                             "min_makers": 1, "min_local_judges": 0})
        for q in asked:
            self.assertNotRegex(q.lower(), r"password|token|secret", q)
            if "passphrase" in q.lower():
                self.assertIn("path of a file", q.lower())
            if re.search(r"api key|credential|session", q.lower()):
                self.assertIn("name of the environment variable", q.lower())
        quiet(setup_cmd.build, answers, self.base / "asked", environ={})
        proxy_yaml = (self.base / "asked" / "proxy.yaml").read_text(encoding="utf-8")
        self.assertIn("one_proxy_per_agent: true", proxy_yaml)
        self.assertIn("unanswered_hold: true", proxy_yaml)
        self.assertIn("on_failure: deny", (self.base / "asked" / "judges.yaml").read_text(encoding="utf-8"))

    def test_the_interview_asks_where_an_unresolved_judge_forwards(self):
        """Live run 11, D1: a judge or agent behind a local proxy, with a model that names no maker, cannot be
        told apart from the agent, so the proxy refuses to start until its upstream is declared. The interview
        asks for it then, and only then."""
        replies = ["proxy", "default", "openai_compatible", "j1", "m", "http://127.0.0.1:8081/v1", "", "api.x.ai",
                   "", "no", "", "", "", "", "",
                   "agent", "claude-sonnet", "anthropic", "https://api.anthropic.com", "AGENT_KEY_VAR", "",
                   "", "", "", "", "", "", "tool_a", "no", "public", "", "", "", "server --stdio", DIGEST, "", "", ""]
        asked = []

        def ask(prompt):
            asked.append(prompt)
            self.assertTrue(replies, f"the interview asked more than the test answers: {prompt}")
            return replies.pop(0)
        answers, _, _ = quiet(setup_cmd.interview, ask)
        self.assertEqual(answers["judges"][0]["upstream"], "api.x.ai")
        self.assertNotIn("upstream", answers["monitored_agent"])
        self.assertEqual(sum("where does that address forward" in q for q in asked), 1, asked)
        _, out, _ = quiet(setup_cmd.build, answers, self.base / "asked", environ={})
        self.assertIn("upstream: api.x.ai", (self.base / "asked" / "judges.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("unresolved_identity", out)

    def test_setup_offers_less_history_and_records_it(self):
        """D1, D2 and D10: setup offers each 0.8.0 choice; what it writes loads as written."""
        from two_key.judges.config import load_config_file
        from two_key.mcp_proxy.config import load_proxy_config
        answers = dict(ANSWERS, judge_history={"enabled": False}, one_proxy_per_agent=False)
        quiet(setup_cmd.build, answers, self.base / "less", environ={})
        _, policy = quiet(load_config_file, self.base / "less" / "judges.yaml")[0]
        self.assertFalse(policy.judge_history.enabled)
        self.assertFalse(load_proxy_config(self.base / "less" / "proxy.yaml").one_proxy_per_agent)
        with self.assertRaisesRegex(setup_cmd.SetupError, "one_proxy_per_agent"):
            quiet(setup_cmd.build, dict(ANSWERS, one_proxy_per_agent="yes"), self.base / "bad", environ={})

    def test_setup_writes_unanswered_hold(self):
        from two_key.mcp_proxy.config import load_proxy_config
        self.assertIsNone(load_proxy_config(self.proxy).unanswered_hold)        # off unless asked for
        quiet(setup_cmd.build, dict(ANSWERS, unanswered_hold=True), self.base / "held", environ={})
        self.assertIs(load_proxy_config(self.base / "held" / "proxy.yaml").unanswered_hold, True)
        high = dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                    judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR",
                    tools=CHECKED_TOOLS)
        for answers, why in ((dict(ANSWERS, unanswered_hold="yes"), "expected true or false"),
                             (dict(high, unanswered_hold=False), "high_assurance always holds")):
            with self.subTest(why=why), self.assertRaisesRegex(setup_cmd.SetupError, f"unanswered_hold: {why}"):
                quiet(setup_cmd.build, answers, self.base / "bad", environ={})


class SetupQuorum(unittest.TestCase):
    """The quorum numbers in ``setup``: offered at the profile's own, a lower one weaker as in ``config set``,
    and a cloud judge needs the agent's session."""
    TWO = dict(ANSWERS, judges=[LOCAL, dict(LOCAL, id="local2", maker="other-maker")])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(os.path.realpath(tmp.name))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.base)
        for patch in (mock.patch.object(config_set, "_euid", return_value=None if _platform.WINDOWS else 1000),
                      NO_RUNTIME):
            patch.start()
            self.addCleanup(patch.stop)

    def build(self, answers, name="d", **kw):
        kw.setdefault("environ", {})
        return quiet(setup_cmd.build, answers, self.base / name, **kw)

    def refused(self, pattern, answers, **kw):
        with self.assertRaisesRegex(setup_cmd.SetupError, pattern):
            self.build(answers, "refused", **kw)
        self.assertFalse((self.base / "refused").exists())

    def test_the_profiles_own_numbers(self):
        self.assertEqual(setup_cmd.profile_quorum("default", 1), {
            "required_yes": 1, "min_responding": 1, "min_distinct_providers": 1, "min_makers": 1,
            "min_local_judges": 0})
        self.assertEqual(setup_cmd.profile_quorum("default", 3)["required_yes"], 2)
        self.assertEqual(setup_cmd.profile_quorum("high_assurance", 2), {
            "required_yes": 2, "min_responding": 2, "min_distinct_providers": 1, "min_makers": 2,
            "min_local_judges": 1})

    def test_the_numbers_are_written_and_load_as_written(self):
        from two_key.judges.config import load_config_file
        answers = dict(self.TWO, quorum={"required_yes": 2, "min_responding": 2, "min_makers": 2})
        result, _, _ = self.build(answers)
        self.assertEqual(result["weaker"], [])
        (_, policy), _, _ = quiet(load_config_file, self.base / "d" / "judges.yaml")
        self.assertEqual((policy.required_yes, policy.effective_min_responding, policy.min_makers), (2, 2, 2))

    def test_a_lower_number_needs_the_flag_and_a_typed_yes(self):
        weaker = dict(self.TWO, quorum={"required_yes": 1})
        self.refused("weaker: quorum.required_yes: lowered.*--confirm-weaker", weaker)
        self.refused("not_confirmed", weaker, confirm_weaker=True, confirm=lambda _prompt: False)
        result, out, _ = self.build(weaker, confirm_weaker=True, confirm=lambda _prompt: True)
        self.assertEqual(result["weaker"], ["quorum.required_yes: lowered", "quorum.min_responding: lowered"])
        self.assertIn("weaker: quorum.required_yes: lowered", out)
        key = load_private_key_file(self.base / "d" / "principal.pem")
        [entry] = [e for e in Ledger(self.base / "d" / "ledger", key).entries if e.kind == "config_changed"]
        self.assertEqual(entry.body["weaker"], result["weaker"])
        self.assertIs(entry.body["confirmed"], True)

    def test_lowering_a_high_assurance_floor_turns_it_off(self):
        answers = dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                       judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR",
                   tools=CHECKED_TOOLS,
                       quorum={"min_makers": 1})
        self.refused("weaker: quorum: high_assurance turned off; quorum.min_makers: lowered", answers)

    def test_only_the_five_numbers_and_what_the_loader_takes(self):
        self.refused("quorum: expected a mapping of", dict(self.TWO, quorum={"require_local_yes": False}))
        self.refused("quorum: expected a mapping of", dict(self.TWO, quorum=2))
        self.refused("required_yes must be an integer", dict(self.TWO, quorum={"required_yes": "two"}))
        self.refused("config_check_failed: judges_invalid.*too_few_judges",
                     dict(self.TWO, quorum={"required_yes": 3}))

    def test_a_cloud_judge_needs_the_agent_session(self):
        self.refused("config_check_failed: cloud_judge_session_required: judge\\(s\\) cloud",
                     dict(ANSWERS, judges=[CLOUD]))
        result, _, _ = self.build(dict(ANSWERS, judges=[CLOUD], agent_session_env="SESSION_VAR"))
        self.assertEqual(setup_cmd.cloud_judges([LOCAL, CLOUD]), ["cloud"])
        self.assertIn("set AGENT_KEY_VAR, JUDGE_KEY_VAR, SESSION_VAR in the proxy's own environment", result["next"][0])

    def test_the_proxy_refuses_to_start_without_it(self):
        """A proxy.yaml edited by hand, past setup and config check: mcp-proxy itself refuses to start."""
        from two_key.mcp_proxy.config import ProxyConfigError, load_proxy_config
        from two_key.mcp_proxy.core import build_two_key
        self.build(dict(ANSWERS, judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR"))
        proxy = self.base / "d" / "proxy.yaml"
        text = proxy.read_text(encoding="utf-8")
        self.assertIn("agent_session_env: SESSION_VAR\n", text)
        proxy.write_text(text.replace("agent_session_env: SESSION_VAR\n", ""), encoding="utf-8")
        config = load_proxy_config(proxy)
        with self.assertRaisesRegex(ProxyConfigError, "cloud_judge_session_required: judge\\(s\\) cloud .*"
                                    "the proxy refuses to start"):
            build_two_key(config)

    def interview(self, replies):
        asked = []

        def ask(prompt):
            asked.append(prompt)
            self.assertTrue(replies, f"the interview asked more than the test answers: {prompt}")
            return replies.pop(0)
        answers, out, err = quiet(setup_cmd.interview, ask)
        self.assertEqual(replies, [], "the interview asked fewer questions than the test answers")
        return answers, asked, out + err

    # Each blank after a judge's maker, and after the agent's base URL, is its upstream: neither address says who
    # serves the model.
    START = ["proxy", "default", "openai_compatible", "j1", "m", "http://127.0.0.1:11434/v1", "", "", ""]
    AGENT = ["agent", "some-model", "other", "https://agent.example/v1", "", "AGENT_KEY_VAR", "", "", "", "",
             "", "", "",
             "tool_a", "no", "public", "", "", "", "server", DIGEST]

    def test_the_interview_keeps_a_lower_number_only_after_a_typed_yes(self):
        second = ["yes", "openai_compatible", "j2", "m2", "http://127.0.0.1:11435/v1", "maker2", "", "", "no"]
        replies = (self.START + second
                   + ["1", "1", "", "", "", "no"]       # required_yes 1 of 2: weaker, not kept
                   + ["1", "2", "", "", "", "yes"]      # again, with every judge answering: kept
                   + self.AGENT + ["", "", ""])
        answers, asked, err = self.interview(replies)
        self.assertEqual(answers["quorum"]["required_yes"], 1)
        self.assertEqual(answers["quorum"]["min_responding"], 2)
        self.assertEqual(sum("Type yes to keep these numbers" in q for q in asked), 2)
        self.assertIn("weaker: quorum.required_yes: lowered", err)
        self.assertIn("one judge approves a call alone whenever the others are down", err)
        self.assertIn("WARN  quorum: required_yes 1 of 2 judges", err)
        self.assertIn("Quorum: required_yes, yes votes a call needs [2]: ", asked)

    def test_the_interview_asks_again_for_numbers_the_judges_cannot_meet(self):
        replies = self.START + ["no", "2", "", "", "", "", "yes", "", "", "", "", ""] + self.AGENT + ["", "", ""]
        answers, _, err = self.interview(replies)
        self.assertIn("too_few_judges_configured:1<2", err)
        self.assertEqual(answers["quorum"]["required_yes"], 1)
        self.assertIn("one judge decides every call", err)

    def test_the_interview_asks_about_unanswered_calls_only_in_the_default_profile(self):
        """high_assurance always holds a checked tool that keeps leaving calls unanswered, so it is not asked."""
        given = {"Profile": "high_assurance", ": model": "m", "base URL": "http://127.0.0.1:11434/v1",
                 "who made": "maker", "provider (": "other", "numbers again": "no", "tool ids": "tool_a",
                 "tool check": "exempt", "the command": "server", "schema digest": DIGEST,
                 "name of the environment variable": "VAR", "account it runs as": "tk-agent"}
        asked = []

        def ask(prompt):
            asked.append(prompt)
            self.assertLess(len(asked), 80, "the interview did not end")
            return next((v for k, v in given.items() if k in prompt), "")
        answers, _, _ = quiet(setup_cmd.interview, ask)
        self.assertEqual((answers["profile"], answers["upstream"]["command"]), ("high_assurance", ["server"]))
        self.assertIs(answers["one_proxy_per_agent"], True)       # the question just before it was asked
        self.assertNotIn("unanswered_hold", answers)
        self.assertFalse([q for q in asked if "unanswered" in q], asked)

    def test_the_interview_needs_the_session_with_a_cloud_judge(self):
        cloud = ["proxy", "default", "openai_compatible", "j1", "m", "https://judge.example/v1", "", "", "JUDGE_KEY_VAR",
                 "no", "", "", "", "", ""]
        replies = cloud + self.AGENT + ["", "SESSION_VAR", "", ""]
        answers, _, err = self.interview(replies)
        self.assertEqual(answers["agent_session_env"], "SESSION_VAR")
        self.assertIn("Judge(s) j1 are not on this machine", err)
        self.assertIn("an answer is needed", err)


class Names(unittest.TestCase):
    def test_brackets_hold_list_items_and_keys_with_dots(self):
        self.assertEqual(config_set.parse_name("siem.sinks[0].port"), ["siem", "sinks", 0, "port"])
        self.assertEqual(config_set.parse_name("tools[fs.read].claim"), ["tools", "fs.read", "claim"])
        self.assertEqual(config_set.format_name(["tools", "fs.read", "claim"]), "tools[fs.read].claim")

    def test_the_file_comes_from_the_name(self):
        role = config_set.role_for
        self.assertEqual(role(["ttl_seconds"]), "proxy")
        self.assertEqual(role(["judges", 0, "timeout"]), "judges")
        self.assertEqual(role(["quorum", "profile"]), "judges")
        self.assertEqual(role(["tool_specs", "x", "irreversible"]), "rules")
        for name in ("ledger", "keys", "constitution", "judges", "witness_public_key", "head_anchor"):
            with self.assertRaisesRegex(ConfigChangeError, "not_settable"):
                role([name])

    def test_a_name_is_short_printable_ascii(self):
        for bad in ("", "a..b", "a[0", "tté", "x" * 201, "a\nb"):
            with self.assertRaises(ConfigChangeError):
                config_set.parse_name(bad)

    def test_values_are_json_or_text(self):
        self.assertEqual(config_set.parse_value("120"), 120)
        self.assertEqual(config_set.parse_value('"120"'), "120")
        self.assertEqual(config_set.parse_value("high_assurance"), "high_assurance")
        self.assertEqual(config_set.parse_value('{"env": "X"}'), {"env": "X"})


class Get(Deployment):
    def test_a_value_its_file_and_its_default(self):
        got, _, _ = quiet(config_set.get, self.proxy, "ttl_seconds")
        self.assertEqual((got["value"], got["default"], got["tier"], got["set"]), (120, "120", "operator", True))
        got, _, _ = quiet(config_set.get, self.proxy, "quorum.min_makers")
        self.assertEqual((got["value"], got["set"], got["high_assurance"]), (None, False, "2"))
        got, _, _ = quiet(config_set.get, self.proxy, "tool_specs.tool_a.data_class_floor")
        self.assertEqual((got["value"], got["tier"]), ("personal", "signed"))

    def test_an_env_literal_is_never_printed(self):
        self.set("upstream.env.TOKEN", SECRET_CANARY, value_from="file")
        for name in ("upstream.env.TOKEN", "upstream.env", "upstream"):
            got, _, _ = quiet(config_set.get, self.proxy, name)
            self.assertNotIn(SECRET_CANARY, json.dumps(got))
        self.assertIn("<literal>", json.dumps(got))


class Set(Deployment):
    def test_a_change_is_owner_only_kept_for_undo_and_ledgered_without_its_value(self):
        before = self.proxy.read_bytes()
        result, out, _ = self.set("agent_id", VALUE_CANARY)
        self.assertEqual((result["settings"], result["weaker"], result["signed"]), (["agent_id"], [], False))
        self.assertIn("restart", result["next"])
        self.assertIn(VALUE_CANARY, self.proxy.read_text(encoding="utf-8"))
        self.assertTrue(private(self.proxy))
        self.assertEqual((self.dir / "proxy.yaml.prev").read_bytes(), before)
        entry = self._changes()[-1]
        self.assertEqual(entry.body["settings"], ["agent_id"])
        self.assertEqual(entry.body["files"][0]["old_sha256"], config_set.sha256(before))
        self.assertEqual(entry.body["files"][0]["new_sha256"], config_set.sha256(self.proxy.read_bytes()))
        self.assertNotIn(VALUE_CANARY, json.dumps(entry.body))
        self.assertEqual(self.answered, [], "a change that weakens nothing asks nothing")

    def test_the_siem_copy_has_names_and_digests_but_not_the_account(self):
        self.set("agent_id", VALUE_CANARY)
        entry = self._changes()[-1]
        event = project(entry.kind, entry.body)
        self.assertEqual(event["settings"], ["agent_id"])
        self.assertEqual(set(event["files"][0]), {"role", "file", "old_sha256", "new_sha256"})
        self.assertNotIn("account", event)
        self.assertNotIn(entry.body["account"], json.dumps(event))

    def test_a_judges_setting_goes_to_judges_yaml(self):
        self.set("judges[0].timeout", 20)
        self.assertIn("timeout: 20", (self.dir / "judges.yaml").read_text(encoding="utf-8"))
        self.assertEqual(self._changes()[-1].body["files"][0]["role"], "judges")

    def test_unset_brings_back_the_default(self):
        self.set("ttl_seconds", 60)
        self.set("ttl_seconds", unset=True, confirm_weaker=True)
        got, _, _ = quiet(config_set.get, self.proxy, "ttl_seconds")
        self.assertFalse(got["set"])

    def test_an_unknown_or_untouchable_setting_is_refused(self):
        self.refused("unknown_setting", "ttl_second", 5)
        self.refused("not_settable", "ledger", "elsewhere")
        self.refused("not_settable", "keys.principal", "other.pem")

    def test_a_config_that_would_not_start_is_refused_and_named(self):
        self.refused("config_check_failed: tools: \\['tool_b'\\]", "tools.tool_b.claim", "floor")
        code, _, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "tools.tool_b.claim", "floor"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL  tools: ['tool_b'] are not tools in the signed constitution", err)

    def test_an_invalid_value_is_refused_by_the_loader(self):
        self.refused("config_invalid: .*ttl_seconds", "ttl_seconds", 9999)
        self.refused("config_invalid", "on_agent_access", "sometimes")

    def test_root_is_refused(self):
        with mock.patch.object(config_set, "_euid", return_value=0):
            self.refused("config_as_root", "ttl_seconds", 60)

    @unittest.skipUnless(POSIX, "mode bits")
    def test_a_file_another_account_can_change_is_refused(self):
        chmod(self.proxy, 0o666)
        self.addCleanup(chmod, self.proxy, 0o600)
        self.refused("config_target_unsafe", "ttl_seconds", 60)

    @unittest.skipUnless(POSIX, "mode bits")
    def test_a_folder_another_account_can_change_is_refused(self):
        chmod(self.dir, 0o777)
        self.addCleanup(chmod, self.dir, 0o700)
        self.refused("config_target_unsafe", "judges[0].timeout", 20)

    @unittest.skipUnless(POSIX, "symlinks")
    def test_a_link_is_refused(self):
        real = self.dir / "judges.real.yaml"
        os.replace(self.dir / "judges.yaml", real)
        os.symlink(real, self.dir / "judges.yaml")
        self.refused("config_target_link", "judges[0].timeout", 20)

    def test_no_ledger_no_change(self):
        os.replace(self.dir / "ledger", self.base / "moved-ledger")
        with self.assertRaisesRegex(ConfigChangeError, "ledger_missing"):
            self.set("ttl_seconds", 60)
        self.assertFalse((self.dir / "proxy.yaml.prev").exists())


class Secrets(Deployment):
    def test_a_literal_on_the_command_line_is_refused(self):
        self.refused("secret_on_command_line", "upstream.env.TOKEN", SECRET_CANARY)
        self.refused("secret_on_command_line", "upstream.env", {"TOKEN": SECRET_CANARY})

    def test_a_variable_name_is_fine_on_the_command_line(self):
        self.set("upstream.env.TOKEN", {"env": "UPSTREAM_TOKEN"})
        self.assertIn("UPSTREAM_TOKEN", self.proxy.read_text(encoding="utf-8"))

    def test_a_value_file_must_be_owner_only_and_the_value_is_never_shown(self):
        path = self.base / "token.txt"
        fd = _platform.create_new(path)
        os.write(fd, (SECRET_CANARY + "\n").encode("ascii"))
        os.close(fd)
        code, out, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "upstream.env.TOKEN",
                                          "--value-file", str(path)])
        self.assertEqual(code, 0, err)
        self.assertNotIn(SECRET_CANARY, out + err)
        self.assertIn(f"TOKEN: {SECRET_CANARY}\n", self.proxy.read_text(encoding="utf-8"))
        self.assertNotIn(SECRET_CANARY, json.dumps([e.body for e in self.ledger().entries]))
        if POSIX:
            chmod(path, 0o644)
            with self.assertRaisesRegex(ConfigChangeError, "value_file_insecure"):
                config_set.read_value_file(str(path))

    def test_a_value_file_that_cannot_be_read_is_a_refusal(self):
        # 0.9.1 walkthrough: `--value 32` abbreviates to --value-file, and the missing file ended in a traceback.
        code, _, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "ttl_seconds",
                                        "--value-file", str(self.base / "no-such-file")])
        self.assertEqual(code, 1)
        self.assertIn("two-key: config set: refused: --value-file:", err)
        self.assertNotIn("Traceback", err)

    def test_the_command_line_takes_one_source_of_value(self):
        code, _, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "ttl_seconds", "60",
                                        "--unset"])
        self.assertEqual(code, 1)
        self.assertIn("exactly one", err)


class Weaker(Deployment):
    def test_weaker_needs_the_flag(self):
        self.refused("weaker: ttl_seconds: tokens live longer.*--confirm-weaker", "ttl_seconds", 300)
        self.assertEqual(self.answered, [])

    def test_weaker_needs_a_typed_yes(self):
        self.refused("not_confirmed", "on_agent_access", "warn", confirm_weaker=True, confirm=self.confirm(False))

    def test_weaker_with_the_flag_and_a_yes_is_written_and_says_why(self):
        result, _, _ = self.set("on_agent_access", "warn", confirm_weaker=True)
        self.assertEqual(result["weaker"], ["on_agent_access: refuse to warn"])
        self.assertEqual(len(self.answered), 1)
        body = self._changes()[-1].body
        self.assertEqual((body["weaker"], body["confirmed"]), (["on_agent_access: refuse to warn"], True))

    def test_without_a_terminal_the_answer_is_no(self):
        with mock.patch("sys.stdin", io.StringIO("yes\n")):
            self.refused("not_confirmed", "ttl_seconds", 300, confirm_weaker=True,
                         confirm=config_set.terminal_confirm)

    def test_what_counts_as_weaker(self):
        cases = [("allow_unresolved_identity", True, "allow_unresolved_identity"),
                 ("upstream.on_schema_change", "warn", "on_schema_change"),
                 ("tools.tool_a.claim", "public", "lower data class"),
                 ("upstream.check_paths", None, "no longer checked"),
                 ("quorum.judge_inputs", "record_and_proposal", "judges see the proposal"),
                 ("quorum.tool_args_on_derive_deny", True, "judges see more"),
                 ("judges[0].model", "another-model", r"judges\[j1\]: model"),
                 ("monitored_agent.model", "another-agent-model", "monitored_agent: changed"),
                 ("siem", {"sinks": [{"type": "syslog", "host": "127.0.0.1", "transport": "udp"}]}, "in the clear")]
        self.set("upstream.check_paths", [str(self.dir)])
        self.set("unanswered_hold", True)
        cases.append(("unanswered_hold", False, "unanswered_hold: turned off"))
        for name, value, why in cases:
            with self.subTest(name=name):
                self.refused(f"weaker: .*{why}", name, value, unset=value is None)

    def test_stronger_is_not_weaker(self):
        self.set("tools.tool_a.claim", "public", confirm_weaker=True)
        self.answered.clear()
        self.set("tools.tool_a.claim", "personal")
        self.set("tools.tool_a.claim", "floor")
        self.set("ttl_seconds", 30)
        self.set("judges[0].timeout", 10)
        self.assertEqual(self.answered, [])


class EveryTool(Deployment):
    """``tools[*].claim``: one setting on every tool, as one change with one confirmation (live run 11, C1)."""
    answers = dict(ANSWERS, tools=[{"id": "tool_a", "irreversible": False, "data_class_floor": "personal"},
                                   {"id": "tool_b", "irreversible": False, "data_class_floor": "personal"}])

    def test_every_tool_one_confirm_one_entry(self):
        before = len(self._changes())
        result, out, _ = self.set("tools[*].claim", "public", confirm_weaker=True)
        self.assertEqual(result["settings"], ["tools.tool_a.claim", "tools.tool_b.claim"])
        self.assertEqual(len(result["weaker"]), 2)
        self.assertEqual(len(self.answered), 1, "one typed yes covers every tool")
        self.assertIn("tools.tool_b.claim in proxy.yaml: (not set) -> \"public\"", out)
        changes = self._changes()
        self.assertEqual(len(changes), before + 1)
        self.assertEqual(changes[-1].body["settings"], ["tools.tool_a.claim", "tools.tool_b.claim"])
        got = config_set.get(self.proxy, "tools[*].claim")
        self.assertEqual(got["values"], {"tool_a": "public", "tool_b": "public"})

    def test_weaker_for_every_tool_needs_the_flag(self):
        self.refused("weaker: tools.tool_a.claim.*tools.tool_b.claim", "tools[*].claim", "public")

    def test_undo_puts_every_tool_back(self):
        first = self.proxy.read_bytes()
        self.set("tools[*].claim", "floor", confirm_weaker=True)
        quiet(config_set.undo, self.proxy, confirm=self.confirm(), confirm_weaker=True, environ={})
        self.assertEqual(self.proxy.read_bytes(), first)

    def test_unset_skips_a_tool_that_does_not_set_it(self):
        self.set("tools.tool_a.claim", "floor", confirm_weaker=True)
        result, _, _ = self.set("tools[*].claim", unset=True)
        self.assertEqual(result["settings"], ["tools.tool_a.claim"])
        self.refused("unchanged: no tool sets tools\\[\\*\\]\\.claim", "tools[*].claim", unset=True)

    def test_star_only_stands_for_a_tool(self):
        for name in ("siem.sinks[*].port", "judges[*].timeout", "tools[*]", "tools[*].files[*].kind",
                     "tool_specs.tool_a.fields[*].type"):
            with self.subTest(name=name):
                self.refused("every_tool", name, 1, key_path=str(self.key), rules_path=str(self.rules))

    def test_signed_every_tool(self):
        result, out, _ = self.set("tool_specs[*].irreversible", True, key_path=str(self.key),
                                  rules_path=str(self.rules))
        self.assertTrue(result["signed"])
        self.assertEqual(result["settings"], ["tool_specs.tool_a.irreversible", "tool_specs.tool_b.irreversible"])
        self.assertEqual(len(self.answered), 1)
        signed = verify_signed(load_envelope(self.dir / "constitution.signed.json"),
                               load_private_key_file(self.key).public_key())
        self.assertIs(signed.tool_specs["tool_a"]["irreversible"], True)
        self.assertIs(signed.tool_specs["tool_b"]["irreversible"], True)
        self.assertIn("tool_specs.tool_b.irreversible (signed): false -> true", out)


class HighAssurance(Deployment):
    answers = dict(ANSWERS, profile="high_assurance", monitored_agent=HA_AGENT,
                   judges=[LOCAL, CLOUD], agent_session_env="SESSION_VAR",
                   tools=CHECKED_TOOLS)

    def test_what_the_profile_forbids_stays_forbidden(self):
        self.refused("config_check_failed: on_agent_access: high_assurance", "on_agent_access", "warn",
                     confirm_weaker=True)
        self.refused("config_check_failed: on_writable_paths", "on_writable_paths", "warn", confirm_weaker=True)
        self.refused("config_check_failed: unanswered_hold: high_assurance", "unanswered_hold", False, confirm_weaker=True)
        self.refused("config_check_failed: siem_plaintext_refused", "siem",
                     {"sinks": [{"type": "syslog", "host": "127.0.0.1", "transport": "tcp"}]}, confirm_weaker=True)

    def test_config_check_lists_the_tool_checks(self):
        from two_key import config_cmd
        found = config_cmd.check(self.proxy, {"AGENT_KEY_VAR": "set", "JUDGE_KEY_VAR": "set", "SESSION_VAR": "s"})
        self.assertIn((config_cmd.OK, "tool_check: on for ['tool_a']; exempt: none; off: none"), found)

    def test_turning_the_tool_check_off_is_weaker(self):
        kw = {"key_path": str(self.key), "rules_path": str(self.rules)}
        self.refused(r"weaker: tool_specs.tool_a.tool_check: exempt \(the check is turned off\)",
                     "tool_specs.tool_a.tool_check", "exempt", **kw)
        self.refused("tool_check_required", "tool_specs.tool_a.tool_check", unset=True, confirm_weaker=True, **kw)

    def test_turning_it_off_is_weaker(self):
        self.refused("weaker: quorum: high_assurance turned off", "quorum.profile", "default")
        result, _, _ = self.set("quorum.profile", "default", confirm_weaker=True)
        self.assertIn("quorum: high_assurance turned off", result["weaker"])


class Signed(Deployment):
    def signed(self, name, value, **kw):
        kw.setdefault("key_path", str(self.key))
        kw.setdefault("rules_path", str(self.rules))
        return self.set(name, value, **kw)

    def test_needs_the_principal_key_and_the_rules_file(self):
        self.refused("principal_key_needed", "tool_specs.tool_a.irreversible", True, rules_path=str(self.rules))
        self.refused("rules_file_needed", "tool_specs.tool_a.irreversible", True, key_path=str(self.key))

    def test_another_key_is_refused(self):
        other = self.base / "other.pem"
        save_private_key(other, generate_private_key())
        self.refused("principal_key_mismatch", "tool_specs.tool_a.irreversible", True, key_path=str(other),
                     rules_path=str(self.rules))

    def test_a_rules_file_that_is_not_what_was_signed_is_refused(self):
        text = self.rules.read_text(encoding="utf-8").replace("data_class_floor: personal",
                                                               "data_class_floor: public")
        self.rules.write_bytes(text.encode("utf-8"))
        self.refused("rules_source_differs", "tool_specs.tool_a.irreversible", True, key_path=str(self.key),
                     rules_path=str(self.rules))

    def test_another_rules_file_is_refused_naming_the_one_setup_kept(self):
        """Run 12: rules.yaml, the setup input, was given in place of hard_rules.yaml, and nothing said which."""
        other = self.base / "rules.yaml"
        other.write_text(self.rules.read_text(encoding="utf-8").replace("data_class_floor: personal",
                                                                         "data_class_floor: public"), encoding="utf-8")
        self.refused(f"rules_source_differs: .*setup keeps the signed source as .*{self.rules.name}",
                     "tool_specs.tool_a.irreversible", True, key_path=str(self.key), rules_path=str(other))

    def test_a_signed_change_is_shown_confirmed_signed_and_verified(self):
        result, out, _ = self.signed("tool_specs.tool_a.irreversible", True)
        self.assertTrue(result["signed"])
        self.assertIn('-  "irreversible": false', out)
        self.assertIn('+  "irreversible": true', out)
        self.assertEqual(len(self.answered), 1)
        self.assertIn("signs a new constitution", self.answered[0])
        envelope = load_envelope(self.dir / "constitution.signed.json")
        signed = verify_signed(envelope, load_private_key_file(self.key).public_key())
        self.assertTrue(signed.tool_specs["tool_a"]["irreversible"])
        self.assertTrue(private(self.dir / "constitution.signed.json"))
        body = self._changes()[-1].body
        self.assertEqual((body["signed"], body["constitution_hash"]), (True, signed.digest))
        self.assertEqual({f["role"] for f in body["files"]}, {"rules", "constitution"})

    def test_no_typed_yes_no_signature(self):
        self.refused("not_confirmed", "tool_specs.tool_a.irreversible", True, key_path=str(self.key),
                     rules_path=str(self.rules), confirm=self.confirm(False))

    def test_a_looser_rule_is_weaker(self):
        self.refused("weaker: tool_specs.tool_a.data_class_floor", "tool_specs.tool_a.data_class_floor", "public",
                     key_path=str(self.key), rules_path=str(self.rules))
        result, _, _ = self.signed("hard_rules[1]", {"id": "cap", "deny_if": {"amount_usd_gt": 100}})
        self.assertEqual(result["weaker"], [], "a new rule only adds a deny")
        self.refused("weaker: hard_rules: a rule was changed or removed", "hard_rules[1].deny_if.amount_usd_gt", 500,
                     key_path=str(self.key), rules_path=str(self.rules))

    def test_a_rule_that_does_not_sign_is_refused(self):
        self.refused("constitution_refused", "tool_specs.tool_a.data_class_floor", "secret-ish",
                     key_path=str(self.key), rules_path=str(self.rules))

    def test_setup_signs_serial_1_and_a_signed_change_signs_the_next(self):
        """Live run 9x, C44: each change signs a higher serial, so a ledger can refuse to go back."""
        public = load_private_key_file(self.key).public_key()
        before = verify_signed(load_envelope(self.dir / "constitution.signed.json"), public)
        self.assertEqual(before.serial, 1)
        self.signed("tool_specs.tool_a.irreversible", True)
        after = verify_signed(load_envelope(self.dir / "constitution.signed.json"), public)
        self.assertEqual(after.serial, 2)
        self.assertIn("serial: 2", self.rules.read_text(encoding="utf-8"))

    def test_undo_of_a_signed_change_the_proxy_already_ran_is_refused(self):
        """Putting serial 1 back after the ledger ran serial 2 would only make the proxy refuse to start."""
        self.signed("tool_specs.tool_a.irreversible", True)
        public = load_private_key_file(self.key).public_key()
        running = verify_signed(load_envelope(self.dir / "constitution.signed.json"), public)
        ledger = self.ledger()
        ledger.append("constitution_loaded", {"digest": running.digest, "serial": running.serial})
        ledger.checkpoint()
        key_path = str(self.key)
        confirm = self.confirm()
        with self.assertRaisesRegex(ConfigChangeError, "constitution_rollback: .*config set"):
            quiet(config_set.undo, self.proxy, key_path=key_path, confirm=confirm, confirm_weaker=True,
                  environ={})
        self.assertEqual(verify_signed(load_envelope(self.dir / "constitution.signed.json"), public).serial, 2)

    def test_undo_of_a_signed_change_needs_the_key(self):
        before = (self.dir / "constitution.signed.json").read_bytes()
        self.signed("tool_specs.tool_a.irreversible", True)
        confirm = self.confirm()
        with self.assertRaisesRegex(ConfigChangeError, "principal_key_needed"):
            quiet(config_set.undo, self.proxy, confirm=confirm, environ={})
        quiet(config_set.undo, self.proxy, key_path=str(self.key), confirm=self.confirm(), confirm_weaker=True,
              environ={})
        self.assertEqual((self.dir / "constitution.signed.json").read_bytes(), before)


class Undo(Deployment):
    def undo(self, **kw):
        kw.setdefault("confirm", self.confirm())
        kw.setdefault("environ", {})
        return quiet(config_set.undo, self.proxy, **kw)

    def test_undo_puts_it_back_and_undo_again_puts_the_change_back(self):
        first = self.proxy.read_bytes()
        self.set("ttl_seconds", 60)
        changed = self.proxy.read_bytes()
        self.undo(confirm_weaker=True)
        self.assertEqual(self.proxy.read_bytes(), first)
        self.undo()
        self.assertEqual(self.proxy.read_bytes(), changed)
        self.assertEqual([e.body["command"] for e in self._changes()], ["setup", "set", "undo", "undo"])

    def test_undo_that_weakens_needs_the_flag(self):
        self.set("ttl_seconds", 60)
        with self.assertRaisesRegex(ConfigChangeError, "weaker: ttl_seconds"):
            self.undo()

    def test_a_file_changed_since_is_not_overwritten(self):
        self.set("ttl_seconds", 60)
        self.proxy.write_bytes(self.proxy.read_bytes() + b"hosting: by-hand\n")
        with self.assertRaisesRegex(ConfigChangeError, "undo_stale"):
            self.undo()

    def test_nothing_to_undo(self):
        with self.assertRaisesRegex(ConfigChangeError, "nothing_to_undo"):
            self.undo()


class CommandLine(Deployment):
    def test_get_and_a_refusal_are_one_line_each(self):
        code, out, _ = quiet(cli.main, ["config", "get", "--config", str(self.proxy), "on_agent_access"])
        self.assertEqual((code, json.loads(out)["value"]), (0, "refuse"))
        code, out, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "ttl_seconds", "300"])
        self.assertEqual(code, 1)
        self.assertIn("two-key: config set: refused: weaker", err)

    def test_a_block_given_as_yaml_says_to_give_json(self):
        """Live run 11: config set siem with a YAML value was refused as 'expected a mapping', with no word on why."""
        before = self.snapshot()
        code, _, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "siem",
                                        "sinks: [{type: syslog, host: 127.0.0.1}]"])
        self.assertEqual(code, 1)
        self.assertIn("siem: expected a mapping", err)
        self.assertIn("the value was read as text, because it is not JSON", err)
        self.assertEqual(self.snapshot(), before)
        code, _, err = quiet(cli.main, ["config", "set", "--config", str(self.proxy), "ttl_seconds", "300"])
        self.assertNotIn("not JSON", err)

    def test_setup_without_a_terminal_needs_answers(self):
        with mock.patch("sys.stdin", io.StringIO("")):
            code, _, err = quiet(cli.main, ["setup", "--dir", str(self.base / "x")])
        self.assertEqual(code, 1)
        self.assertIn("--answers", err)


if __name__ == "__main__":
    unittest.main()
