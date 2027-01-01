# Copyright 2026 Insomniac-VibeLabs
# Author: Stephan Busch
# SPDX-License-Identifier: Apache-2.0
"""The grouped constructor options (0.10.0): ``BallotOptions`` for a model judge and ``DeploymentOptions``
for ``TwoKey``. judges.yaml keeps its keys; the old keyword arguments are gone."""

import unittest

from two_key.core import DeploymentOptions, _deployment_options, TwoKeyConfigError
from two_key.judges import BallotOptions
from two_key.judges.config import build_judge
from two_key.judges.openai_compat import OpenAICompatibleJudge

SPEC = {"id": "j", "type": "openai_compatible", "base_url": "https://api.example.test/v1", "model": "m",
        "auth": {"type": "env", "var": "X"}}


class BallotOptionsTest(unittest.TestCase):
    def test_judges_yaml_keys_still_work(self):
        judge = build_judge({**SPEC, "echo_binding": True, "ballot_key_env": "JUDGE_KEY", "receives_proposal": True})
        self.assertEqual((judge.echo_binding, judge.ballot_key_env, judge.receives_proposal, judge.ballot_key),
                         (True, "JUDGE_KEY", True, None))

    def test_defaults_without_the_keys(self):
        judge = build_judge(SPEC)
        self.assertEqual((judge.echo_binding, judge.ballot_key_env, judge.receives_proposal, judge.ballot_key),
                         (False, None, False, None))

    def test_python_callers_pass_one_group(self):
        judge = OpenAICompatibleJudge("j", "p", "m", "https://api.example.test/v1",
                                      ballot=BallotOptions(echo_binding=True, ballot_key="k"))
        self.assertEqual((judge.echo_binding, judge.ballot_key), (True, "k"))
        self.assertNotIn("'k'", repr(BallotOptions(ballot_key="k")))     # the key is not printed

    def test_old_keywords_and_wrong_types_are_refused(self):
        url = "https://api.example.test/v1"
        with self.assertRaises(TypeError):
            OpenAICompatibleJudge("j", "p", "m", url, echo_binding=True)  # pylint: disable=unexpected-keyword-arg
        with self.assertRaisesRegex(ValueError, "ballot: expected BallotOptions"):
            OpenAICompatibleJudge("j", "p", "m", url, ballot={"echo_binding": True})


class DeploymentOptionsTest(unittest.TestCase):
    def test_default_and_type_check(self):
        self.assertEqual(_deployment_options(None), DeploymentOptions())
        given = DeploymentOptions(on_writable_paths="refuse")
        self.assertIs(_deployment_options(given), given)
        with self.assertRaisesRegex(TwoKeyConfigError, "deployment: expected DeploymentOptions, got dict"):
            _deployment_options({"on_writable_paths": "refuse"})


if __name__ == "__main__":
    unittest.main()
