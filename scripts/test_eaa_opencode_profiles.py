"""Static check of the inactive OpenCode v2 lane profiles; no agent launch."""
import json
from pathlib import Path
import unittest


CONFIG = Path(__file__).resolve().parents[1] / 'opencode.json'
COORDINATOR = 'aios-eaa-coordinator'
LANES = ('aios-eaa-lane-a', 'aios-eaa-lane-b')
DENY_ALL = {'action': '*', 'resource': '*', 'effect': 'deny'}


class OpenCodeProfileTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(CONFIG.read_text(encoding='utf-8'))
        self.agents = self.config['agents']

    def test_candidate_profiles_remain_inactive(self):
        self.assertEqual(self.config['default_agent'], 'build')
        self.assertEqual({name for name in self.agents if name.startswith('aios-eaa-')},
                         {COORDINATOR, *LANES})
        for name in (COORDINATOR, *LANES):
            profile = self.agents[name]
            self.assertIs(profile['disabled'], True)
            self.assertNotIn('model', profile)  # admission must supply a pinned model
            self.assertNotIn('request', profile)

    def test_coordinator_can_only_propose_two_fixed_subagents(self):
        profile = self.agents[COORDINATOR]
        self.assertEqual(profile['mode'], 'primary')
        self.assertEqual(profile['steps'], 4)
        self.assertEqual(profile['permissions'], [DENY_ALL, *(
            {'action': 'subagent', 'resource': lane, 'effect': 'allow'} for lane in LANES)])

    def test_lanes_have_independent_deny_all_and_no_recursive_tools(self):
        for name in LANES:
            profile = self.agents[name]
            self.assertEqual(profile['mode'], 'subagent')
            self.assertEqual(profile['steps'], 1)
            self.assertEqual(profile['permissions'], [DENY_ALL])


if __name__ == '__main__':
    unittest.main()
