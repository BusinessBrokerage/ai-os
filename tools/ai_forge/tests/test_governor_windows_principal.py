import ctypes
import os
import unittest
from unittest.mock import Mock, patch

from tools.ai_forge.governor_jobs import ProcessIdentity, windows_identity
from tools.ai_forge.governor_windows_principal import (
    _PrincipalApi, _current_token_groups, _handle_principal, observe_service_peer, observe_service_sid, observe_fixture_service, _scm_fixture_observation, _FixtureScmApi, _ServiceConfig,
)


SERVICE = "S-1-5-80-111-222-333-444-555"


class ServicePrincipalObservationTests(unittest.TestCase):
    def test_invalid_or_shared_sid_never_queries_token(self):
        for value in (None, "", "S-1-5-19", "S-1-5-80-0",
                      "S-1-5-80-01-2-3-4-5", "S-1-5-80-4294967296-2-3-4-5"):
            with self.subTest(value=value), patch(
                    "tools.ai_forge.governor_windows_principal._current_token_groups") as capture:
                result = observe_service_sid(value)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertFalse(result["authorizes_dispatch"])
                self.assertFalse(result["trusted_principal"])
                capture.assert_not_called()

    def test_only_enabled_non_deny_only_exact_group_is_observed(self):
        for groups, status in (
            (None, "UNKNOWN"),
            ((), "NOT_OBSERVED"),
            (((SERVICE, 0),), "NOT_OBSERVED"),
            (((SERVICE, 0x14),), "NOT_OBSERVED"),
            (((SERVICE, 0x4),), "OBSERVED_UNVERIFIED"),
            (((SERVICE, 0x4), (SERVICE, 0x4)), "UNKNOWN"),
        ):
            with self.subTest(groups=groups), patch(
                    "tools.ai_forge.governor_windows_principal._current_token_groups", return_value=groups):
                result = observe_service_sid(SERVICE)
                self.assertEqual(result["status"], status)
                self.assertFalse(result["authorizes_dispatch"])
                self.assertFalse(result["trusted_principal"])

    @unittest.skipUnless(os.name == "nt", "Windows token API required")
    def test_live_process_token_is_read_without_admission(self):
        groups = _current_token_groups()
        self.assertIsNotNone(groups)
        self.assertIsInstance(groups, tuple)
        result = observe_service_sid(SERVICE)
        self.assertIn(result["status"], ("NOT_OBSERVED", "OBSERVED_UNVERIFIED"))
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["trusted_principal"])

class ServicePeerUserTests(unittest.TestCase):
    expected = ProcessIdentity("windows", 42, "windows-filetime-v1", "123")

    def assert_non_authority(self, result, status):
        self.assertEqual(result["status"], status)
        self.assertFalse(result["trusted_principal"])
        self.assertFalse(result["dedicated_service_verified"])
        self.assertFalse(result["authorizes_dispatch"])

    def test_bad_pins_and_shared_service_sid_never_query(self):
        for handle, sid, expected, side in (
                (0, SERVICE, self.expected, False),
                (True, SERVICE, self.expected, False),
                (7, "S-1-5-80-0-0-0-0-0", self.expected, False),
                (7, "S-1-5-19", self.expected, False),
                (7, SERVICE, ProcessIdentity("windows",42,"windows-filetime-v1","0123"), False),
                (7, SERVICE, ProcessIdentity("linux",42,"boot","123"), False),
                (7, SERVICE, self.expected, 1)):
            with self.subTest(handle=handle,sid=sid,expected=expected,side=side), patch(
                    "tools.ai_forge.governor_windows_principal._pipe_user_sid") as capture:
                self.assert_non_authority(observe_service_peer(handle,sid,expected,server_end=side),"UNKNOWN")
                capture.assert_not_called()

    def test_group_only_sid_never_substitutes_for_token_user(self):
        with patch("tools.ai_forge.governor_windows_principal._current_token_groups",return_value=((SERVICE,4),)) as groups:
            for actual, status in ((None,"UNKNOWN"),("S-1-5-21-1-2-3-4","NOT_OBSERVED"),
                                   (SERVICE,"OBSERVED_UNVERIFIED")):
                with patch("tools.ai_forge.governor_windows_principal._pipe_user_sid",return_value=actual):
                    self.assert_non_authority(observe_service_peer(7,SERVICE,self.expected),status)
            groups.assert_not_called()

    @unittest.skipUnless(os.name=="nt","Windows fixture handle API")
    def test_peer_pid_and_same_handle_creation_sid_rechecked(self):
        api=Mock()
        api.pipe_pid.side_effect=[42,42]
        api.open_process.return_value=99
        api.identity.return_value=self.expected
        api.token_user.return_value=SERVICE
        with patch("tools.ai_forge.governor_windows_principal._PrincipalApi",return_value=api):
            result=observe_service_peer(7,SERVICE,self.expected,server_end=True)
        self.assert_non_authority(result,"OBSERVED_UNVERIFIED")
        self.assertEqual([x.args for x in api.pipe_pid.call_args_list],[(7,True),(7,True)])
        api.open_process.assert_called_once_with(42)
        self.assertEqual([x.args for x in api.identity.call_args_list],[(99,)]*4)
        self.assertEqual([x.args for x in api.token_user.call_args_list],[(99,)]*2)
        api.CloseHandle.assert_called_once_with(99)

    @unittest.skipUnless(os.name=="nt","Windows fixture handle API")
    def test_peer_changes_or_unavailable_sid_fail_closed_and_close_handle(self):
        reused=ProcessIdentity("windows",42,"windows-filetime-v1","124")
        for pids, identities, sids in (
                ([42,43],[self.expected]*4,[SERVICE]*2),
                ([42,42],[reused],[SERVICE]*2),
                ([42,42],[self.expected,reused],[SERVICE]*2),
                ([42,42],[self.expected]*4,[SERVICE,"S-1-5-21-1-2-3-4"]),
                ([42,42],[self.expected]*4,[PermissionError("unavailable")])):
            api=Mock()
            api.pipe_pid.side_effect=pids
            api.open_process.return_value=99
            api.identity.side_effect=identities
            api.token_user.side_effect=sids
            with patch("tools.ai_forge.governor_windows_principal._PrincipalApi",return_value=api):
                self.assert_non_authority(observe_service_peer(7,SERVICE,self.expected),"UNKNOWN")
            api.CloseHandle.assert_called_once_with(99)

    @unittest.skipUnless(os.name=="nt","Windows native APIs required")
    def test_current_process_handle_token_user_and_creation_read_only(self):
        # No service, pipe, privilege change, or other process is created.
        expected=windows_identity(os.getpid())
        self.assertIsNotNone(expected)
        api=_PrincipalApi()
        handle=api.open_process(expected.pid)
        try:
            sid=_handle_principal(api,handle,expected)
            self.assertIsInstance(sid,str)
            self.assertTrue(sid.startswith("S-1-"))
        finally:
            api.CloseHandle(handle)

class ScmFixtureObservationTests(unittest.TestCase):
    name = "AIOSGovernorFixture-" + "a" * 32
    pin = ProcessIdentity("windows", 42, "windows-filetime-v1", "123")

    def api(self):
        api = Mock()
        api.open_manager.return_value = 10
        api.open_service.return_value = 20
        api.status.return_value = (0x10, 4, 42, 0)
        api.config.return_value = (0x10, 3, "NT SERVICE\\" + self.name)
        api.open_process.return_value = 30
        api.identity.return_value = self.pin
        api.token_user.return_value = SERVICE
        return api

    def test_exact_pins_bind_same_running_process_without_authority(self):
        api = self.api()
        with patch("tools.ai_forge.governor_windows_principal._FixtureScmApi", return_value=api):
            result = observe_fixture_service(self.name, SERVICE, self.pin)
        self.assertEqual(result["status"], "OBSERVED_UNVERIFIED")
        self.assertEqual(result["decision"], "HOLD")
        for field in ("trusted_principal", "dedicated_service_verified", "authorizes_dispatch"):
            self.assertFalse(result[field])
        self.assertEqual(api.config.call_count, 2)
        self.assertEqual(api.status.call_count, 2)
        api.open_process.assert_called_once_with(42)
        api.CloseHandle.assert_called_once_with(30)
        self.assertEqual([x.args for x in api.CloseServiceHandle.call_args_list], [(20,), (10,)])

    def test_unrelated_or_invalid_fixture_name_does_not_query(self):
        with patch("tools.ai_forge.governor_windows_principal._FixtureScmApi") as api:
            for name in ("Spooler", "AIOSGovernorFixture-" + "A" * 32, "", None):
                self.assertEqual(observe_fixture_service(name, SERVICE, self.pin)["status"], "UNKNOWN")
            api.assert_not_called()

    def test_wrong_config_missing_service_and_pid_mismatch_never_open_process(self):
        for field, value in (("status", (0x20, 4, 42, 0)), ("status", (0x10, 2, 42, 0)),
                             ("status", (0x10, 4, 43, 0)), ("status", (0x10, 4, 42, 1)),
                             ("config", (0x10, 3, "LocalSystem")),
                             ("config", (0x10, 2, "NT SERVICE\\" + self.name)),
                             ("open_service", None)):
            api = self.api()
            getattr(api, field).return_value = value
            self.assertEqual(_scm_fixture_observation(api, self.name, SERVICE, self.pin), "NOT_OBSERVED")
            api.open_process.assert_not_called()
            self.assertEqual(api.CloseServiceHandle.call_args_list[-1].args, (10,))

    def test_changed_service_and_reused_process_fail_closed(self):
        for field, values in (("status", [(0x10, 4, 42, 0), (0x10, 4, 43, 0)]),
                              ("config", [(0x10, 3, "NT SERVICE\\" + self.name), (0x10, 3, "LocalSystem")]),
                              ("identity", [ProcessIdentity("windows",42,"windows-filetime-v1","124")])):
            api = self.api()
            getattr(api, field).side_effect = values
            with patch("tools.ai_forge.governor_windows_principal._FixtureScmApi", return_value=api):
                result = observe_fixture_service(self.name, SERVICE, self.pin)
            self.assertEqual(result["status"], "UNKNOWN")
            api.CloseHandle.assert_called_once_with(30)
            self.assertEqual([x.args for x in api.CloseServiceHandle.call_args_list], [(20,), (10,)])

    @unittest.skipUnless(os.name == "nt", "Windows ctypes configuration API")
    def test_config_parser_bounds_account_pointer_and_requires_terminator(self):
        account = "NT SERVICE\\" + self.name
        for mode in ("valid", "null", "header", "outside", "unterminated"):
            api = _FixtureScmApi.__new__(_FixtureScmApi)
            valid_text = ctypes.create_unicode_buffer(account)
            offset = ctypes.sizeof(_ServiceConfig)
            size = offset + ctypes.sizeof(valid_text)
            def query(handle, data, capacity, needed):
                needed._obj.value = size
                if data is None:
                    ctypes.set_last_error(122)
                    return False
                item = _ServiceConfig.from_buffer(data)
                base = ctypes.addressof(data)
                item.service_type, item.start_type = 0x10, 3
                item.account = {"valid":base+offset, "null":None, "header":base,
                                "outside":base+size, "unterminated":base+offset}[mode]
                ctypes.memmove(base+offset, valid_text, ctypes.sizeof(valid_text))
                if mode == "unterminated":
                    ctypes.c_wchar.from_address(base+size-ctypes.sizeof(ctypes.c_wchar)).value = "x"
                return True
            api.QueryServiceConfigW = query
            if mode == "valid":
                self.assertEqual(api.config(20), (0x10, 3, account))
            else:
                with self.assertRaises(PermissionError):
                    api.config(20)

    @unittest.skipUnless(os.name == "nt", "Windows SCM query required")
    def test_native_query_of_absent_fixture_is_non_authorizing(self):
        import uuid
        # Generate a fresh name, query only; never register a fixture.
        result = observe_fixture_service("AIOSGovernorFixture-" + uuid.uuid4().hex, SERVICE,
                                         windows_identity(os.getpid()))
        self.assertEqual(result["status"], "NOT_OBSERVED")
        self.assertFalse(result["authorizes_dispatch"])


if __name__ == "__main__":
    unittest.main()
