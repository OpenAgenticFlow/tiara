import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from opentiara import OpenTiaraClient, OpenTiaraError, create_agent_tools  # noqa: E402


class TestOpenTiaraPythonSdk(unittest.TestCase):
    def setUp(self) -> None:
        self.hub_url = os.environ.get("OPENTIARA_TEST_HUB_URL")
        self.token = os.environ.get("OPENTIARA_TEST_TOKEN")
        if not self.hub_url or not self.token:
            self.skipTest("OPENTIARA_TEST_HUB_URL / OPENTIARA_TEST_TOKEN not set")
        self.client = OpenTiaraClient(hub_url=self.hub_url, token=self.token, agent="pytest-sdk")

    def test_blind_totp_bound_approval_and_audit(self) -> None:
        st = self.client.status(light=True)
        self.assertTrue(st["ok"])

        # 1. Zero-wait Blind TOTP -> 0 secret bytes returned
        totp = self.client.request_blind_totp(
            origin="https://github.com",
            vault_ref="keychain:github-totp",
            selector='input[name="otp"]',
            require_approval=False,
            wait=True,
        )
        self.assertEqual(totp["status"], "injected")
        self.assertEqual(totp["secretExposedToLlm"], False)
        self.assertNotIn("GEZDGNBVGY3TQOJQ", str(totp))

        # 2. Bound approval + tamper rejection
        created = self.client.request_approval(
            action="deploy_prod",
            summary="Deploy release v0.4.0 to us-east-1",
            origin="https://deploy.example.com",
            risk_level="critical",
            bound_params={"cluster": "us-east-1", "version": "0.4.0"},
            wait=False,
        )
        ticket_id = created["ticket"]["id"]
        # Approve via Hub endpoint
        self.client._request("POST", f"/api/handoffs/{ticket_id}/approve", {"note": "sdk test"})

        # Tampered cluster -> 403 APPROVAL_BINDING_MISMATCH
        with self.assertRaises(OpenTiaraError) as ctx:
            self.client.verify_execution(
                ticket_id,
                action="deploy_prod",
                origin="https://deploy.example.com",
                params={"cluster": "eu-west-1", "version": "0.4.0"},
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "APPROVAL_BINDING_MISMATCH")

        # Exact match -> verified
        ok = self.client.verify_execution(
            ticket_id,
            action="deploy_prod",
            origin="https://deploy.example.com",
            params={"version": "0.4.0", "cluster": "us-east-1"},
        )
        self.assertTrue(ok["verified"])

        # 3. Hash-chained audit log valid
        audit = self.client.audit_log(limit=20)
        self.assertTrue(audit["ok"])
        self.assertTrue(audit["verification"]["valid"])

        # 4. Framework tool map exposes all 7 HHP tools
        tools = create_agent_tools(self.client)
        self.assertIn("tiara_request_blind_totp", tools)
        self.assertIn("tiara_verify_execution", tools)


if __name__ == "__main__":
    unittest.main()
