# Worked gateway authority checks (offline)

The [December 18 LiteLLM advisories](https://github.com/BerriAI/litellm/security/advisories)
highlight why authentication and consequential execution must be separate from
request text. These are FAAR controls exercised on a simulated venue, not a
reproduction of the reported vulnerabilities or a patch to LiteLLM.

| Scenario | Required outcome |
| --- | --- |
| Host cannot verify the approval signature | No approval is recorded and a subsequent proposal dispatches zero simulated actions. |
| The submitted proposal differs from the signed snapshot | The original approval cannot authorize the modified intent; zero dispatches. |
| Matching permission, attestation and signed approval | One simulated action finalizes; replay does not dispatch again. |

Run from the FAAR root:

```sh
PYTHONPATH=.:test python -m unittest -v test_gateway_boundary_worked test_consent_ingress test_attempt_approval
```

Observed 2026-12-23: 21 tests passed (3 worked tests and 18 existing approval
tests). The fixture uses ephemeral signing keys, temporary SQLite and a mock
venue. No real credentials, funds, provider requests or network calls are used.

Authentication is the host's responsibility. Failure telemetry must not carry
authority into the credentialed executor. The example relies on FAAR's existing
attestation, permit, exact approval and settlement boundaries; it does not
enforce HTTP gateway security, credential isolation for third-party proxies,
or protection against host compromise. FAAR remains pre-alpha and is not
approved for live funds.
