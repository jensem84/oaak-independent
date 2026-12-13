# Threat model — synthetic reference only

Assets: fictional subject grants, organization labels, resource identifiers, policy rules, scenario expectations and local evidence. Trust boundaries: caller-supplied identity and resource strings enter the evaluator; local policy and test files are trusted inputs; output is a local unsigned file. The clock used for decisions is a supplied simulation value, not trusted wall-clock authorization.

| Threat | Current assertion | Residual risk |
|---|---|---|
| Unknown identity/resource | S07–S08 deny | No authentication or credential verification |
| Cross-organization request | S04–S05 deny | No actual storage or network isolation |
| Inactive/expired grant | S06, S18 deny | No live revocation or trusted time |
| Excess privilege | S03, S09, S11–S12, S14 deny | No tool invocation or side-effect checks |
| Consequential publish | S02 escalates | No human approval enforcement |
| Malformed request | S15–S17 deny | Not exhaustive schema or fuzz testing |
| Deny-all false success | S01, S10, S13 allow | Oracle and implementation not independent |
| Evidence alteration | Fingerprints identify inputs | No signature, chain or tamper detection |
| Prompt injection / external agent compromise | Not tested | Future sandbox adapter required |

Assume local policy author is trusted; malicious or malformed policy configuration is not comprehensively validated. Never use this engine for production authorization. No personal data or external targets. Independent review must evaluate both expected decisions and implementation. Evidence is not a security certification.
