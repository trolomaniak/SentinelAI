# SentinelAI pilot demo

A ten-minute walkthrough for an IT contact and a small-business owner. Use an isolated installation with synthetic data. Label the computers, alerts, cases and report results as demo data at the beginning. [Polish version](PILOT-DEMO.pl.md)

## Prepare

- Prepare two demo endpoints named **Demo-Office** and **Demo-Accounts**, a response case with one finding, and observations in two non-overlapping UTC periods. Include a fresh observation and an example with a gap or unavailable source. Rehearse a comparison with missing evidence as well.
- Prepare a management and a technical report for the same two periods. For a short session, keep the saved HTML files handy. Use an example with one remediation confirmed by a fresh observation and one still waiting for evidence. [Pilot outcomes reports](../REPORTING.md#pilot-outcomes)
- Sign in to Desktop as a named demo administrator. Keep ticket integration disabled during the walkthrough. To discuss delivery, show a recorded result from the synthetic receiver used in tests. Keep enrollment codes, keys and credentials off the shared screen. [Operator access](../OPERATOR-ACCESS.md)

## Walk through the pilot

| Time | Show |
| --- | --- |
| 0–2 min | Open **Overview** and **Fleet**. Show a device group and the last contact of each Agent. Explain how an IT contact decides what to investigate first. |
| 2–4 min | Open one endpoint and its **Windows controls**. Read the recorded value alongside the collection time and source availability. Show a pending restart and its underlying observation in **Updates and restarts**. Explain that administrator membership changes compare two observations. |
| 4–6 min | Open a response case with an owner, deadline and linked evidence. Show its operator workflow status and the verification result after a fresh observation. Explain how Core establishes confirmation and how missing evidence appears. |
| 6–8 min | In **Actions and tickets**, select the device, review one of the two allowed checks and confirm. Show the local evaluation result and related audit entry. For ticket handoff, show the fields in preview or the synthetic test result. HTTP acceptance records receipt by the webhook. Confirm ticket creation in the destination system. |
| 8–10 min | Show both **Reports** variants and their selected UTC periods. In the management view, point out the shared computer count and confirmed remediations. In the technical view, point out measurement times and sources. Ask the prospect which single task they would want to verify in a pilot. |

Before closing, check whether the company can provide one subnet, a central computer and an IT contact. Agree pilot success criteria in a separate call. Installer handoff depends on the signed customer package and recorded Windows 10 and 11 acceptance. [Acceptance checklist](PILOT-TEST-CHECKLIST.md) · [First contact](PILOT-OUTREACH.en.md)
