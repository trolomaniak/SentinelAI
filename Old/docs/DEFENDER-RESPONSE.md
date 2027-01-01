# Defender detection timeline and response case

In Desktop open **Devices**, select a computer, and find **Microsoft Defender — threat history**. Open a detection to see its retained events in chronological order. Core groups 1116, 1117, 1118 and 1119 by the Defender detection GUID within that computer's enrollment. A record with an absent or zero GUID remains in the event history as an individual observation.

The timeline shows the original event time and Core receipt time. A reported action or action failure describes what Defender reported at that time. The latest endpoint status and separate verification are needed to assess remediation. The source status and retention explanation remain available with the history. See [Defender history and fields](SECURITY-EVENTS.md#microsoft-defender-detection-history).

The related alerts use the current evidence in `SA-EVT-DEF-001` and `SA-EVT-DEF-002`. A link appears when that evidence names this exact detection on this computer. Core keeps one tracked alert per device and rule. Newer evidence can move the current link to a later detection. The timeline continues to show retained events for the earlier detection.

An administrator can create one local case for a detection with retained evidence. The case records the detection link, its own stable ID and the creation time. Retrying returns the same case. Core stores the authenticated creator for the case record. Retention removes expired events while preserving cases. Cases and their links are included in database backups. Use the [Response cases workspace](RESPONSE-CASES.md) for ownership, deadlines, tasks, comments and related findings.

## Local API

Both routes require a loopback administrator session and return `Cache-Control: no-store`. The Agent listener denies them.

- `GET /api/admin/defender-response/{endpointId}/{detectionId}` accepts `offset` and `limit`. The default page size is 50 and the maximum is 100. Page totals, events, current alert links and case reference come from one read transaction. An existing case can remain visible by its detection ID after the events expire.
- `POST /api/admin/defender-response/{endpointId}/{detectionId}/case` creates or returns the case for that detection on an active endpoint. Send an empty request. Core has a 10,000-case creation limit and returns `422` when a new case exceeds it. A missing detection or retired endpoint returns `404`.
