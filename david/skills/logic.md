---
name: logic
description: Business logic flaws: prices and quantities, workflow steps, limits, and race conditions in state-changing operations.
classes: race, business-logic
tools: http_request, race_requests, race_probe, compare_identities, browse
---
Understand the workflow first: `browse` it end to end as a normal user and record each step's request as a fact. Then break its assumptions. Most of this needs writes allowed; use objects you create for the test.

1. Values the client should not control: price, discount, quantity (negative, zero, fractional, huge), currency, totals, shipping. Change one in the request and read the resulting order or balance back.
2. Steps: skip one (call the confirm step without paying), repeat one (apply a coupon twice), reorder them, or replay an old request after the state changed.
3. Limits: one-time codes, coupons, gift cards, votes, invitations, free trials, transfers that should not exceed a balance. Prefer `race_probe`: put `{{canary}}` where the request leaves a mark (a note, a reference), give a readback that lists the results, and let code count how many copies took effect against `allowed`; cite the readback and quote the landed canaries. `race_requests` (10 to 20 copies) when there is no readback; `mode: single_packet` over HTTP/2 for the tightest window.
4. Between accounts: actions that should affect only your own data (`compare_identities` to see another account's state changed).

Explain the business impact in the finding (money, stock, access gained). Clean up what you created when the app lets you.
