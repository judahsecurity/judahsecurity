---
name: business-logic
description: Flaws in how a feature is meant to work: races, price and quantity tampering, step-skipping.
needs_sandbox: false
---
Logic flaws break the rules of a feature while every request looks valid. No
scanner finds them; reading how the feature is supposed to work does.

## Patterns
- **Race conditions:** where the server checks, then acts — redeeming a
  single-use code, spending a balance, applying a limit, voting once. Use
  `race_requests` to send identical copies at the same instant; sequential
  requests cannot show a race. Compare the outcomes against what one correct
  run allows (one coupon applied, not five).
- **Value tampering:** change a price, a quantity, a currency, a discount, a
  recipient, a tenant id in a request the client normally fixes. Negative and
  very large numbers included.
- **Step skipping:** reach a later step of a flow (payment, confirmation,
  approval) without the earlier one, or replay a completed step.
- **Quantity and limits:** does a per-account limit hold across accounts you
  own, across sessions, across the race above?

## Care and proof
Use your own accounts, objects and markers; put back anything shared that you
changed as soon as you have evidence. A result that can happen only once (a
won race, a spent coupon) cannot be re-sent to confirm — record it anyway, cite
the copies or steps, and explain what a correct server would have done.
