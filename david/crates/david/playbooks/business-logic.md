Business logic
- Use the feature as intended first and write down its rules: prices, limits, order of steps, who may do what.
- Then break one rule at a time: negative, zero, fraction and very large amounts; a price or total sent by the client; a step left out or done twice; a coupon after the total; a payment method that does not exist or is missing.
- Change a value after it was checked and before it is used.
- Use your own accounts and orders only, and do not complete real payments.
- Proof: the state read back afterwards, such as an order total that should not be possible. Control: the same steps with allowed values.
