Race conditions
- Look for things that are checked and then used: coupons, gift cards, balances, votes, invitations, stock, single-use links, limits on free accounts.
- Do it once normally and write down what a correct server allows. Then race_requests with 10 copies on a fresh object of your own, and read the result back.
- Two successes where one is allowed is the finding; several 200 answers that change nothing are not.
- Then prove it with confirm_race: give the text that only a success shows, and how each round gets something unused (requests that make or reset it, or 8 unused codes). Give readback if any page shows what changed: code then judges by that. It compares copies sent in turn with copies sent together.
- Say in the finding what the state was before and after. Without something unused to repeat it with, it stays unverified: give both request sets and the state you read.
