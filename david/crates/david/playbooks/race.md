Race conditions
- Look for things that are checked and then used: coupons, gift cards, balances, votes, invitations, stock, single-use links, limits on free accounts.
- Do it once normally and write down what a correct server allows. Then race_requests with 10 copies on a fresh object of your own, and read the result back.
- Two successes where one is allowed is the finding; several 200 answers that change nothing are not.
- Try it a second time on another fresh object. Say in the finding what the state was before and after.
- It cannot be repeated from the record, so it stays unverified: give both request sets and the state you read.
