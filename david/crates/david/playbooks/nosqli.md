NoSQL injection
- Suits JSON APIs and Node back ends. Replace a string value by an object: {"$ne": null}, {"$gt": ""}, {"$regex": "^a"}. In a form or query, write name[$ne]=x.
- In a login body, change only the password field and keep a user name you registered yourself, so that no stranger's account is opened.
- Compare {"$regex": ".*"} with {"$regex": "^no-such-value$"}: different answers mean the operator is run.
- An error that names a cast or an operator shows that objects reach the database.
- Proof: the answer to the true operator, quoted. Control: the same request with the false one.
