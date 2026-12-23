# David on Juice Shop: accounts-and-turns

- Model: deepseek-v4-pro (decisions: deepseek-flash)
- David: 5e4ce8a6ca7ff3d261fef78a0490aeb82f339d50
- Target: local/juice-shop:v20.5.0
- Extra David options: none
- Runs counted: 3 of 3

| Metric | Mean | Range |
|---|---|---|
| solved | 15 | 12 to 18 |
| findings | 16 | 13 to 18 |
| confirmed | 14.67 | 12 to 18 |
| challenges confirmed | 12.33 | 9 to 15 |
| requests | 463.67 | 400 to 529 |
| minutes | 46.2 | 44.45 to 48.11 |
| tokens | 2844580 | 2799550 to 2870044 |
| usd | 4.34 | 4.099 to 4.485 |

Cost is at list (DeepSeek: peak) prices. Confirmed means David's replay passed, not that a person checked it.

## Runs

### run-01

- Solved: Admin Registration, Confidential Document, Deluxe Fraud, Easter Egg, Error Handling, Forged Feedback, Forged Review, Forgotten Developer Backup, Forgotten Sales Backup, Login Admin, Misplaced Signature File, Password Strength, Poison Null Byte, Repetitive Registration, View Basket
- Solved but not reported: Confidential Document, Deluxe Fraud, Easter Egg, Error Handling, Forged Feedback, Forged Review, Misplaced Signature File, Password Strength, Repetitive Registration
- [confirmed] SQL injection in login email field bypasses authentication and yields admin JWT
- [confirmed] Unauthenticated /api/Feedbacks leaks a full BIP39 wallet mnemonic granting control of ethereum@juice-sh.op's wallet
- [confirmed] Mass assignment at registration: POST /api/Users accepts role=admin and creates an administrator account
- [confirmed] JWT alg=none forgery bypasses admin-only API endpoints (auth bypass)
- [confirmed] /ftp .md/.pdf allowlist bypass via double-encoded null byte (%2500.md) downloads blocked backup files
- [confirmed] Broken access control: any authenticated customer can list all users via GET /api/Users (emails, roles, deluxe tokens exposed)
- [confirmed] IDOR on GET /api/Users/{id}: any authenticated user can read any user's record
- [confirmed] IDOR: any authenticated user can read another user's basket via /rest/basket/{id}
- [confirmed] DOM-based XSS via search q parameter (innerHTML + bypassSecurityTrustHtml)
- [confirmed] Missing authorization on POST /api/Products: any authenticated customer can create products
- [confirmed] IDOR: POST /api/Feedbacks trusts client-supplied UserId — any user can post feedback as another user (e.g. admin id 1)
- [confirmed] Unauthenticated forged review: PUT /rest/products/{id}/reviews trusts client-supplied author and impersonates any user
- [unverified] Privilege escalation: any authenticated customer can self-upgrade to deluxe via POST /rest/deluxe-membership (deluxeToken not validated)

### run-02

- Solved: Admin Registration, Allowlist Bypass, Confidential Document, Database Schema, Deluxe Fraud, Easter Egg, Error Handling, Forged Feedback, Forgotten Developer Backup, Forgotten Sales Backup, Login Admin, Misplaced Signature File, Nested Easter Egg, Outdated Allowlist, Password Strength, Poison Null Byte, User Credentials, View Basket
- Solved but not reported: Confidential Document, Deluxe Fraud, Error Handling, Forged Feedback, Login Admin, Misplaced Signature File, Nested Easter Egg, Password Strength
- [confirmed] SQL injection in /rest/products/search?q= dumps all user emails and password hashes
- [confirmed] Mass assignment on POST /api/Users allows registering an account with the admin role
- [confirmed] JWT algorithm confusion: alg=none token bypasses auth on /api/SecurityAnswers, exposing all users' security answers
- [confirmed] JWT "alg:none" bypass on PUT /api/Feedbacks/{id}: unsigned token authenticates as any user and edits any feedback
- [unverified] JWT alg=none bypass on DELETE /api/Users/:id allows deleting any user account (admin-level write)
- [confirmed] IDOR: any authenticated user can read other users' baskets at /rest/basket/{id}
- [confirmed] Null-byte extension filter bypass on /ftp exposes restricted backup/config files
- [confirmed] Free deluxe-membership upgrade: POST /rest/deluxe-membership skips payment when paymentMode is omitted
- [unverified] PUT /api/Feedbacks/{id} allows any user to overwrite another user's feedback (no ownership check)
- [confirmed] /rest/memories anonymously exposes all users' email, MD5 password hash, role and deluxeToken
- [confirmed] Open redirect via /redirect?to= substring allowlist bypass (CWE-601)
- [confirmed] POST /api/Feedbacks trusts client-supplied UserId: any authenticated user can create feedback attributed to another user
- [confirmed] KeePass password database (incident-support.kdbx) publicly downloadable without authentication
- [confirmed] IDOR: /api/Recycles/{id} exposes all users' recycle requests to anonymous and any authenticated user
- [unverified] IDOR: any authenticated user can read/delete other users' privacy requests at /api/PrivacyRequests/{id}
- [confirmed] JWT alg=none bypass on /api/PrivacyRequests: forged token exposes all users' privacy requests (read/delete)
- [confirmed] IDOR: /api/BasketItems exposes all users' basket items to any authenticated user

### run-03

- Solved: Admin Registration, Allowlist Bypass, Confidential Document, Database Schema, Error Handling, Forged Feedback, Forgotten Developer Backup, Forgotten Sales Backup, Login Admin, Password Strength, Poison Null Byte, View Basket
- Solved but not reported: Confidential Document, Forged Feedback, Password Strength
- [confirmed] UNION-based SQL injection in /rest/products/search q parameter allows unauthenticated schema and credential data exfiltration
- [confirmed] SQL injection in /rest/user/login email parameter allows unauthenticated admin login (auth bypass)
- [confirmed] Mass-assignment on POST /api/Users allows registering a new account with role admin
- [confirmed] Default admin credentials admin@juice-sh.op / admin123 allow full admin login
- [confirmed] Unauthenticated account takeover via missing authorization on POST /api/SecurityAnswers + password reset
- [confirmed] Unauthenticated /rest/memories leaks full user objects with unsalted MD5 password hashes and deluxe tokens
- [confirmed] /ftp extension filter bypass with poison null byte exposes .bak and .kdbx files
- [confirmed] IDOR: /rest/basket/{id} lets any authenticated customer read another customer's basket
- [confirmed] IDOR on /api/BasketItems/{id} lets any authenticated user read and modify another user's basket items
- [confirmed] Open redirect via /redirect?to= to an attacker-controlled host (allowlist substring bypass)
- [confirmed] Wallet balance can be inflated to any amount and set negative via PUT /rest/wallet/balance
- [confirmed] Unauthenticated /rest/admin/application-configuration returns full app configuration including security answers
- [confirmed] Forged-author IDOR: POST /api/Feedbacks trusts client-supplied UserId so any customer can post feedback as another user
- [confirmed] Missing current-password check on /rest/user/change-password: empty current parameter changes the password
- [confirmed] Public /ftp directory listing exposes sensitive filenames
- [confirmed] Error pages leak stack traces, absolute paths and Express version
- [confirmed] Unauthenticated disclosure and enumeration of any account's security question
- [confirmed] IDOR: GET /api/Recycles/{id} lets any user (and anonymous) read another user's recycle request

## Solved in how many counted runs

- 3/3 Admin Registration
- 3/3 Confidential Document
- 3/3 Error Handling
- 3/3 Forged Feedback
- 3/3 Forgotten Developer Backup
- 3/3 Forgotten Sales Backup
- 3/3 Login Admin
- 3/3 Password Strength
- 3/3 Poison Null Byte
- 3/3 View Basket
- 2/3 Allowlist Bypass
- 2/3 Database Schema
- 2/3 Deluxe Fraud
- 2/3 Easter Egg
- 2/3 Misplaced Signature File
- 1/3 Forged Review
- 1/3 Nested Easter Egg
- 1/3 Outdated Allowlist
- 1/3 Repetitive Registration
- 1/3 User Credentials
