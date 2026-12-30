Login, session and password reset
- Compare wrong user, wrong password and right login: text, status and time. Do not guess passwords in bulk.
- Password reset: is the token bound to the account, used once, and long enough? Does the link's host come from the Host header? Test with your own two accounts only.
- Host header: raw_request for a reset of your own account, with a Host such as x.david.invalid. The finding is the made-up host in the link of the mail or page.
- Change the user name, id or e-mail between the steps of a login, reset or second factor. Try leaving the code, or the current password, out.
- After logout and after a password change, send the old session again.
- Proof: what only a logged-in user sees, got without valid credentials. Control: the same request with a plainly invalid token, which is refused.
