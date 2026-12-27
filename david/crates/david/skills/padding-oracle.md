Padding oracle: the server decrypts CBC data without authenticating it and reveals whether the padding was valid.

Where: opaque hex, base64 or base64url values in cookies, parameters or tokens whose decoded length is a multiple of 8 or 16. Decode before counting.

A handful of requests decide it. Name the blocks C0 (the IV) to Cn, 16 bytes each, or 8 for older ciphers:
1. Valid: send the value unchanged.
2. Padding broken: change the last byte of the second-to-last block, so the last plaintext byte becomes wrong. Try two different changes, because 1 in 256 happens to be valid.
3. Padding intact, content broken: change a byte in C0 (for three or more blocks). Only the first plaintext block changes, so the padding stays valid.
4. Send 2 and 3 again to see that the answers are stable.

An oracle exists when 2 and 3 are answered differently in status, body or length, for example "bad padding" against "invalid session". If every changed value gets the same answer, the data is probably authenticated (encrypt-then-MAC or GCM): record a dead end. A difference only in time needs many samples: report it as unverified.

Recovering plaintext takes up to 256 requests a byte. It is not needed to show the oracle. Do it only for one or two bytes, only with run_command, and never forge a token that grants access.

Proof: cite the requests for 2 and quote the text that appears only for broken padding. Control: request 3, a changed value whose padding is still valid. In the description give the three answers side by side. Severity follows what the value protects: usually medium, high for session or access data.
