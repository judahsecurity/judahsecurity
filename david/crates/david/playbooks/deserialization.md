Unsafe deserialization
- Recognise it in cookies, hidden fields and bodies: rO0 or aced (Java), O: and a: (PHP), gAS (Python pickle), AAEAAAD (.NET), and signed state without a check.
- Change one harmless value inside the object and keep its lengths right: if it takes effect, the object is trusted.
- For Java, an object that only makes a DNS lookup shows it without running anything: use {{callback_host}}.
- Do not send objects that run commands.
- Proof: the callback, or the changed value in the answer. Control: the same object unchanged.
