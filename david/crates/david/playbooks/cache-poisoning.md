Web cache problems
- See whether an answer is cached: Age, X-Cache, or the same Date twice. Always add a parameter of your own that nobody else uses, so that no visitor gets your answer.
- Poisoning: send a header the page reflects, such as X-Forwarded-Host, then ask again without it. If it is still there, the cache kept it.
- raw_request can send the Host or a header twice, or a Host with an odd port, where the cache and the application may read different ones.
- Deception: ask for a private page with /x.css added, as your account, then as anonymous with the same address.
- Proof: the second request, without the header or session, showing the first one's content. Control: the same with another unused parameter.
