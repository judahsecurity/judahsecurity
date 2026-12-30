Server-side request forgery
- Look for parameters that hold an address or a host: webhooks, imports, previews, image or PDF rendering, avatars by URL, XML, and file names a server resolves.
- Put {{callback_url}} there first. A callback shows that the server fetches it, and its headers show with what.
- Then find out what it can reach: loopback, internal names, other schemes. Where an address is filtered, try a redirect, other notations of the same address, and a user name in front of the host.
- A proxy may route by Host: test_hosts with names such as localhost and the inner ones that answers mention.
- Fetching addresses may be the feature. The finding is what an attacker reaches with it that they could not reach before.
- Proof: the callback or the internal answer. Control: the same address where it is not fetched. Do not read cloud credentials; the metadata index page is enough.
