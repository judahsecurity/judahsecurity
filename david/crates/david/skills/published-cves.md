---
name: published-cves
description: From an identified product and version to a published CVE that is shown to work on the target.
needs_sandbox: false
---
A published CVE applies to a target only if the vulnerable version runs there,
the vulnerable part is switched on, and you can reach it. A version number
settles none of these for certain.

## Steps
1. **Identify the product.** Read headers, the generator tag, script names and
   addresses, error pages and version files. Record product and version as a
   fact, with the request that shows it. Note when a proxy or CDN may be what
   answers.
2. **Name candidates.** Use CVE numbers that you know for that product or that
   `scan_known_issues` matched. `lookup_cve` takes one number and gives the
   affected versions, the kind of flaw, and whether it is exploited in the wild.
   Check every number there before relying on it: memory mixes them up.
3. **Drop what cannot apply.** Outside the affected versions, needs a module or
   setting that is not there, needs an account you do not have. Start with what
   is exploited in the wild and needs no login.
4. **Trigger it harmlessly.** Use the smallest request that shows the flaw:
   read a public, harmless file, do a calculation, cause a callback. Never use
   an exploit that writes files, opens a shell, crashes the service or leaves
   something behind.

## Proof
Record a finding only with a response from this target that shows the effect,
and a control: the same request without the part that triggers it. Name the CVE
number in the title and give the class of the flaw itself, such as `lfi`.

"The version is affected" is no finding. If it fits and you could not trigger
it, record a fact that says what you saw and what stopped you. If a request
that triggers the flaw on affected versions is answered normally, record a dead
end for that endpoint.
