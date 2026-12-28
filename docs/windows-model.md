# Windows trust boundary and transitions

The torrent, browser request, guest (including its clock, names, categories,
manifest and verdict) and all downloaded bytes are untrusted. Trust the local
account, installed verifier and policy, OS, system trust store and protected
staging area. A compromised account, kernel or hypervisor, a dishonest official
source and attacks after export are outside this model. A signature identifies
a signer. Neither a clean scan nor a successful run proves safety.

| Request | Conditions | Effect |
|---|---|---|
| Verify | Scanned or released, receive and validate | Evidence only. No hold, release or trial change |
| Documents | Hold elapsed or explicitly skipped, rescan, clean guest and host, Defender, exact identity | Publish marked documents only |
| Program | Same gates, every component supported, trusted signature and independent origin, fresh confirmation of this set | One manual marked export |
| Trial | Verified clean standalone EXE, confirmed identity, isolated fresh session | Record trial separately, discard session. Never release or change verdict |
| Any action | Missing evidence, unsupported software, changed bytes, detection or ambiguous state | Withhold the affected operation. No override or host execution |

A new copy repeats the checks. Only the provisional Windows signature
finding can be satisfied by native trust. Other blocking findings survive.
A missing Sandbox affects only trials.
