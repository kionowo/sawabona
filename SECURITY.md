# Reporting a vulnerability

Email **support@sawabona.dev**. Please do not open a public issue for a
vulnerability: the first people to read it would be the ones best placed to use
it.

Tell us what you did, what happened, and what you expected. A request and its
response, or a short script, is worth more than a description. If you need to
show it against something, run the engine yourself — `docs/GETTING-STARTED.md`
brings one up with a disposable database in a few minutes. **Do not test
against `api.sawabona.dev` or `license.sawabona.dev`**: those carry other
people's licences, and we cannot tell your probe from an attack.

We will acknowledge your report, tell you whether we can reproduce it, and say
what we intend to do. If we disagree that it is a vulnerability we will say why
rather than go quiet. We have no bounty programme and will not pretend
otherwise; we will credit you in the release notes if you want to be named.

## What this covers

The engine in this repository, and the nine client SDKs under
`github.com/kionowo/sawabona-sdk-*`. There is no release yet, so fixes land on
`main`. From the first release on, the latest release is the only version that
gets fixes — there is no maintained older branch, and a fix lands in a new
release rather than a patch to an old one.

## What is in scope, and what is already known

In scope: anything that lets a caller read or change a licence that is not
theirs, mint or extend a licence without paying, forge a signed entitlement or
an offline token, get past the per-tenant or per-product confinement on an API
key, or reach the private network from the webhook deliverer.

Not a vulnerability, because it is how the system is built and documented:

- **The algorithms are public.** The geometric proof, the entitlement signing
  and the key format are all specified in `docs/security/`. Security rests on
  the keys, not on the mechanism being secret — if the mechanism being readable
  is itself the finding, the finding is the design
  (`docs/security/OPEN-SOURCE-SECURITY.md`).
- **A signed entitlement stays valid until it expires.** Verifying one proves
  it was issued, not that it is still current; revocation reaches a client at
  its next online validation. The window is the TTL, and it is deliberate so
  that an offline client can work at all.
- **A client can be patched to ignore its own licence check.** Software running
  on someone else's machine cannot be made to refuse its owner. Licensing
  raises the cost of copying; it does not make it impossible.
- **The engine is source-available, not open source.** Reading it is allowed.
  The licence (`LICENSE`, BUSL-1.1) governs what you may do with it, and a
  licence question is not a security report — use the same address and say so.

## Keys and secrets

If you believe one of our keys or secrets has leaked — a signing key, a
provider credential, an API key in a log — say so in the first line of the
email. That is the one case where we would rather be woken up.
