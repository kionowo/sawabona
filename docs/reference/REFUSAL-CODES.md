# Refusal codes

A refusal the engine answers on purpose carries a `reason` beside its sentence:

```json
{"error": "bad_request", "message": "This licence expired on 3 March 2027. Renew it to continue.",
 "status": 400, "reason": "license_expired"}
```

`reason` is a stable machine code — lowercase, underscores, usable as a JSON
key, a metric label or a shell comparison. **It is never reworded once
published.** `message` is for a person to read and is free to change.

## One envelope: read `message`

Every refusal now carries the same fields, whichever part of the engine
answers it:

| field | what it holds |
|---|---|
| `message` | The sentence, for a person. **On every refusal.** |
| `status` | The HTTP status, as a number. **On every refusal.** |
| `reason` | The stable code above, when the refusal has one. |
| `error` | The generic code for the status. **On every refusal.** |

`error` is the generic code for the status on every refusal: `bad_request`,
`unauthorized`, `payment_required`, `forbidden`, `not_found`, `conflict`,
`unprocessable_entity`, `rate_limited`, `internal_error`, `not_implemented`,
`bad_gateway`, `service_unavailable`. Do not display it, and do not match on
its text: branch on `reason`, or on `status`; show `message`.

**History.** Until December 2026 the refusals a route wrote itself (checkout,
the billing portal, plan changes, cancellations, usage billing,
payment-provider setup, the webhook intake) answered
`{"error": <sentence>, "reason": …}`. They first gained `message` and `status`
with `error` still holding the sentence; once every client read `message`,
`error` became the code. A client that must also talk to an older engine
reads `message` and falls back to `error` when `message` is absent.

A few refusals carry a field beside the envelope, such as `resets_at` on
`quota_exhausted` or `event_id` on a webhook refusal.

## Why a status is not enough

Four of the five licence refusals answer **HTTP 400**. A client holding only the
status cannot tell them apart, and they call for four different actions:

| `reason` | status | what the holder does |
|---|---|---|
| `license_expired` | 400 | Renew. Nobody has done anything wrong. |
| `license_revoked` | 400 | Contact their supplier. |
| `license_suspended` | 400 | Held, not ended — their supplier can lift it. |
| `license_pending_activation` | 400 | Acknowledge the replacement key. **One call.** |
| `license_not_found` | 404 | Check for a typo, and that it is this environment's key. |

Without the code, "acknowledge your new key, which takes one call" and "your
licence is gone" are the same 400 with different English in it — and a client
that branches on English breaks the first time a sentence is reworded.

## The token no longer matches the key: `license_token_stale`

A licence token (what `POST /api/v1/licenses/validate` returns) names the key
it was minted for. Rotating the key makes every token minted before it stale,
and a token minted before the engine checked this names no key at all; both
answer **401** on the routes a licence token may act on — usage and the
device list — instead of working for up to a day on a key that was rotated
precisely to stop them.

| `reason` | status | what the client does |
|---|---|---|
| `license_token_stale` | 401 | Validate again with the current key and use the token that returns. |

On usage the key is checked twice: when the request arrives, and again under
the row lock that records the event. A rotation commits under that same lock,
so one that lands between the two is seen there, and the event is refused with
this code and not recorded.

`POST /api/v1/geometric-proof/challenge`, the first request of a validation,
answers the same five codes. It resolves the key before any proof is
exchanged, so an SDK whose licence is expired, revoked, suspended or awaiting
its replacement key is refused there and never reaches `/validate`; the code
is the same at both steps.

`POST /api/v1/licenses/{id}/offline-token` answers the same four 400 codes. An
offline token is a validation answered in advance, so a licence that
`/validate` would refuse gets no token either.

`POST /api/v1/licenses/{id}/rotate` answers the same four codes for a licence
that is not usable, at **409** — the status that route has always answered.
`POST /api/v1/licenses/{id}/reissue` answers them at 409 too, and
`product_deactivated` (below) at 409 when the source's product is switched
off.

## The product is switched off: `product_deactivated`

| `reason` | status | what the holder does |
|---|---|---|
| `product_deactivated` | 400 | Nothing they did caused it. Contact their supplier. |

The licence is fine; its **product** is switched off — an operator retired it,
or its publisher's billing did. `/validate`, the package entitlement, the
offline token and usage all refuse with it, whatever the licence's own status
says. The key lookup reports the same state as `is_active: false` with
`product_active: false`, so a gate reading `is_active` refuses too. The same
code answers in `GET /api/v1/usage-rights` below, for the same state.

## The allowance is used up: `quota_exhausted`

| `reason` | status | extra field | what the client does |
|---|---|---|---|
| `quota_exhausted` | 429 | `resets_at` (RFC 3339) | **Drops the event.** Never replays it. |

Answered by `POST /api/v1/licenses/usage` when the plan's allowance for the
current billing period cannot hold the event. Nothing was counted. The refusal
is permanent for that event: sent again in this period it is refused again, and
sent after `resets_at` it would be charged to an allowance it was never part
of. There is no `Retry-After`.

A `429` with **no** `reason` is the request throttle, which is the opposite
case: nothing was looked at, and sending again later is right.

## The plan keeps offline tokens with the supplier: `offline_self_service_off`

| `reason` | status | what the holder does |
|---|---|---|
| `offline_self_service_off` | 403 | Ask the supplier for the token file. |

Answered by `POST /api/v1/licenses/self/offline-token` when the licence's plan
does not let a holder fetch an offline token. Nothing is wrong with the licence.
A token works without counting machines, so a product sold per seat keeps this
off and its supplier issues tokens.

## What a refusal deliberately does not say

`license_revoked` does not say why. On a vendor's licence the holder may be the
vendor's own end user, and "revoked after a payment reversal" tells them about a
dispute that is not theirs.

A date appears only where it is exact. `expires_at` is; a status change read off
`updated_at` is a plausible wrong answer, which is worse than none.

## A door, not a licence: `edge_required`

| `reason` | status | what the caller does |
|---|---|---|
| `edge_required` | 403 | Call the public hostname, not the platform's. |

Answered only when the deployment sets `SAWABONA_SECURITY__EDGE_SECRET`. The
engine is then published behind a CDN or proxy on its own hostname, which adds
the secret as `X-Edge-Auth` to every request it forwards; so does every console
that proxies to the engine. A request that carries neither, and does not name
an internal host from the private network, is refused with this code before
anything reads it, so the hosting platform's own hostname is not a second door.
There is nothing to fix on the caller's side except the hostname.

## A different question: `GET /api/v1/usage-rights`

An app somebody signs into has no licence key and no machine to name, so it asks
whether an ACCOUNT may use a product. The answer carries `active` and, when that
is false, one of these:

| `reason` | what the account does |
|---|---|
| `no_right_held` | Choose a plan. Nothing was ever bought here. |
| `right_in_other_environment` | It was bought in the other one. Ask with the matching credential — a test purchase must not unlock a live app. |
| `right_not_active_yet` | A replacement is waiting to be acknowledged. |
| `right_expired` | Renew. The period ran out and nobody did anything wrong. |
| `right_suspended` | The subscription was cancelled. Their supplier can lift it. |
| `right_revoked` | Contact their supplier. |
| `product_deactivated` | Nothing, and nothing they did caused it. The product itself is switched off. |

`product_deactivated` is the one that is not about the account. One flag
withdraws a whole product at once — when the publisher who owns it stops paying,
offboarding sets it and every licence of that product fails its next validation.
This endpoint answers for the same product, so it answers the same way, whatever
the account's own right says. Blaming the subscription would send a customer to
renew something that would not help.

The status stays **200**: the question was answered. `active: false` is the
answer, not an error.

## Removing something from a catalogue

These answer a different question again: not "may this key do this?" but "may
this row go?". A product, a plan and a price can be created, and until these
codes existed none of them could be removed — the answer to "delete this" was
deactivation, which leaves the row for ever.

All five are **409 Conflict**. The refusal names what stands in the way, with
counts, because "3 references" tells an operator nothing they can act on and
"2 licences, 1 price mapping" tells them what to do first.

| code | what holds it | what to do |
|---|---|---|
| `plan_in_use` | licences, usage rights, quota events, price or store mappings, store transactions | deactivate the plan instead; it leaves the catalogue and nothing new can be sold on it |
| `product_in_use` | licences, usage rights, or a checkout somebody has open right now | deactivate the product instead |
| `price_still_sellable` | this price is what a new buyer is offered | REPLACE it with `PUT` (new price in, old one retired, one transaction) or WITHDRAW it with `PATCH` (retired, nothing in its place), then delete |
| `price_still_renewing` | somebody still subscribes through this provider on this product | wait until nobody does |
| `catalogue_full` | the per-product plan cap or the per-tenant product cap | delete one that nothing points at, or raise the cap |

**Why withdrawing is not deleting.** `PATCH` takes a price off sale and keeps
the row; `DELETE` removes it. The order is not bureaucracy: a renewal resolves
through the price the subscriber BOUGHT at, so the withdrawn row is what keeps
extending their licence. Withdraw to stop selling, delete once nobody renews.
Until `PATCH` existed there was no way to say "we no longer sell through this
provider" — the only supported way to retire a price was to map a replacement
at the same provider.

**Why a licence is never deleted along with a plan.** A licence is the record
of something that was sold, and it outlives the plan it was sold on. Cascading
through it would destroy the evidence of the sale to tidy the catalogue, so a
plan anybody bought is simply not deletable and the refusal says what bought it.

**Why `price_still_renewing` is answered at the provider's grain.** A renewal
resolves through the mapping of the price it was BOUGHT at, not the current
one, and what the engine records against a subscription is the provider — not
the price id. So while anyone subscribes through a provider on a product, none
of that provider's retired prices may go. Deleting one would
stop their licence being extended with no error anywhere, just an expiry
nobody caused.

**Why `catalogue_full` exists at all.** The plan cap was already configured and
was read only by the snapshot builder, so creating past it was allowed and the
consequence was a signed catalogue that answered 503 — a product nobody could
sell through, for a reason nothing said when it was caused. Both caps are
checked where the row is created now.

## A payment provider that cannot be used

Three states, and they used to arrive as one sentence. On
`/api/v1/payment-capabilities`, `/api/v1/billing-portal` and
`/api/v1/subscription/plan`:

| `reason` | what it means | what fixes it |
|---|---|---|
| `provider_not_configured` | No account row at all, or the row has no credential | Install the credential |
| `provider_disabled` | Configured, with a credential, and switched off. Payments already taken are still settled | Enable the account |
| `provider_unavailable` | Anything else that stopped the provider being built | Read the message |

**Why three.** A provider that holds a credential and is switched off needs
"enable the account", not "install credentials"; one sentence for both sent
operators to the wrong fix. The status (503) is the same for all three.

**A sandbox account is none of these.** It is usable, on purpose: before you
open your sales every provider may be a test one, and that is how the chain
gets exercised. It is not silent either — `test_credentials` on
`GET /api/v1/admin/payments/providers` says which account each provider holds,
and a licence minted through a test credential is stamped `test` so it cannot
pass for a real sale.

**Not the only refusals on the two billing routes.** The three codes above are
what every one of these routes answers when the provider cannot be built. The
billing portal and the plan change also act on one recorded subscription, and
they refuse for reasons that have nothing to do with the provider's state:

| `reason` | status | route | what it means |
|---|---|---|---|
| `account_unreconciled` | 409 | both | The subscription's collecting account is recorded as `@legacy` or `@unreconciled`. The engine will not guess which account holds it, and no other account can see it — reconcile the record first |
| `tenant_not_allowed` | 403 | both | The key is bound to a tenant and the body names another |
| `unknown_provider` | 400 | plan change | `provider` is not one the engine knows |
| `invalid_request` | 400 | plan change | `tenant` or `plan_slug` is empty |
| `unknown_interval` | 400 | plan change | `billing_interval` is not `monthly`/`month` or `annual`/`year`/`yearly` |
| `no_subscription` | 404 | both | Nothing this key may reach is subscribed; the answer is a checkout |
| `unknown_plan` | 400 | plan change | The subscribed product has no plan with that slug — a slug of another product counts as unknown |
| `plan_not_offered` | 400 | plan change | The plan exists and is no longer active |
| `already_on_plan` | 400 | plan change | The subscription already funds that plan |
| `plan_not_sellable` | 400 | plan change | No standalone price for that plan, cadence and collecting account |
| `plan_lookup_failed` | 503 | plan change | The plan could not be read |
| `provider_cannot_change_plan` | 501 | plan change | This provider binds a subscription to its plan; send the customer to the billing portal |
| `provider_refused` | 402 | plan change | The provider refused the move; `message` carries its own sentence (no card on file and a declined card need different things) |
| `no_subscription` | 404 | subscription read / cancel / resume | Nothing this key may reach is subscribed |
| `provider_unreadable` | 502 | subscription read | The provider could not be asked what the subscription is now |
| `provider_cannot_cancel_at_period_end` | 501 | cancel | This provider's own cancellation ends access at once; offering it would cut off somebody who paid. Do not show the button (`can_cancel: false`) |
| `provider_cannot_resume` | 501 | resume | This provider cannot take a cancellation back (`can_resume: false`) |
| `period_over` | 409 | resume | The paid period has ended; the answer is a checkout |
| `relink_failed` | 500 | resume | Renewing again at the provider, but the licence still points at the old subscription; an operator re-links it |
| `provider_refused` | 502 | cancel / resume / reactivate | The provider refused; `message` carries its own sentence |
| `provider_cannot_reactivate` | 501 | reactivate | This provider has no suspended subscription to bring back (`can_reactivate: false`) |
| `not_suspended` | 409 | reactivate | The subscription is not suspended; nothing was charged |
| `amount_changed` | 409 | reactivate | The outstanding balance is not the one the customer confirmed; the refusal carries the new `amount_due` and `currency` to show before asking again. Nothing was charged |
| `state_changed` | 409 | reactivate | The provider's own re-check found the subscription or its balance changed; nothing was charged |
| `payment_declined` | 402 | reactivate | The provider declined the outstanding balance; nothing was reactivated |
| `provider_unreadable` | 502 | reactivate | The provider could not be asked what the subscription is or what it owes; nothing was charged |

The billing portal's own 400 and 502 answers carry no `reason` yet; its 403,
404, 409 and 503 above are coded.

## Opening a checkout: `POST /api/v1/checkout`

| `reason` | status | what it means |
|---|---|---|
| `tenant_not_allowed` | 403 | The key is bound to a tenant and the body names another buyer tenant |
| `seller_not_allowed` | 403 | The key may not sell for the seller tenant the body names |
| `invalid_seller` | 400 | `seller` is empty; omit it to sell as the engine owner |
| `buyer_is_another_vendor` | 400 | The buyer named is another vendor on this engine |
| `price_not_mapped` | 400 | The price is mapped to no product, so it buys nothing |
| `price_not_on_sale` | 400 | The price is mapped but withdrawn or otherwise not sellable |
| `sale_shape_mismatch` | 400 | The price is mapped as a subscription and the request asks for a prepaid period, or the reverse |
| `price_seller_mismatch` | 400 | The price is not sold by the seller the request names |
| `payment_account_disabled` | 409 | The seller's payment account is switched off; no payment can be taken on it |
| `payment_account_unavailable` | 503 | The payment account could not be resolved; retry |
| `mapping_lookup_failed` | 503 | The price mapping could not be read; retry |
| `intent_not_recorded` | 503 | What the checkout is for could not be recorded; nothing was opened |
| `session_not_attached` | 503 | The provider's session could not be recorded; nothing is payable |

`provider_not_configured`, `provider_disabled` and `provider_unavailable`
(above) answer here too.

## Billing usage: `POST /api/v1/subscription/usage` and `/usage/settle`

| `reason` | status | what it means |
|---|---|---|
| `unknown_provider` | 400 | `provider` is not one the engine knows |
| `provider_not_configured` | 503 | The account the subscription was sold on cannot be built |
| `provider_environment_mismatch` | 403 | A test credential for a live subscription, or the reverse |
| `usage_not_metered` | 501 | This provider cannot bill usage; ask `GET /api/v1/payment-capabilities` first |
| `usage_delivery_pending` | 503 | Recorded, not yet delivered to the provider; it is sent again |
| `usage_settlement_pending` | 503 | The settlement could not be raised yet; it is retried |

## Refund queue: `/api/v1/admin/refund-queue/…`

| `reason` | status | what it means |
|---|---|---|
| `refund_reference_missing` | 400 | The body carries no `refund_reference` |
| `not_an_outstanding_debt` | 400 | No refund owed under that id for this key: unknown, another tenant's, or already recorded |
| `not_an_open_incident` | 400 | No open unexplained payment under that id |

## Payment webhooks: `POST /api/v1/webhooks/…`

These are answered to the provider, never to a person, always with **503** so
that the provider delivers the event again: `event_in_flight`,
`idempotency_gate_unavailable`, `event_not_recorded`, `processing_failed`,
`lifecycle_incomplete`. A payment that matches no price mapping also answers
503, and is listed in `GET /api/v1/admin/unresolved-payments`.

## Where a client finds it

| SDK | how |
|---|---|
| Python | `LicenseInvalidError.reason` |
| TypeScript | `LicenseInvalidError.reason` |
| Rust | `SawabonaError::LicenseInvalid { reason, .. }` |
| Go | `LicenseInvalidError.Reason` |
| Java | `LicenseInvalidException.reason()` |
| C# | `LicenseInvalidException.Reason` |
| C | `sawabona_validation.refusal_reason` |
| C++ | `LicenseInvalid::reason()` |
| Ada | `Refusal_Code (Exception_Message (E))` |

Absent means absent, in every language: `None`, `null`, `""` or `NULL` says the
refusal did not arrive in the envelope — nobody has named that one yet.
Inventing a code a caller would branch on is worse than admitting the gap.

## This list is enforced

`sawabona-api/tests/refusal_codes_are_published.rs` reads `LicenseRefusal::code`,
`edge::REASON`, `UsageRight::refusal_reason`, the `usage_right::refusal`
constants and `catalog::refusals` out of the source, and fails when a code is raised and not written
here. The payment routes' codes (checkout, subscription, refund queue, webhook
intake) are written as literals in their handlers and are not yet covered by
that test.
