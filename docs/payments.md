# Payment architecture

> Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

How the engine takes payments, turns them into licences, and undoes them.

## Overview

Each payment provider is a separate `sawabona-payment-*` crate, compiled into
`sawabona-api` behind a cargo feature (`--features stripe,paddle,…` or
`--features all-providers`; the default build has Stripe only). At start-up,
`SAWABONA_PAYMENT_PROVIDERS` chooses which of the compiled providers are
registered (default `stripe`).

## Supported Payment Providers

| Provider        | Best For                       | Regions          | Webhook signature scheme                 |
| --------------- | ------------------------------ | ---------------- | ---------------------------------------- |
| **Stripe**      | Global, high volume            | Worldwide        | HMAC-SHA256 over `t.body`, `Stripe-Signature` |
| **Paddle**      | SaaS, merchant-of-record (tax) | Worldwide / EU   | HMAC-SHA256 over `ts:body`, `Paddle-Signature` |
| **Flutterwave** | African markets                | Africa           | `verif-hash` shared-secret compare       |
| **PayPal**    | Buyers who already have an account | Worldwide    | PayPal verifies for you: the five `paypal-transmission-*` headers plus the webhook id go back to it |
| **Mollie**      | European ISVs, SEPA/iDEAL      | Europe           | *none* — the payment is read back over an authenticated call |
| **pawaPay**     | Mobile money, prepaid periods  | Africa           | HTTP message signature (RFC 9421) checked against pawaPay's published key; unsigned callbacks are refused |

> Sawabona only ships providers whose inbound-webhook authenticity can be
> verified with a documented, reproducible scheme (no guessed cryptography).
> Adyen, Braintree, MercadoPago and PagSeguro were intentionally **not** shipped
> for this reason (sales-gated/ID-gated onboarding and/or webhook schemes that
> could not be proven from public docs).

## Architecture

### Crates

1. **sawabona-core** - Core abstractions and traits (no provider implementations)
2. **sawabona-payments/** - The provider crates, all workspace members
   - `payment-stripe/` - Stripe provider implementation
   - `payment-flutterwave/` - Flutterwave provider implementation
   - `payment-paypal/` - PayPal provider implementation
   - `payment-paddle/` - Paddle (Paddle Billing) provider implementation
   - `payment-mollie/` - Mollie provider implementation
   - `payment-pawapay/` - pawaPay provider implementation

### Core Components

1. **PaymentProviderTrait** - Common interface for all providers (in sawabona-core)
2. **PaymentProvider Enum** - Provider type identification (in sawabona-core)
3. **ProviderConfig** - Configuration data structure (in sawabona-core)
4. **ProviderFactory** - Factory trait for creating provider instances (in sawabona-core)
5. **ProviderRegistry** - Dynamic provider registration at runtime (in sawabona-core)

### Key Methods

```rust
pub trait PaymentProviderTrait: Send + Sync {
    async fn create_subscription(...) -> Result<SubscriptionData>;
    async fn cancel_subscription(...) -> Result<SubscriptionData>;
    async fn update_subscription(...) -> Result<SubscriptionData>;
    async fn verify_webhook(...) -> Result<bool>;
    async fn process_webhook(...) -> Result<WebhookEvent>;
    async fn get_health(...) -> Result<HealthStatus>;
    async fn sync_webhook(...) -> Result<WebhookEvent>;
    async fn verify_payment(...) -> Result<SubscriptionData>;
}
```

These are the methods every provider implements. Everything else — hosted
checkout, the billing portal, a plan change, cancelling at period end and
resuming, reactivating a suspended subscription, usage, webhook registration,
the credential check — is an opt-in method whose default refuses, and
`capabilities()` says which of them a provider supports.

## Automatic License Creation from Webhooks

When a payment webhook event is received and verified, Sawabona can
automatically create a license for the customer. This is the primary business
flow and is **provider-aware** — it works for every shipped provider, not only
Stripe:

1. Customer pays via the provider
2. The provider sends a license-creating event (see the per-provider table below)
3. Sawabona verifies the webhook signature
4. The handler extracts the provider-specific **price/plan identifier** from the
   payload (or an explicit `sawabona_price_id` / `sawabona_plan_id` metadata
   override)
5. The price mapping (`PUT /api/v1/admin/products/{product}/prices`) finds the
   Sawabona product and the plan pinned on it
6. A license key is generated and the license is created in the database
7. The licence is announced to your webhook endpoints as `license.created`;
   the provider gets `{"received": true, "event_id": "…"}`

The idempotency gate fails **closed** for license-creating events (a DB error
returns 503 so the provider retries) and the decision of *which* events create
a license is keyed on `(provider, event_type)` — a Stripe-shaped event type can
never trigger issuance for a different provider.

### Per-provider license-creating events and identifiers

| Provider    | License-creating event types                                   | Identifier extracted (native location)                                                   |
| ----------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Stripe      | `checkout.session.completed`, `invoice.payment_succeeded`      | the billed invoice line's `pricing.price_details.price` (API ≥ 2025-11) or `price.id` (older) / `metadata.sawabona_plan_id`, stamped by the checkout (`metadata.stripe_price_id` on older sessions) |
| Paddle      | `transaction.completed` (the subscription events name no payment, so they deliver nothing) | `data.items[0].price.id` / `custom_data.sawabona_price_id` |
| PayPal      | `BILLING.SUBSCRIPTION.ACTIVATED`, `PAYMENT.SALE.COMPLETED`, `PAYMENT.CAPTURE.COMPLETED` | `resource.plan_id` (or `resource.billing_agreement.plan_id`) |
| Flutterwave | `charge.completed`                                             | `data.plan` / `meta.sawabona_plan_id` |
| Mollie      | `payment.paid` *(synthesised — see below)*                     | `metadata.sawabona_plan_id` |
| pawaPay     | `deposit.completed` *(synthesised from the deposit's status)*  | `sawabona_plan_id` in the deposit's `metadata`, set by the checkout |

Each identifier is then looked up in the price mappings written with
`PUT /api/v1/admin/products/{product}/prices`.

### What the engine does for an ISV's own account

| | Stripe | Paddle | Mollie | PayPal (legacy) | Flutterwave (legacy) | pawaPay |
|---|---|---|---|---|---|---|
| Key proved before storing | ✅ | ✅ `GET /event-types` | ✅ `GET /methods` | ✅ `POST /v1/oauth2/token` | ✅ `GET /balances` | ✅ `GET /v2/active-conf` |
| Webhook intake registered | ✅ | ✅ `POST /notification-settings` | n/a — told per payment | dashboard, one URL per account | dashboard, one URL per environment | dashboard, with signed callbacks switched on |
| Billing portal | ✅ | ✅ `POST /customers/{id}/portal-sessions` | ✗ | ✗ | ✗ | ✗ |
| Plan change in place (`/subscription/plan`) | ✅ | ✅ | ✅ at the next renewal | ✗ | ✗ | ✗ |
| Cancel at period end, and take it back (`/subscription/cancel`, `/subscription/resume`) | ✅ | ✅ | ✅ | ✗ | ✗ | ✗ |
| Reactivate a suspended subscription (`/subscription/reactivate`) | ✗ | ✗ | ✗ | ✅ | ✗ | ✗ |
| Usage billed (`/subscription/usage`) | ✅ | ✅ | ✗ | ✗ | ✗ | ✗ |

pawaPay sells no subscription, so the rows after the second do not apply to
it. `GET /api/v1/payment-capabilities` is the answer to trust over this table.

**PayPal has no portal here.** A PayPal subscription is managed from inside the
buyer's own PayPal account, a page the engine cannot open for them; the adapter
declares `billing_portal: false` and the route refuses rather than send the
customer somewhere that does not exist. `create_billing_portal_session` still
takes both the customer and the subscription identifier, so a provider whose
portal is keyed on the subscription can be added without changing the callers.

**Cadence has two spellings.** A price mapping stores `month` or `year`.
`POST /api/v1/subscription/plan` accepts what a product shows a customer —
`monthly`, `annual` — as well as `month`, `year` and `yearly`, and translates
before it looks the price up. See
[API Reference](reference/API-REFERENCE.md#managing-a-subscription-that-already-exists).

**Where registration is a dashboard field**, `webhook_setup_url()` names the
page and the admin response carries it. "Not supported" is not an instruction:
it tells an ISV a step exists without saying where, which turns two minutes into
a search.

**Paddle's notification secret is readable exactly once**, at creation. The
engine lists destinations before creating one for that reason: registering the
same URL twice hands back a NEW secret while the old destination keeps
delivering with the old one, and every event then fails its signature. A
creation that returns no secret is an error rather than a success — the
destination would deliver events nobody could verify, with a secret that cannot
be read again.

**Mollie has no account-level webhook.** `webhookUrl` travels on each payment,
so `ensure_webhook_endpoint` has nothing to create and answers `AlreadyPresent`
— after checking the stored URL is the expected one, because a configuration
pointing elsewhere would take money and report it to another engine.

### Whose account collects

Every `*_config` table carries `tenant_id`, every provider has a
`get_*_config_for(pool, tenant)`, and the webhook intake is
`/api/v1/webhooks/{provider}/t/{tenant}`. An ISV that has supplied their own
credentials collects on their own account for their own products. **For a new
sale** — a checkout — everyone else falls back to the engine owner's row, which
is what every deployment had before per-tenant credentials existed.

**For a subscription that already exists there is no fallback.** The billing
portal, a plan change and usage reporting run on the account recorded on the
subscription when it was sold, because only that account can see it. If that
account's credentials are gone or disabled the route answers 503; a subscription
recorded as `@legacy` or `@unreconciled` answers 409 `account_unreconciled`
until an operator reconciles it. Falling back would send the call to an account
that holds no such subscription.

Written through `PUT /api/v1/admin/payments/tenants/{tenant}/{provider}`, read
back through `GET /api/v1/admin/payments/tenants/{tenant}`.

The listing returns each provider, whether it is enabled, and whether a signing
secret is stored. **No secret, encrypted or otherwise**: a caller entitled to
ask what is configured is not a caller entitled to read a key.

The engine states no limit on how many an ISV may run. A commercial limit, if
you sell one, belongs to the gateway in front of the engine: the engine
applies, it does not decide.

### Money going back

A cancellation ends a subscription; a **reversal** undoes a sale. Without the
second, a customer who paid, took their licence and then charged the payment
back would keep working software indefinitely.

| Provider | Reversal events | The original payment is at |
|---|---|---|
| Stripe | `charge.refunded`, `charge.dispute.created` | `data.object.payment_intent`, or `data.object.charge` on a dispute |
| Paddle | `adjustment.created`, `adjustment.updated` — only `action: refund` with `status: approved` (a refund is created pending approval and approved later), or `action: chargeback` | `data.transaction_id` |
| PayPal | `PAYMENT.SALE.REFUNDED`, `PAYMENT.CAPTURE.REFUNDED`, `CUSTOMER.DISPUTE.CREATED` (treated as a chargeback) | the sale or capture the refund names (see below) |
| Flutterwave | `refund.completed` — **off by default**, their support must enable it per account | `data.charge_id` |
| Mollie | `payment.refunded`, `payment.chargeback` — *synthesised*, see below | `data.id` |
| pawaPay | `refund.completed` — *synthesised* from a refund whose final status is `COMPLETED` | the deposit the refund names |

**`data.id` on a reversal is the refund, not the payment.** Every provider but
Mollie sends the id of the refund or adjustment at the top of the object.
Reading it the way the license-creating path does would look up a reference no
licence was ever recorded against, find nothing, and log "no license is linked
to this payment" — true, and completely misleading. `extract_reversed_purchase_id`
exists for exactly this.

**A refunded Mollie payment is still `paid`.** Mollie changes no status when
money goes back; the same payment simply grows an `amountRefunded`. The
provider crate classifies the refund BEFORE the status and stamps the refunded
figure in minor units, so a redelivery after a refund cannot read as a fresh
sale.

**What happens.** The licences the payment bought are **revoked**, not
suspended. Suspension is for a customer who stopped paying — they had the
thing, the funding lapsed, and paying again brings it back. A reversal says the
sale is undone: the money is with the buyer and the licence should not exist.
Revocation also tombstones the key so it cannot be reissued.

**A partial refund revokes nothing.** Sending a fifth of a payment back as
goodwill is not the sale coming apart. Only a reversal covering the whole
payment acts, decided from two sources in order: the payload where the provider
states both figures (Stripe puts `amount` and the RUNNING `amount_refunded` on
the same charge, so two partial refunds that finish the job are recognised),
otherwise the original payment read back through `payment_receipt`. When
the provider answers that it has no such payment, or states no amount, the
refund is treated as partial and an operator is told.

**"No such payment" and "could not ask" are different answers.** When the
provider cannot be asked — no connection, a timeout, a 5xx, a 429, rejected
credentials — the size of the refund is unknown. The event is then refused with
503 `lifecycle_incomplete`, and the provider delivers it again later. Only a
404 or 410 (and, at Flutterwave, a 400 for an unknown transaction) means "no
such payment". Reading an outage as "no such payment" would size a full refund
that arrived during it as partial, acknowledge it, and leave the licence valid.

Where each provider reads the payment back:

| Provider | Read back from |
|---|---|
| Stripe | `GET /v1/payment_intents/{id}` |
| Paddle | `GET /transactions/{id}` — `details.totals.grand_total`, tax included like the adjustment's `totals.total` |
| PayPal | `GET /v2/payments/captures/{id}`; if PayPal has no such capture, `GET /v1/payments/sale/{id}` (a subscription renewal is a v1 sale) |
| Flutterwave | `GET /transactions/{id}/verify` for the numeric id a refund names; `verify_by_reference` for our own `saw-…` reference |
| Mollie | `GET /payments/{id}` |
| pawaPay | `GET /v2/deposits/{id}` (`NOT_FOUND` means no such deposit) |

**Flutterwave amounts follow the currency's exponent.** XOF, XAF, UGX and RWF
have no minor unit. A checkout for 5000 XOF sends `"5000"`, and a receipt or
refund of `5000` XOF reads as 5000, never as `"50.00"`. A Flutterwave refund
often states no currency; its amount is then read in the currency of the
payment it refunds. Mollie follows the same rule for JPY (`"1000"`, not
`"10.00"`).

**PayPal states money as a decimal string with its currency**, and the engine
reads it with the same currency-aware conversion the PayPal provider uses, so
`"5000"` JPY is 5000 and `"49.99"` USD is 4999. It reads the running total
first — `seller_payable_breakdown.total_refunded_amount` on a v2
`PAYMENT.CAPTURE.REFUNDED`, `total_refunded_amount` on a v1
`PAYMENT.SALE.REFUNDED` — so two partial refunds that finish the payment
revoke. A v1 refund's negative `amount.total` counts as the amount refunded. A
v2 capture refund names its capture only through its `up` link
(`…/v2/payments/captures/{id}`), and that capture is what the licence was
recorded under.

A **chargeback** skips that check: the card network does not reverse a fraction
on the vendor's behalf. `chargeback_warning` is deliberately NOT acted on — the
dispute may still be won, and cutting a customer off over their bank's advance
notice punishes them for something that has not happened.

### `payment_terms` — what each payment did, so its refund undoes it

`license_purchases` names the **first** payment only. A renewal, an upgrade or
a seat change arrives on a later invoice with its own payment, and a refund of
that payment names nothing else. `payment_terms` keeps one row per payment and
grant: the paid-through date, plan, seats and ceiling the grant held when the
payment arrived, and what the payment left — the date it reaches, and the
plan, seats and ceiling the grant holds after it. **Every** payment writes its
row: the one that delivered the grant (`created_grant`, with nothing before
it), every renewal, and a prepaid purchase with no subscription at all
(`subscription_ref` empty).

A refund of a later payment does not revoke: the grant stands, on the terms
the payments still standing owe it. The paid-through date is the furthest any
unrefunded payment reaches; the plan, seats and ceiling are those of the
payment that reaches it. So a refunded renewal gives back its month, a
refunded upgrade gives back its plan and seats even when it extended nothing,
two renewals refunded in either order leave the delivery's term, and a shorter
period nobody refunded keeps counting. A replacement key — transferred or
reissued — inherits the rows, so a refund after the replacement reaches the key
that holds the term now. This is the model the app-store intake keeps per
transaction, applied to the providers.

A usage right is one row per account and product, and anything can pay for it:
the subscription it was bought on, a prepaid period on top, a second
subscription. Its ledger holds every one of those, so a refund of one leaves
what the others paid for — a refunded renewal does not take the prepaid ninety
days bought the week before. When no payment that funded a right still stands,
the delivery's included, the right ends. Every write to a right — delivery,
renewal, refund — is serialised on the right itself, after the payment's lock
and the subscription's, so what a payment "found" is a fact and not a race
with another purchase of the same product.

A plan put back is announced as `license.plan_changed`, exactly as the upgrade
was.

**A right holds what every payment together owes it, whichever arrived
last.** A delivery, a renewal and a prepaid purchase each write their own
plan and date on the ledger and then put the right on what the ledger owes:
the furthest date any payment still standing reaches, on the plan of the
payment that reaches it. A one-month renewal on the smaller plan landing
after ninety prepaid days on the bigger plan changes nothing; refunded, it
takes back nothing of B's. The row is only ever "recorded as bought" by a
payment; what it holds is recomputed, by the same rule a refund uses.

**Stripe files a purchase under the invoice's payment.** Its
`checkout.session.completed` for a subscription carries no `payment_intent`
— the money was taken on the subscription's first invoice — and names that
invoice instead. Since Stripe's API version `2025-03-31.basil` an invoice
carries no `payment_intent` either: one invoice may be settled by several
payments, and the Invoice Payment objects say which. So the engine asks
Stripe for the invoice's payment — `GET /v1/invoices/{id}`, then
`GET /v1/invoice_payments?invoice={id}` when the invoice names none — and
files the grant under it, for the checkout and for every invoice alike: that
is what a refund or a dispute will name. Filed under the session id or the
invoice id, the refund of the money would find nothing to revoke. What Stripe verified decides: one payment is filed under; an invoice
that took no money (a trial) keeps the session's or the invoice's id, said
aloud in the log, since there is no money for a reversal to name; several
payments are refused (503, the payments named) rather than one of them
picked, and the event comes back until somebody decides; Stripe unreachable
is refused for a retry. The account's API version is not pinned, so both
shapes are read.

### `license_purchases` — what payment bought each licence

`license_subscriptions` is only written when there IS a subscription, so every
one-off sale (prepaid period, mobile-money wallet) recorded nothing and no
reversal could reach it. `license_purchases` is written for **every** licence,
in the same transaction that mints it. The index is deliberately not unique:
one payment can mint several keys, and a refund has to reach all of them.

### Price mappings

A provider's price is put on sale by mapping it to a product and a plan,
through the API — no SQL:

```bash
curl -sS -X PUT -H "Authorization: ApiKey $ADMIN" -H 'Content-Type: application/json' \
  -d '{"provider":"stripe","price_id":"price_xxx","plan":"pro","billing_interval":"month"}' \
  "$ENGINE/api/v1/admin/products/my-product/prices"
```

`{product}` is the product's slug. See
[API Reference](reference/API-REFERENCE.md#putting-a-price-on-sale-changing-it-and-taking-it-off)
for repricing, withdrawing and deleting a mapping.

A payment whose identifier matches no mapping issues no licence. The engine
answers the provider 503, so the provider retries, and queues the payment for a
person in `GET /api/v1/admin/unresolved-payments`; map the price and the next
retry issues the licence.

### One price, several products — a bundle

Map the **same price to each member**, each with its own plan. Nothing else is
declared: the bundle is the set of rows.

```bash
for member in acme-reports acme-export acme-audit; do
  curl -sS -X PUT -H "Authorization: ApiKey $ADMIN" -H 'Content-Type: application/json' \
    -d "{\"provider\":\"stripe\",\"price_id\":\"price_suite_pro\",
         \"plan\":\"${member}-pro\",\"billing_interval\":\"month\"}" \
    "$ENGINE/api/v1/admin/products/${member}/prices"
done
```

One payment then mints one licence per member, in **one transaction**: three
products paid for and two delivered is worse than a retry, because nothing says
which one is missing. Every member is minted on the same term, in the same
environment, for the same tenant.

**What holds it together afterwards is the payment, not a bundle id.**
`license_purchases` already links every licence a payment minted and is
deliberately not unique, so a refund reaches all three. A separate bundle
reference would be a second thing to keep true.

Three consequences worth knowing before you configure one:

* **Every member must pin a plan.** A mapping without one fails the whole
  purchase rather than delivering the rest — the engine never guesses a plan,
  and a partial bundle is a customer who has to notice what is missing.
* **The receipt is emitted once**, on the first member. One payment moved, so
  three receipts would be three claims about it. Each member still gets its own
  `license.created`, which is what each product's gateway needs to deliver a
  key.
* **A member may not be mapped twice.** Widening the rule to "one price, many
  products" kept the rest of it: one price buys a given product once, or a
  checkout could bill an amount nobody chose.

## Charging for what a product measured

A product that sells volume past what a plan includes — evidence entries, agent
runs, validations — has to know **before it accepts the volume** whether
anything can invoice it. Otherwise it accepts billable work nobody can bill and
finds out at the end of a quarter.

### Ask first

```
GET /api/v1/payment-capabilities?provider=stripe&tenant=<tenant>
→ { "meters_usage": true, "changes_plan_in_place": true, … }
```

`meters_usage` is `false` on most providers, and not by oversight: a
subscription there is a fixed amount decided when it is created. A gateway that
reads `false` must stop charging and degrade something the customer can see,
never keep accepting on the assumption that it will be sorted out later.

**Ask `GET /api/v1/payment-capabilities` rather than reading the table
below.** The set of adapters changes, and the running engine is the answer that
changes with it.

`meters_usage` does **not** mean "meters continuously". It answers the only
question a gateway has: can the volume I am about to accept ever be billed?

| Provider | `meters_usage` | How |
| --- | --- | --- |
| Stripe | **yes** | A Billing Meter and a price that points at one. Billed as it arrives |
| Paddle | **yes** | No usage endpoint, so `POST /subscriptions/{id}/charge`, settled once per period. No idempotency key either — see below |
| Mollie | no | The subscription's amount is fixed at creation and nothing can be added to it |
| PayPal | no | The same |
| Flutterwave | no | The same |
| pawaPay | no | The same |

### Then report

```
POST /api/v1/subscription/usage
{ "provider": "stripe", "tenant": "…", "meter": "evidence_entries", "quantity": 1400, "period": "2026-09" }
→ 202 { "accepted": true, … }
```

`provider` defaults to `stripe`. `block_size` (default 1) is how many units make
one charged block, for a provider that bills in blocks.

`quantity` is the **period total**, not an increment. Cumulative is what makes a
report replayable: sending it twice changes nothing, and a lost one is repaired
by the next. The engine keeps what it has already delivered
(`metered_usage_reports`) and sends the difference, because a meter adds up what
it receives.

The idempotency key is derived here — `tenant:meter:period` — and not accepted
from the caller: a caller free to choose it could send two different totals
under one key, or the same total under two.

Refusals are distinguishable, because the fixes are: `501 usage_not_metered`
(this provider cannot), `503` (not configured, or the provider refused), `404`
(no subscription to meter), `403 provider_environment_mismatch` (a test
credential for a live subscription, or the reverse).

> **Not `/api/v1/licenses/usage`.** That one counts a licence's own entitlement
> — how much of a feature the holder has used against what their plan allows —
> and it is called by the licensed application with a licence key. This one is
> called by a gateway with an operator API key and ends in an invoice. Same
> word, two different things.

### Settling, and the cancellation that would otherwise lose it

A report says how much has been used. Settling says bill it — and on a provider
that cannot meter, that is a separate moment.

```
POST /api/v1/subscription/usage/settle
{ "tenant": "…", "meter": "evidence_entries", "period": "2026-09" }
→ 200 { "settled_blocks": 3, "already_settled": 0, "immediate": false, "operation_pending": false }
```

It answers 202 instead of 200 while a charge is still on its way to the
provider (`operation_pending: true`).

**`immediate` is the whole cancellation question.** An ordinary settlement rides
the next invoice: one document, no surprise receipt. But a subscription that is
ending has no next billing period, and a charge queued for one is never raised —
so a customer who cancels mid-period would keep everything they consumed since
the last invoice. And the customer who cancels is exactly the one who will not
be billed later.

The engine does this itself, from the provider's own event: **a scheduled
cancellation settles every period the tenant still owes**, while the
subscription is still active and a charge will still be taken. The route above
is for the period boundary, which nobody announces.

On Stripe nothing is settled here — the volume is already on the period's
invoice, and cancelling raises that invoice (`invoice_now`) on the way out.

`metered_usage_reports` carries both figures: what was reported and what has
been charged. The gap between them is what is owed.

#### Paddle has no idempotency key, and drops the reference you send

An item's `custom_data` is **accepted** by `POST /subscriptions/{id}/charge` and
then not stored. The transaction comes back carrying the subscription's own
custom data and nothing of ours, so a settlement reference cannot be read back
— and two identical calls charged twice.

Two guards replace it, and neither can suppress a legitimate settlement:

* the adapter refuses a charge identical to one raised on the same subscription
  **in the last ten minutes** — the retry-after-timeout case, and nothing else,
  since a settlement happens once a month;
* the engine **records the settlement before raising it**. A provider that
  cannot deduplicate forces a choice in advance between billing a customer
  twice and billing them once too little. Under-billing is ours to lose;
  double-billing is theirs, and it is the one they cannot check. A failure
  leaves the period recorded and says so loudly, with the figure, so it can be
  raised by hand.

### What has to exist at the provider first

A meter measures, a price bills, and nothing is billed unless the price is on
the subscription.

The engine does not create them: create them in the provider's dashboard or
API. On Stripe that is three objects: the billing meter (`event_name` = the
meter's name), a product, and one price per plan carrying `lookup_key`
`<meter>_<plan>`. Make the price divide the reported total by the block size
and round **up**, so a started block is a charged block.

Map no plan to a metered price: it is not a way to buy a plan, it is what
invoices volume past one.

Since Stripe API version `2025-03-31.basil` a metered price must be backed by a
meter; the older `usage_type=metered` price with no meter is refused outright,
and the `usage_records` endpoint went with it.

**The subscription is given its metered line on the first report.** Every
subscription sold before the price existed carries none, and an operator should
not have to go and find them. The line is looked up by `lookup_key` — the same
string in test and in live, where an id is neither.

## Subscription lifecycle: renewals, cancellation, and the kill-switch

A purchase is not a one-off. The same subscription emits several events over its
life, and each has a different consequence.

### One purchase, many events

Every event of one subscription shares a **business idempotency key** built from
the provider's *subscription* id (not the id of the event's own object — an
invoice or checkout session id differs on every event, and keying on those would
mint a license per event and another on every renewal). A second event for a
subscription that already minted is acknowledged as a duplicate and mints
nothing. Renewals are therefore silent: they keep the existing license, they do
not create a second one.

### Ending a subscription

| Provider    | Event treated as "this subscription is over" |
| ----------- | -------------------------------------------- |
| Stripe      | `customer.subscription.deleted`              |
| Paddle      | `subscription.canceled`                      |
| PayPal      | `BILLING.SUBSCRIPTION.CANCELLED`, `BILLING.SUBSCRIPTION.SUSPENDED`, `BILLING.SUBSCRIPTION.EXPIRED` |
| Flutterwave | `subscription.cancelled`                     |
| Mollie      | *(none — Mollie announces no ending. A cancelled subscription simply opens no further payment, so its licence expires at the end of the paid period plus the renewal grace, and is announced as `license.expired`)* |
| pawaPay     | *(none — a mobile-money wallet cannot be charged again without its owner; every sale is a prepaid period)* |

A **failed payment is not an ending**. Providers retry a card for days (dunning)
and most of those recover; cutting a customer off on the first failure would
punish the majority to catch the minority. Only the provider's own terminal
event counts.

When such an event arrives:

1. Every license that subscription funded is **suspended**. The scope comes from
   the `license_subscriptions` table, written in the same transaction as the
   mint — never from the tenant, so a customer who cancels one product keeps the
   others they still pay for. An already-revoked license is left revoked.
2. If one of those licenses is for the **platform product**, the kill-switch
   below fires as well.

### The kill-switch (ISV stops paying)

An ISV subscribes to the platform, then ships products protected by it. If their
subscription lapses, their products must stop being protected *immediately* —
otherwise they keep selling protection they no longer pay for.

Cancelling the subscription that funded their **platform-product license**
(`SAWABONA_PLATFORM_PRODUCT_SLUG`, default `sawabona`) sets `is_active = false`
on **every product owned by that tenant**. License validation refuses any
license whose product is inactive, so all of that ISV's customers stop
validating at once — one flag upstream rather than a mass revocation nobody
could undo. Paying again restores exactly the products the switch turned off
(tracked by `products.deactivated_by_billing`), leaving a product an operator
deliberately retired retired.

Offline signed tokens already issued still live to their expiry. That is
inherent to offline validation, not a gap in the switch.

**Product ownership is a prerequisite.** The switch selects products by
`products.tenant_id`, which is stamped from the request's tenant context when
the product is created. A product created without one belongs to the default
tenant and no ISV cut-off will ever reach it — so when onboarding an ISV, make
sure their products are created under *their* tenant, and re-assign any that
already exist:

```bash
sawabona product reassign --to <isv-tenant-slug> --slug their-product-a
```

(or `PATCH /api/v1/products/{id}` with `{"tenant_id": "<isv-tenant-slug>"}` and
an unrestricted admin key).

The slug must be the SAME one the checkout stamps on the payment metadata
(`sawabona_tenant`), because that is what the minted license is attributed to.

### Provider dashboard: which events to subscribe to

The engine cannot act on an event the provider never sends. A webhook endpoint
that lists only the payment events will mint licenses correctly and **never cut
anybody off** — the failure is silent. For Stripe, the endpoint needs all of
these (the same list the engine registers by itself on an ISV's own account):

```
checkout.session.completed
invoice.payment_succeeded
customer.subscription.updated
customer.subscription.deleted
charge.refunded
charge.dispute.created
```

For Paddle: `transaction.completed`, `subscription.updated`,
`subscription.canceled`, `adjustment.created` and `adjustment.updated`.

Verify with:

```bash
curl -s https://api.stripe.com/v1/webhook_endpoints -u "$STRIPE_SECRET_KEY:" \
  | python3 -c "import json,sys; [print(e['url'], e['enabled_events']) for e in json.load(sys.stdin)['data']]"
```

### Provider payload drift

Providers move fields between API versions, and a moved field looks exactly like
a missing one: the engine answers 503, the provider retries, and eventually
gives up — a paid purchase that mints nothing. Stripe API 2025-11 moved three
fields on the invoice object at once:

| Was | Is (≥ 2025-11) |
| --- | --- |
| `data.object.lines.data[0].price.id` | `data.object.lines.data[0].pricing.price_details.price` |
| `data.object.subscription_details` | `data.object.parent.subscription_details` |
| `data.object.subscription` | `data.object.parent.subscription_details.subscription` |

Both shapes are read (an endpoint pinned to an older API version still sends the
legacy one). When a webhook resolves no price or no tenant, compare the real
payload against these paths first:

```bash
curl -s https://api.stripe.com/v1/events/<evt_id> -u "$STRIPE_SECRET_KEY:" | python3 -m json.tool
```

## Configuration

### Environment Variables

```bash
# Encryption key for API secrets (32 bytes, standard or URL-safe base64)
SAWABONA_ENCRYPTION_KEY=your-base64-encoded-32-byte-key

# Stripe (auto-seeded into stripe_config table on API startup)
SAWABONA_STRIPE_SECRET_KEY=sk_test_...
SAWABONA_STRIPE_WEBHOOK_SECRET=whsec_...

# Other providers (auto-seeded into their *_config table on startup when the
# provider is registered via SAWABONA_PAYMENT_PROVIDERS and its API key is set)
SAWABONA_PADDLE_API_KEY=...
SAWABONA_PADDLE_WEBHOOK_SECRET=...
SAWABONA_FLUTTERWAVE_SECRET_KEY=...
SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET=...
SAWABONA_PAYPAL_SECRET_KEY=client_id:client_secret    # the pair, in one value
SAWABONA_PAYPAL_WEBHOOK_SECRET=...   # the webhook id; PayPal verifies against it
SAWABONA_PAYPAL_PUBLIC_KEY=...       # optional; stored, not read by the provider
SAWABONA_MOLLIE_API_KEY=...
SAWABONA_MOLLIE_NOTIFICATION_URL=https://api.example.com/api/v1/webhooks/mollie
SAWABONA_PAWAPAY_API_TOKEN=...
```

Any provider can also be initialized (or have an empty config row created) from
the admin API — `PUT /api/v1/admin/payments/providers/{provider}` creates the
row when one does not yet exist, so env-seeding is optional.

### Auto-Seeding from Environment

On API startup the server seeds DB config from environment variables for **every
registered provider** — not Stripe alone. The flow is symmetric: after the
registered providers are resolved (from `SAWABONA_PAYMENT_PROVIDERS`, default
`stripe`), `sawabona-api/src/lib.rs` calls the matching per-provider seed helper
in `sawabona-core/src/db/repositories/payment_repository.rs`
(`seed_stripe_config_from_env`, `seed_paddle_config_from_env`,
`seed_flutterwave_config_from_env`, `seed_paypal_config_from_env`,
`seed_mollie_config_from_env`, `seed_pawapay_config_from_env`).

Each seed helper, for its provider:

1. No-ops if the provider's primary secret env var is unset/empty (see table below).
2. No-ops if a config row already exists (it never overwrites a configured provider).
   For Stripe, Paddle, Flutterwave and pawaPay, a variable that names a
   different key from the stored one is logged as ignored: a stored key is
   changed through the admin API, not by the environment.
3. Otherwise encrypts the secret(s) at rest (AES-256-GCM, keyed by
   `SAWABONA_ENCRYPTION_KEY`, key-versioned) and upserts the row with `enabled = true`.
4. Logs "&lt;Provider&gt; config seeded successfully from environment variables".

Seeding is best-effort: a failure for one provider is logged and does not block
startup or other providers. A provider that is not registered is never seeded,
even if its env vars are set.

| Provider    | Primary secret (gates seeding)   | Additional env vars                                                                 |
| ----------- | -------------------------------- | ----------------------------------------------------------------------------------- |
| Stripe      | `SAWABONA_STRIPE_SECRET_KEY`     | `SAWABONA_STRIPE_WEBHOOK_SECRET`                                                     |
| Paddle      | `SAWABONA_PADDLE_API_KEY`        | `SAWABONA_PADDLE_WEBHOOK_SECRET`                                                     |
| Flutterwave | `SAWABONA_FLUTTERWAVE_SECRET_KEY`| `SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET`                                                |
| PayPal    | `SAWABONA_PAYPAL_SECRET_KEY`   | `SAWABONA_PAYPAL_WEBHOOK_SECRET`, `SAWABONA_PAYPAL_PUBLIC_KEY`                   |
| Mollie      | `SAWABONA_MOLLIE_API_KEY`        | `SAWABONA_MOLLIE_NOTIFICATION_URL` (no webhook secret — Mollie does not sign)        |
| pawaPay     | `SAWABONA_PAWAPAY_API_TOKEN`     | `SAWABONA_PAYMENT__PAWAPAY__DEFAULT_COUNTRY`                                         |

A provider's stored configuration also carries two non-secret extras, both
settable through `PUT /api/v1/admin/payments/providers/{provider}` —
`notification_url` (for a provider that is told where to call back, or whose
signature covers the URL as well as the body) and `environment` (`sandbox` /
`production`). Mollie uses `notification_url`: it is sent with every payment. No
provider shipped today reads `environment`: each tells test from live by its key
or by its API base URL (`SAWABONA_PAYMENT__<PROVIDER>__BASE_URL`). Webhook secrets and provider-specific extras
are optional at seed time; the secret/token in the first column is what gates
whether seeding runs at all.

This eliminates the need for manual CLI-based provider registration during
development. Any provider can equally be initialized from the admin API (see
above), so env-seeding is optional.

### Database Configuration

Provider configurations are stored in provider-specific tables (each stores an
encrypted API key/token and, where the provider has one, a webhook secret):

- `stripe_config`
- `paddle_config`
- `flutterwave_config`
- `paypal_config`
- `mollie_config` — also stores `notification_url`; no `webhook_secret`, because Mollie does not sign
- `pawapay_config` — no `webhook_secret` either: pawaPay signs with its own key and publishes the public half

## API Endpoints

### List Providers

```
GET /api/v1/admin/payments/providers
```

### Get Provider Config

```
GET /api/v1/admin/payments/providers/{provider}
```

### Update Provider Config

```
PUT /api/v1/admin/payments/providers/{provider}
Body: {
  "enabled": true,
  "api_key": "new-key",
  "webhook_secret": "new-secret"
}
```

Every field is optional; `notification_url` and `environment` may be sent too.

### Test Provider Health

```
POST /api/v1/admin/payments/providers/{provider}/test
```

These four routes need an engine-operator key: admin-tier, restricted to no
tenant and no product. An ISV's own account is configured through
`/api/v1/admin/payments/tenants/{tenant}/{provider}` instead.

### Handle Webhooks

```
POST /api/v1/webhooks/{provider}
```

## Webhook Verification

### Stripe

- Header: `Stripe-Signature` (format: `t=<timestamp>,v1=<signature>`)
- Algorithm: HMAC-SHA256
- Signed content: `{timestamp}.{payload}` (timestamp first, then the raw body)
- Replay protection: events outside a 5-minute timestamp tolerance are rejected
- License issuance: see the per-provider table above

### Paddle

- Header: `Paddle-Signature` (format: `ts=<unix>;h1=<hex>`)
- Algorithm: HMAC-SHA256 over `{ts}:{raw_body}`, 5-minute tolerance

### Mollie

- Header: **none**. Mollie sends no signature, by design.
- Body: `application/x-www-form-urlencoded`, carrying one parameter — `id=tr_…`.
  Every other provider posts JSON, so the provider decodes its own body
  (`PaymentProviderTrait::decode_webhook`) rather than the handler assuming one
  content type for all.
- Verification: the payment is **read back** over an authenticated `GET
  /v2/payments/{id}`. The status is deliberately not transmitted in the webhook
  — you believe the API, not the request body. A forged delivery can at most
  make the engine re-read a payment it already knows about.
- Event type: **synthesised** from what the fetch returns (`payment.paid`,
  `payment.failed`, `payment.pending`, and `payment.refunded` /
  `payment.chargeback` when money went back). Mollie states none.
- The event id is the **payment** id, not a per-delivery id — Mollie has no
  such thing. Mollie calls back on every status change, and the idempotency
  guard then mints a licence once per payment rather than once per call.
- Mollie explicitly recommends against IP allow-listing; its addresses change.

### PayPal

- Headers: `paypal-transmission-id`, `paypal-transmission-time`, `paypal-transmission-sig`,
  `paypal-cert-url`, `paypal-auth-algo` — packed into one envelope by the route, the same
  arrangement pawaPay needed, because one header cannot carry five
- Scheme: **PayPal verifies for you.** There is no signing secret to compare against; the
  headers and the webhook's id go back to PayPal, which answers SUCCESS or FAILURE. The
  webhook id is stored where the other providers keep their signing secret
- Credentials: `client_id:client_secret` in one value — the pair PayPal issues together
  and checks together

### Flutterwave

- Header: `verif-hash`
- Scheme: constant-time equality of the header against the configured `secret_hash`
  (Flutterwave does not sign the body)

### pawaPay

- Headers: `Signature`, `Signature-Input` and `Content-Digest` (HTTP message
  signatures, RFC 9421), packed into one envelope by the route
- Scheme: the signature is checked against pawaPay's public key named by the
  `keyid`. Signed callbacks are a switch in pawaPay's dashboard; an unsigned
  callback is refused, because it cannot be told from a forgery

## Security Features

1. **Encryption at Rest** - API keys encrypted with AES-256-GCM
2. **Constant-Time Comparison** - Prevents timing attacks on signature verification
3. **Webhook Verification** - All webhooks verified before processing
4. **Health Checks** - Provider connectivity validation
5. **Error Handling** - Comprehensive error types and logging

## Testing

Run payment provider tests:

```bash
cargo test -p sawabona-payment-stripe    # wiremock-based tests, no network
```

### E2E Stripe Payment Test

Two independent tests against a running engine: a Stripe payment webhook
creates a licence, and a device activates through the geometric proof.

```bash
# Requires: a migrated database, and the API on port 8888 with an admin key
# and SAWABONA_STRIPE_SECRET_KEY / SAWABONA_STRIPE_WEBHOOK_SECRET set
SAWABONA_SERVER__PORT=8888 cargo run --bin sawabona-api &
cargo test --package sawabona-core --test e2e_stripe_payment_test -- --nocapture
```

The first test:
1. Configures Stripe and creates a product and a plan through the admin API
2. Maps a Stripe price to that product and plan
3. Self-signs an `invoice.payment_succeeded` webhook payload
4. POSTs it to `/api/v1/webhooks/stripe`
5. Verifies the licence was created and is active

The second creates a licence through the admin API and activates a device on
it with the challenge → proof → validate exchange.

## Getting Started with Providers

### Using Starter Templates

Each provider has a starter template to help you get started quickly:

```bash
sawabona init provider --provider stripe --output ./my-stripe-integration
```

Templates exist for five providers: `stripe`, `paddle`, `mollie`, `paypal`,
`flutterwave` (there is no pawaPay template). Run the command from the root
of a checkout of this repository: the templates are read from its `templates/`
directory.

**These templates need a checkout of this repository beside them.** Their
`Cargo.toml` reaches the engine's crates by relative path, so a reader who has
only the template cannot build it. They are examples for someone who already
has the engine.

### Template Structure

Each starter template includes:

- **Cargo.toml** - Dependencies by path into this repository, and its own
  `[workspace]` so cargo does not try to make it a member of the engine's
- **src/main.rs** - Example usage demonstrating provider registration
- **.env.example** - Environment variable configuration template
- **README.md** - Quick start guide and documentation
- **LICENSE** - Apache-2.0, so the code can be copied into your own project

### Manual Provider Integration

To manually integrate a provider into your application:

1. Add the provider crate to your `Cargo.toml`:

```toml
[dependencies]
sawabona-core = { path = "/path/to/sawabona/sawabona-core" }
sawabona-payment-stripe = { path = "/path/to/sawabona/sawabona-payments/payment-stripe" }
```

2. Register its factory in the provider registry at start-up, as
   `sawabona-api` does: `StripeProviderFactory` (in `sawabona_payment_stripe`)
   into `sawabona_core::services::payments::get_provider_registry_mut()`. The
   starter templates show the full code.

## Compile-time and run-time selection

A provider is in the binary only when its cargo feature is on, and active only
when `SAWABONA_PAYMENT_PROVIDERS` names it. A name the binary was not built with
stops the server at start-up rather than being ignored.

## Error Handling

Common error types:

- `PaymentProviderError` - Provider-specific errors
- `WebhookVerificationFailed` - Signature verification failure
- `ProviderNotConfigured` - Missing provider configuration
- `ProviderDisabled` - The provider is configured but switched off
- `InternalError` - Encryption or system errors

## Best Practices

1. Always verify webhook signatures before processing
2. Use environment variables for sensitive configuration
3. Implement health checks before processing payments
4. Log all payment operations for audit trails
5. Use constant-time comparison for signature verification
6. Encrypt API keys before storing in database
