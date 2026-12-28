# Selling your product with Sawabona

You have an application. You want to sell licences for it, collect the money in
**your own** payment account, and have the licence stop working when someone
stops paying. This is what that takes.

---

## What the engine does, and what you write

Sawabona is the **licensing engine**: it mints keys, validates them, counts
machines, and cuts a licence off when a subscription ends. It is the only thing
that talks to your payment provider.

Your **gateway** is a small web service that owns your customers. It knows who
they are; the engine deliberately does not.

```
  your marketing site ──► your gateway ──► Sawabona engine ──► Stripe
                              │                  │
                         your customers      licences, keys,
                         (you own these)     device counts
```

The engine speaks plain HTTP, so the gateway can be written in any language.
What it does is yours: how one of your customers comes into existence, which
plans are sold self-serve, and what your sign-up, receipt and account pages
look like. The engine gives it hosted checkout, licence issuance on payment,
plan changes and renewals applied to the licence, a billing portal (where the
provider has one), and the machine-count enforcement that makes a seat cap mean
something.

| You use | You get | You write |
|---|---|---|
| a client SDK, in your application | licence validation and the signed entitlement | — |
| the REST API, from your gateway | everything the engine does | the gateway: checkout page, delivery, portal link, receipts |

**Client SDKs exist for nine languages** — Rust, Python, TypeScript, Go, Java,
C#, C, C++ and Ada — all binding the same proof kernel, so a proof computed in
any of them is byte-identical. See [Client SDKs](../SDKS.md).

They cover the **consumer** side: an application validating its own key and
reading a signed entitlement. They carry no web framework and no ORM. They do
**not** cover the **seller** side — checkout, delivery, portal, receipts — which
is your gateway's job.

The engine endpoints a gateway actually needs are few:

| Endpoint | For |
|---|---|
| `POST /api/v1/checkout` | open a hosted checkout |
| `POST /api/v1/billing-portal` | open the customer's billing portal, on the newest subscription the key may reach (licence or keyless purchase, inside the key's products and environment); 404 when there is none |
| `POST /api/v1/subscription/plan` | move that subscription onto another plan of the same product, from inside the product ([details](../reference/API-REFERENCE.md#change-plan)) |
| `GET /api/v1/subscription` | what that subscription is — renews or not, until when — and what your page may offer (`can_cancel`, `can_resume`, `can_change_plan`) ([details](../reference/API-REFERENCE.md#subscription)) |
| `POST /api/v1/subscription/cancel` | the customer's cancel: renewals stop, access is kept to the end of the paid period |
| `POST /api/v1/subscription/resume` | take that cancel back while the paid period runs |
| `POST /api/v1/subscription/reactivate` | bring back a subscription the provider **suspended** after failed payments, charging the outstanding balance the customer was shown and confirmed ([details](../reference/API-REFERENCE.md#subscription)) |
| `GET /api/v1/products/{product}/offers` | what the product is on sale as, with the amount the provider will charge |
| `POST /api/v1/licenses/{id}/pending-key` | claim the plaintext key, **once**. POST only: a GET answers 404, which looks like "no key pending" |
| `POST /api/v1/licenses/key/lookup` | resolve a key to its tenant |
| your endpoint, receiving `license.created` etc. | deliver, receipt, announce |

The outgoing events are signed `t=<unix>,v1=<hmac-sha256 of "{t}.{body}">` —
Stripe's convention, so most languages already have a verifier. Register your
endpoint with `POST /api/v1/webhook-endpoints`.

Your application checks each validation against a public key compiled into it.
To have that key be yours rather than the engine's, register one with
`PUT /api/v1/admin/signing-key/tenants/{tenant}`. Every validation of your
products is then signed with it, including licences your customers bought. See
[Signing Keys](../reference/API-REFERENCE.md#signing-keys).

Every admin call below is authenticated with an admin key, sent as
`Authorization: ApiKey <key>`.

---

## Setting up

| Step | Where |
|---|---|
| Create your products and prices | your payment provider's dashboard |
| Create the same products and plans in the engine | `POST /api/v1/products`, `POST /api/v1/plans` ([Getting started](../GETTING-STARTED.md)) |
| Give the engine your provider key | one `curl` |
| Map each price to a plan | one `curl` per price |
| Write your gateway, deploy it with Postgres | your infrastructure |

Most of it is in the provider's dashboard, creating the things you sell.

### Giving the engine your Stripe key

```bash
curl -X PUT https://<engine>/api/v1/admin/payments/tenants/<your-tenant>/stripe \
  -H "Authorization: ApiKey $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"api_key":"sk_live_…"}'
```

Before storing anything, this **proves the key works** — a key that is wrong,
revoked or from the wrong mode is fixable in the minute you paste it and
unfixable once a customer is at a checkout that will not open — and **registers
the webhook endpoint on your own Stripe account**, keeping the signing secret
Stripe returns.

You do not have to know a URL. If the response says `webhook_registered: false`
(a restricted key that cannot create endpoints), it names the `webhook_url` to
add yourself. That is the only manual step that survives.

Your customers' money settles in **your** account.

### Mapping a price to a plan

Creating a price at the provider does not put it on sale. The engine has to know
which of your plans it buys, and — for a period sold outright — how long the
licence then lasts:

```bash
curl -X PUT https://<engine>/api/v1/admin/products/<your-product>/prices \
  -H "Authorization: ApiKey $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"provider":"stripe","plan":"pro","price_id":"price_1Abc…","billing_interval":"month"}'
```

It refuses rather than overwrites: a plan already sold at a price keeps it.
Replacing a tariff retires a price customers may be subscribed at, which is a
deliberate act and not a re-run of a setup script.

---

## Bring your own payment account — for any provider

Your customers pay **you**. Store your own credentials and the checkout, the
webhook intake and the licences that follow all run on your account; no funds
pass through the engine operator's.

```bash
curl -X PUT https://<engine>/api/v1/admin/payments/tenants/<your-tenant>/stripe \
  -H "Authorization: ApiKey $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"api_key": "sk_test_…", "webhook_secret": "whsec_…"}'
```

`{provider}` is one of `stripe`, `paddle`, `mollie`, `pawapay` for new integrations, and you can hold a different account at several at once — cards through one rail,
wallets through another.

**This is the case the product exists for.** An ISV in Lagos or Nairobi sells to
their own market through a local rail. Settlement at those providers is
to a bank account in the merchant's own country, which is exactly why it has to
be *their* account and not ours.

Three things happen when you store a key:

1. **It is proved before it is stored — where the provider offers a way.**
   All four offered providers do today. For a provider that offered none, the response would say
   `"key_verified": false`, meaning the key was taken on trust and will fail at
   the first checkout if it is wrong — said now rather than left to be the
   discovery.
2. **The intake is registered on your account** where the provider's API allows
   it — Stripe and Paddle. Mollie needs no registration at all: it is told the
   URL on every payment. Where neither applies, the response says
   `"webhook_registered": false` and gives you the exact URL to add yourself —
   one human step, said at the moment you can act on it.

   You do not have to know our URL scheme: the engine fills `notification_url`
   with its own intake unless you state one.
3. **The key is encrypted at rest** before the repository ever sees it.

`DELETE` on the same path forgets it, and your products settle into the engine
owner's account again. That is an offboarding step, not a cleanup.

## What works with which payment provider

Four providers are offered for new integrations: Stripe, Paddle, Mollie and pawaPay. PayPal and Flutterwave are being withdrawn from the offer; their existing adapters are still present in this engine version. Technical references below describe that code, not a recommendation to start a new integration.

**Licensing works with the four offered providers.** Issue, validate, revoke, count devices, cut off on cancellation — Stripe, Paddle, Mollie and pawaPay implement the webhook verification this needs. One of them — pawaPay —
sells a period paid once up front and nothing recurring, so the rows about
renewal and cancellation do not apply to it rather than failing.

**Your customer's "Plan & billing" page is yours, and the engine answers it the
same way for every provider.** Read the subscription, change plan, cancel at
the end of the paid period, take the cancel back: four calls, from your server
— never from the browser, which must not hold an engine key. The server-side
`BillingClient` of the Python, TypeScript, Rust, Go, Java and C# SDKs wraps
them. What a provider cannot do is said by
`GET /api/v1/subscription` (`can_cancel`, `can_resume`) rather than discovered
by a button that refuses.

**Self-serve commerce is complete on Stripe, and implemented on Paddle:**

| Capability | Stripe | Paddle | PayPal (legacy) | Flutterwave (legacy) | Mollie | pawaPay |
|---|---|---|---|---|---|---|
| **Usage or overage can be billed** | ✅ | ✅ | ✗⁸ | ✗⁸ | ✗⁸ | ✗⁸ |
| Licensing, validation, kill-switch | ✅ | ✅ | ✅ | ✅ | 🟡 | n/a¹ |
| **Refund / chargeback revokes the licence** | 🟡 | 🟡 | 🟡 | 🟡³ | 🟡 | 🟡 |
| **Plan change applied to the licence** | ✅ | ✅ | ✅ | ✅ | 🟡 | n/a¹ |
| **Renewal extends the licence** | ✅ | ✅ | ✅ | ✅ | 🟡 | n/a¹ |
| Hosted checkout | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| **Prepaid period sold outright** | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| Billing portal | ✅ | 🟡 | ✗⁵ | ✗ | ✗⁹ | ✗ |
| Plan change from the product (`/subscription/plan`) | ✅ | 🟡 | ✗ | ✗ | 🟡⁹ | ✗ |
| Customer's cancel, access kept to period end (`/subscription/cancel`) | 🟡 | 🟡 | ✗¹⁰ | ✗¹⁰ | 🟡 | n/a¹ |
| Taking that cancel back (`/subscription/resume`) | 🟡 | 🟡 | ✗¹⁰ | ✗¹⁰ | 🟡⁹ | n/a¹ |
| Customer's reactivation of a suspended subscription (`/subscription/reactivate`) | n/a¹¹ | n/a¹¹ | 🟡¹¹ | n/a¹¹ | n/a¹¹ | n/a¹ |
| Receipts | ✅ | MoR² | 🟡 | 🟡 | 🟡 | 🟡 |
| Auto-registering the webhook endpoint | ✅ | 🟡 | ✗⁶ | ✗⁶ | n/a⁴ | ✗⁶ |
| Key proved before it is stored | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| **Mobile money** | ✗ | ✗ | ✗ | 🟡 | ✗ | ✅⁷ |
| **Merchant of record (handles VAT)** | ✗ | ✅ | ✗ | ✗ | ✗ | ✗ |

¹ pawaPay sells **one-off periods only**: nothing recurring exists to renew,
change or cut off. Mollie sells both — a subscription is its two-step flow, a
`first` payment that establishes a mandate and a subscription created against
it once that payment is paid.

⁹ Mollie hosts no page where a customer manages what they pay for, so your
page is that page. A plan change there moves what the **next**
payment charges: Mollie has no proration, so every move, up or down, lands at
renewal, and `effective: "at_renewal"` says so. A cancelled Mollie subscription
cannot be revived; taking a cancel back creates a new one on the same mandate,
starting the day the old one would have charged, and the engine re-links the
licence to it.

¹⁰ Their own cancellation announces the subscription as over at once, and the
engine ends the licence on that event, so a period-end cancel would cut off
somebody who has paid. The route refuses with
`provider_cannot_cancel_at_period_end` rather than do that.

¹¹ **Nothing is charged or reactivated without the customer's explicit
confirmation.** Only PayPal suspends a subscription whose payments failed and
can bring it back: the page shows the outstanding balance
(`GET /api/v1/subscription` → `amount_due`), the customer confirms that amount,
and `/subscription/reactivate` collects it and reactivates. The licence comes
back when PayPal confirms the payment (`PAYMENT.SALE.COMPLETED`), never on the
activation alone. No job of the engine reactivates anything by itself.
Provider dunning — the automatic retries the customer agreed to while the
subscription is still active — is the provider's own and unchanged; a
suspended or stopped subscription is past it. Stripe, Paddle and Flutterwave
end a subscription whose payments failed, and Mollie has no suspended state,
so there the answer is a new checkout.

² Paddle is the merchant of record: it is the legal seller and invoices the
buyer itself, so the engine deliberately does **not** send a second receipt.

⁴ Mollie keeps no list of webhook destinations at all — `webhookUrl` travels on
every payment, which the engine sends from your stored configuration. There is
nothing to register, so there is no human step either; what the engine checks
instead is that the stored URL is the one it expects, because a configuration
pointing elsewhere would take money and report it to another engine.

⁵ PayPal subscriptions are managed from inside the buyer's own PayPal account,
which the engine cannot open for them; the adapter declares no portal and the
route refuses.

⁶ All three keep webhook registration in their dashboard with no API. PayPal has
**one URL for the whole account**, so an ISV already pointing it elsewhere
cannot simply add ours — they have to fan the events out themselves. Flutterwave
has **two, live and test, configured separately**; filling in only one gives a
rail that works in exactly one mode and says nothing about the other. pawaPay
also needs signed callbacks switched on there, or every callback is refused. The
response to storing a key carries `webhook_setup_url` with the exact page.

⁷ pawaPay is the mobile-money provider: it reaches wallets, not cards, and
prices in the local currency across the markets it covers — which is the point
of it, and why it is here despite selling no subscription. A wallet cannot be
charged again without its owner approving on their phone, so a recurring charge
does not exist to be sold. It refuses subscriptions, plan changes and a billing
portal rather than half-selling them.

⁸ **The row that decides a business model.** A subscription there is a fixed
amount settled when it is created, and no API adds to it afterwards — so a plan
priced on consumption (per call, per seat past an allowance, per gigabyte)
cannot be charged. Sawabona will still meter the usage faithfully; nothing will
ever bill it, and nothing will say so at the time. If you sell on usage, that
choice is between Stripe and Paddle, and it is the first thing to settle rather
than the last. `GET /api/v1/payment-capabilities` answers it per provider, and
is the answer to trust over this table.

³ Flutterwave sends refund webhooks **only if their support has enabled them on
your account** — they are off by default. Until you ask, a refund there is
silent and the licence has to be revoked by hand. Nothing warns you.

**Only a FULL reversal revokes.** A partial refund leaves the licence alone: a
goodwill gesture is not the sale coming apart. Where the payload does not state
enough to tell the two apart, nothing happens and the operator is told.

🟡 = **written and tested against a mock, not yet against the live API.** Say
so plainly rather than shipping a ✅ nobody has exercised. Flutterwave's hosted
checkout and prepaid period have since been exercised with real money; the
marks here are conservative until each row is re-checked one at a time.

Two rows are worth reading carefully. **Cards only** on the provider most
people assume reaches a wallet — it does not, for anything recurring. And a
wallet cannot be tokenised at all, so a subscription is impossible there by
construction: mobile money is reachable **only** as a period bought outright.

**A provider that is told an amount needs one.** Where a price object exists,
the amount lives at the provider and is read back. Where it does not, the price
mapping carries `amount_minor` and `currency` — and a checkout opened without
them is refused rather than charging a figure nobody chose.

**A plan change applies everywhere**, because knowing which plan a customer
moved to does not require knowing when they are paid through. Gating it behind
the paid-through date would drop every upgrade and extension from a provider
that states none — the customer paying the new price and keeping the old plan.

**Renewals extend the licence on every provider that sells a subscription**,
from two sources in that order:

1. **The payload's own date**, where the provider states one — Paddle's
   `current_billing_period.ends_at`, PayPal's `billing_info.next_billing_time`, Stripe's
   invoice line period. Exact, down to proration and trials.
2. **The `billing_interval` pinned on the price mapping**, where it does not.
   One provider publishes no paid-through field on any payload; without this its
   customers would watch a licence expire while paying every month.

The second is configuration, not a guess: you declared the cadence when you
mapped the price, and the engine applies it. An unmapped interval extends
nothing and says so — assuming "monthly" would cut an annual customer off after
a month, which is worse than the year it replaces.

**Automatic webhook endpoint registration** and the **billing portal** are
Stripe and Paddle only. An in-place plan change is Stripe, Paddle and Mollie.
Hosted checkout is on every provider, each in its own shape: Stripe and Paddle
name a price they own, PayPal a billing plan it owns (or, for a period bought
once, an amount as a decimal string), and Mollie, Flutterwave and pawaPay are
told an amount and a currency. The parts that are the same for all of them live in
`sawabona_core::services::payments::hosted`. Each of these is an opt-in method
on `PaymentProviderTrait` that defaults to "not supported", so adding a
provider is additive and cannot break the others.

---

## Selling a period outright

Recurring billing needs a payment method the provider can charge again by
itself, which in practice means a card that can be tokenised. Two groups of
customers cannot give you one:

- **Anyone paying from a mobile-money wallet.** It cannot be tokenised at all,
  so a subscription is not merely inconvenient for them — it is impossible.
- **Cardholders whose bank blocks or caps international e-commerce.** This is
  the norm, not the exception, in several countries.

A **prepaid period** reaches both. They pay once, hold a licence for a fixed
length of time, and nothing renews it and nothing cuts it off early. It expires,
and they buy again.

Map the price as a period paid once, and give it a length:

```bash
curl -X PUT https://<engine>/api/v1/admin/products/<your-product>/prices \
  -H "Authorization: ApiKey $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"provider":"stripe","plan":"pro","price_id":"price_1Xyz…","one_off":true,"duration_days":90}'
```

`duration_days` is any positive number of days — 90, 30, 14, 365. A subscription
has a cadence the provider restates at every renewal; a prepaid period has no
cadence at all, so this column is the only thing that says how long the licence
lives. A one-off mapping without it is refused rather than defaulted, because
defaulting hands somebody who bought three months a year.

**Your gateway needs no configuration for any of this.** It asks the engine what
your product is on sale as:

```
GET /api/v1/products/{product}/offers
```

and gets each price back with its length and the amount **your provider will
actually charge**.

That is deliberate, and it is the one design decision here worth stating. A
prepaid period's length and price exist nowhere in your plan registry — the
price is not the monthly rate times three — so the alternative would be
declaring both in your own environment, next to a payment provider that already
holds the authoritative amount and will not let you edit it. Two copies of a
price is how a page comes to advertise a figure the checkout does not charge.

**Which provider can collect one is not a given.** Ask before you offer:

```
GET /api/v1/payment-capabilities?provider=stripe&tenant=<yours>
```

Every capability defaults to *false*, so a provider states what it supports and
one that says nothing supports nothing. The checkout refuses on the same answer
— a buyer must never be the one who discovers the gap.

**Stripe takes cards only.** A prepaid offer on Stripe therefore solves the
blocked-or-capped-card problem and not the mobile-money one; reaching a wallet
means a provider that speaks to the mobile operators.

---

## Two things that will bite you if nobody says them

**A seat cap without a transfer budget is not a cap.** A holder releases a
machine and activates another, so `max_devices` alone means unlimited. Set both
on every plan.

**A downgrade does not cut a machine immediately, and must not.** The licence
runs over its ceiling for a grace period (3 days, `SAWABONA_OVER_CAP_GRACE_DAYS`)
and is then brought back — oldest-seen machine first, so the one being used
survives. Cutting instantly deactivates a machine somebody is working on to
satisfy an accounting change made thirty seconds earlier.

---

## How many machines a licence allows

Two numbers, and neither is Sawabona's to choose:

```
activations = seats bought  x  plan.max_devices
```

`seats` comes from the purchase — the quantity on the subscription line, or
`metadata.seats` for a checkout session, which carries no line items. A payload
that states no quantity means ONE seat, never "unlimited".

`plan.max_devices` is the product's per-seat allowance, not a ceiling. A seat is
a person, and a person has a workstation and a CI runner, so an allowance of 1
locks a developer out the first time their pipeline validates.

**Sawabona enforces this policy; it does not author it.** A plan that states no
allowance grants ONE machine per seat and logs an error naming the plan — a
floor, not a decision. An engine-side default would be the product owner's decision
taken away from them silently and disguised as data.

### Changing machines

A holder frees their own seat with nothing but their licence key:

```
POST /api/v1/licenses/self/devices/release
{ "license_key": "saw_...", "device_fingerprint": "..." }
```

Self-authenticating like `/validate` and `/heartbeat` — whoever holds the key
can already activate a machine, a strictly larger power than releasing one of
their own. It answers the same for a machine already released and one that was
never there, so it cannot be used to test whether a fingerprint belongs to
someone else.

Without this, freeing a seat needed an admin key and a machine swap became a
support ticket. A tight per-seat allowance is only humane if the holder can
move machines themselves — which is why the market pairs one with the other
(LicenseSpring's device transfers, Keygen's overage tolerance).

The budget is the plan's: `metadata.max_transfers_per_month`. Counted from the
audit trail rather than a separate tally, so the number cannot disagree with the
record of what happened, and a REFUSED release does not consume budget — else
hitting the limit once would lock you out permanently, each rejection paying for
the next. A plan that states no budget allows the release and logs the omission:
unlimited free transfers defeat a seat cap, but inventing the limit here would
be the product owner's decision taken silently.

The seat CEILING at checkout (`MAX_SEATS`) is different in kind: it guards
against a typo charging someone for 100 000 seats, and says nothing about how
large a team may be.
