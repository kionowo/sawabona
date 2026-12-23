# Webhook Examples

How the engine receives payment-provider webhooks, and how to test that
locally. The engine verifies every provider's signature itself; you do not
write a handler. You point the provider at the engine and give the engine the
provider's signing secret.

The intake is one route, the provider slug selecting the verifier:

```
POST /api/v1/webhooks/{provider}               # the engine's own payment account
POST /api/v1/webhooks/{provider}/t/{tenant}    # a vendor collecting on their own account
```

`{provider}` is one of `stripe`, `paddle`, `paypal`, `flutterwave`, `mollie`,
`pawapay`, and must be compiled in and listed in `SAWABONA_PAYMENT_PROVIDERS`.

## Stripe

### Setup

```bash
# 1. In the Stripe dashboard (Developers → Webhooks) add an endpoint:
#    https://<your-engine>/api/v1/webhooks/stripe
#    and copy its signing secret (whsec_…).

# 2. Give the engine the secret before it starts:
export SAWABONA_STRIPE_SECRET_KEY="sk_test_…"
export SAWABONA_STRIPE_WEBHOOK_SECRET="whsec_…"
```

### Events the engine acts on

- `checkout.session.completed` — a purchase: the licence is issued
- `invoice.payment_succeeded` — a renewal: the licence is extended
- `customer.subscription.updated` — plan change, cancellation scheduled
- `customer.subscription.deleted` — the subscription ended: the licence stops
- `charge.refunded`, `charge.dispute.created` — a full reversal revokes the licence

Subscribe the endpoint to these; an event nobody subscribed to is never sent.

### Testing locally

```bash
# Forward Stripe's test events to a local engine
stripe login
stripe listen --forward-to localhost:8000/api/v1/webhooks/stripe
# `stripe listen` prints its own whsec_… secret: start the engine with that one
# as SAWABONA_STRIPE_WEBHOOK_SECRET.

stripe trigger checkout.session.completed
```

A triggered event carries a fixture price that none of your mappings names, so
the engine answers it 503 and lists it under
`GET /api/v1/admin/unresolved-payments` rather than issuing a licence: that is
the signature and the intake working. To see a licence issued, pay a test
checkout opened with `POST /api/v1/checkout` for a mapped price.

A request whose `Stripe-Signature` does not verify is refused, so a hand-written
`curl` with a made-up signature is expected to fail.

## Paddle

Paddle signs each notification with the `Paddle-Signature` header
(`ts=<unix>;h1=<hex>`); the engine verifies HMAC-SHA256 over `"{ts}:{body}"`
keyed by the notification-destination secret, with a timestamp tolerance
against replay.

```bash
# 1. Create a notification destination in the Paddle dashboard
#    (Developer Tools → Notifications) pointing at
#    https://<your-engine>/api/v1/webhooks/paddle
#    and copy its secret (pdl_ntfset_…).

# 2. Configure the provider on the engine, through the environment
#    (SAWABONA_PADDLE_API_KEY, SAWABONA_PADDLE_WEBHOOK_SECRET) or the admin API:
#    PUT /api/v1/admin/payments/providers/paddle
```

Events acted on: `transaction.completed` (a purchase or a renewal),
`subscription.updated` (a cancellation scheduled for the end of the paid
period), `subscription.canceled` (the subscription ended), and
`adjustment.created` / `adjustment.updated` (a refund is created pending
approval and approved later; once approved, a full reversal revokes the
licence).

## Outgoing events

The engine also sends its own signed events to endpoints you register
(`POST /api/v1/webhook-endpoints`): `license.created`, `license.revoked`,
`license.suspended`, `license.expired`, `license.renewed`, `license.rotated`,
`license.transferred`, `license.plan_changed`, `device.released`,
`invoice.paid`, `right.created`, `right.ended` (an endpoint with no
`event_types` receives all of them). `license.suspended` and
`license.expired` are a subscription's END — at the end of the paid period,
never at the cancel request — with `reason` and `superseded_by` in the
payload. `license.renewed` is every paid renewal, with `reactivated: true` when
the licence had lapsed first (a late payment after `license.expired`): raise
the plan again from it. Deliveries are not ordered, so ignore an ending whose
`created_at` is older than the last renewal you applied for the same licence;
see `docs/REFERENCE.md`. Each delivery carries
`Sawabona-Signature: t=<unix>,v1=<hex>`, an HMAC-SHA256 over `"{t}.{body}"`
with the endpoint's secret — Stripe's convention, so most languages already
have a verifier.

[`verify-engine-signature.rs`](verify-engine-signature.rs) is that check,
written out: the three rules it has to follow (raw bytes, constant-time
comparison, a bounded timestamp) and five cases proving it refuses what it
should. It checks itself against the same vector the engine's own test pins,
so running it is how you find out your verifier and the engine still agree.

## Troubleshooting

- **Signature verification fails** — the secret the engine holds is not the
  one the provider signs with (with `stripe listen`, it is the CLI's secret).
  A proxy in front must not rewrite the body: the signature covers the exact
  bytes.
- **Webhook not received** — the endpoint must be reachable from the
  internet, and subscribed to the event at the provider.
- **Duplicate events** — handled: each event id is processed once.

See [docs/payments.md](../../docs/payments.md) for the per-provider details.
