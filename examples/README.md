# Example evidence

`sample.har` is a synthetic HAR capture with deliberately fake secrets in every
shape `proofscrub` is built to catch: session cookies, a bearer JWT, a CSRF
token, a Stripe-style key inside a response body, and a customer email in both
a query string and a JSON body.

Try it:

```bash
proofscrub examples/sample.har -o /tmp/clean.har --map /tmp/map.json
cat /tmp/clean.har
```

Expected: every value above becomes `<REDACTED:kind:hash>`, the `Accept` header
and `plan` field survive untouched, and the stderr summary reports counts per
kind.

Nothing in this file is a real credential. The `sk_live_…` value is 20
characters of repeating letters, and the JWT payload is `{"sub":"42"}` signed
with nothing.
