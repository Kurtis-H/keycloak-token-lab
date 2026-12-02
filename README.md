# keycloak-token-lab

[![CI](https://github.com/Kurtis-H/keycloak-token-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Kurtis-H/keycloak-token-lab/actions/workflows/ci.yml)

OAuth 2.0 and OpenID Connect with Keycloak: a venue API that trusts only the right tokens, tested against the ways attackers get in with the wrong ones. Every test runs against a real Keycloak 26.8 in Docker (Testcontainers), with the realms defined in code ([`keycloak/`](keycloak)).

The API is a Spring Boot 4.2 resource server. Each check a token must pass is spelled out in [`TokenChecks.java`](src/main/java/dev/kurtis/tokens/TokenChecks.java) rather than left to defaults: signed with RS256 by the realm's own keys, from the right issuer, with this API in its audience, not expired (5 seconds of clock skew), and with the right scope for the request.

## The attacks

All in [`TokenAttackTest`](src/test/java/dev/kurtis/tokens/TokenAttackTest.java). Attack tokens are made with Nimbus JOSE, the library an attacker would use.

| Attack | How | Expected |
|---|---|---|
| No token, or garbage | | `401` |
| Edited payload | Add `venues:write` to a reader's token and keep the signature | `401` |
| Forged signature | Copy a real token's claims and key id, sign with the attacker's own RSA key | `401` |
| Unsigned token | `alg: none` | `401` |
| Algorithm confusion | Sign with HS256, using the realm's **public** key as the HMAC secret | `401` |
| A token for another app | Real signature, same realm, even the right scope, but issued to another application | `401` |
| A token from another realm | A real token from a different Keycloak realm | `401` |
| An expired token | A real token that lived 1 second, used after it expired | `200`, then `401` |
| Missing scope | A read-only client tries to write | `403` |

And the sign-in redirect: Keycloak must only send a sign-in code to the exact page registered for the web client. The registered page gets the sign-in screen; every other `redirect_uri` is refused with `400`:

| `redirect_uri` | Why an attacker tries it |
|---|---|
| `https://booking.example/share?next=https://evil.example` | Any other page on the site: with a wildcard, a page that redirects onward hands the code to the attacker |
| `https://evil.example/callback` | Another site |
| `https://booking.example.evil.example/callback` | A lookalike host |
| `https://booking.example@evil.example/callback` | The userinfo trick: the real host is `evil.example` |
| `http://booking.example/callback` | A downgrade to plain HTTP |

## Planted bugs, each proven caught

Each is a token-handling mistake that has shipped in real systems, switched on with `APP_BUGS` ([`Bugs.java`](src/main/java/dev/kurtis/tokens/Bugs.java)). CI turns each one on, runs the whole suite, and requires that **exactly** the test written for it fails ([`scripts/prove-bugs.sh`](scripts/prove-bugs.sh)).

| Bug | The mistake | Caught by |
|---|---|---|
| `no-audience` | The audience isn't checked | `aTokenForAnotherApplicationIsRejected` |
| `long-clock-skew` | A day of clock skew, so expired tokens keep working | `anExpiredTokenIsRejected` |
| `alg-confusion` | The token's own `alg` header is trusted, and HS256 is verified with the public key | `anHs256TokenSignedWithThePublicKeyIsRejected` |
| `no-scope-check` | Writing only needs a valid token, not the write scope | `aReadOnlyClientCannotWrite` |
| `wildcard-redirect` | The web client's redirect URI is `https://booking.example/*` (realm config, not code) | `anotherPageOnTheSameSiteIsRejected` |

From the first CI run: all 18 tests pass, and with each bug switched on, its own test fails and the other 17 still pass.

The last one is a configuration bug in Keycloak itself, which is where many real OAuth incidents start: the code can be perfect and the realm still hands out codes to the wrong page.

## Run it

Needs Java 21, Maven and Docker.

```bash
mvn verify                 # every test, against Keycloak in Testcontainers
scripts/prove-bugs.sh      # every planted bug, caught by its own test
```
