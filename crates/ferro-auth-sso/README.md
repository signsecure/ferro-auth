![FerroAuth by SignSecure — Authentication for Rust](https://raw.githubusercontent.com/signsecure/ferro-auth/main/assets/ferro-auth.png)

# Enterprise SSO

Add `sso(SsoOptions { ..Default::default() })` to the server plugins and `sso_client()` to the client plugins. Apply the plugin schema before serving requests. Use a database adapter with native transactions for user resolution, provider deletion and directory integration.

## Choosing a provider

- Application-controlled providers go in `default_providers`. These are trusted as domain verified. Only populate this list from trusted configuration.
- For self-service registration, set `domain_verification` to a `DnsTxtResolver`. Return each TXT record as one string after concatenating its chunks. Each configured domain must prove ownership. A domain change clears verification and rotates the token.
- A sign-in request (`POST /sign-in/sso`) can select a provider by `providerId`, `domain`, `email` or `organizationSlug`. Supply a trusted `callbackURL` and preserve the browser cookies across the redirect.

## OIDC

Configure `issuer`, `oidcConfig.clientId` and credentials. Either supply `authorizationEndpoint`, `tokenEndpoint` and `jwksEndpoint` or let discovery populate them (set `skipDiscovery: true` to disable discovery). Public HTTPS endpoints are accepted after host checks; for non-trusted hosts, the client checks resolved IP addresses and pins them for each request. Explicitly list local test endpoints in `trusted_origins`. The HTTP client disables redirects, times out after ten seconds and limits each JSON response to 1 MiB. Only loopback hosts may use plain HTTP.

For `private_key_jwt`, set `private_key_resolver` to an application-side `PrivateKeyResolver` that checks the provider ID, issuer, token endpoint and key ID before returning a PEM key. Entries in `default_providers` can also use `privateKey.privateKeyJwk`, `privateKey.privateKeyPem` or top-level `privateKeyPem`. Never log provider records, which may include credentials.

## SAML

Inside `samlConfig`, set the SP entity ID in `issuer` or `spMetadata.entityID`. Set the IdP authority separately in `idpMetadata.entityID` with its signing certificate and HTTPS `entryPoint`, or supply IdP metadata XML in `idpMetadata.metadata`. The XML supplies both the signing keys and sign-in endpoint when present.

Supply the SP signing certificate in `samlConfig.spMetadata.cert` (and an RSA private key of at least 2048 bits in `spMetadata.privateKey` or `samlConfig.privateKey` when `authnRequestsSigned` is `true`). Set `SsoOptions.trust_email_verified` and `samlConfig.mapping.emailVerified` to accept a verified email from a domain-verified provider.

Use `/sso/saml2/sp/metadata?providerId=...` (relative to the FerroAuth base URL) to configure the IdP. The expected assertion consumer URL ends in `/sso/saml2/sp/acs/{providerId}`. Use HTTPS for cross-site POST cookies. IdP-initiated sign-in requires `allow_idp_initiated: true` and a trusted fallback callback in `samlConfig.idpInitiatedCallbackUrl` or `samlConfig.callbackUrl`.

Review the [test map and implementation differences](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-sso/TESTS.md) before deployment. The XML verifier supports a restricted signature profile and has not had an independent security review.
