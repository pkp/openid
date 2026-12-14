# OpenID Connect Plugin for OJS, OMP and OPS

[![Latest release](https://img.shields.io/github/v/release/pkp/openid?label=latest%20release)](https://github.com/pkp/openid/releases)
[![Downloads](https://img.shields.io/github/downloads/pkp/openid/total)](https://github.com/pkp/openid/releases)
[![License](https://img.shields.io/github/license/pkp/openid)](LICENSE)
![Compatible with](https://img.shields.io/badge/OJS%20%7C%20OMP%20%7C%20OPS-3.3%20%7C%203.4%20%7C%203.5-brightgreen)

Sign in to Open Journal Systems, Open Monograph Press and Open Preprint Systems with an
OpenID Connect provider such as ORCID, Google, Microsoft, Apple, or your own identity
provider (for example Keycloak or an institutional SSO).

## Which release do I need?

Install the release that matches your application version. The Plugin Gallery offers the
right one automatically.

| Application version      | Plugin release   | Branch                  |
| ------------------------ | ---------------- | ----------------------- |
| 3.5.0-7 and later        | 5.2 or later     | `stable-3_5_0`          |
| 3.5.0-0 to 3.5.0-6       | 5.1.x            | `stable-3_5_0-before-7` |
| 3.4                      | 4.x              | `stable-3_4_0`          |
| 3.3                      | 3.x              | `stable-3_3_0`          |

`main` follows the application's development branch and is not meant for production.

## Installation

- **Plugin Gallery** (recommended): *Settings → Website → Plugins → Plugin Gallery*, find
  "OpenID Authentication Plugin" and install it.
- **Manual**: download the `.tar.gz` for your version from the
  [Releases](https://github.com/pkp/openid/releases) page and use *Upload a New Plugin*
  in the plugin settings.

No Composer step is needed; the plugin uses the libraries that ship with the application.

The plugin can be enabled for a single journal, press or server, or for the whole site.

## Configuration

Open the plugin's *Settings* and enable one or more providers. For each one, register
the application with the provider, using the **redirect URL** shown in that provider's
section of the settings form.

| Provider | Register the application at | Fill in |
| -------- | --------------------------- | ------- |
| ORCID | [ORCID developer tools](https://orcid.org/developer-tools) | Client ID, client secret |
| Google | [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials) | Client ID, client secret |
| Microsoft | [Azure portal → App registrations](https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade) | Client ID, client secret, audience (personal accounts, organisational accounts, or both) |
| Apple | [Apple Developer → Sign in with Apple](https://developer.apple.com/sign-in-with-apple/) | Client ID, client secret |
| Custom | Your identity provider (e.g. Keycloak, an institutional SSO) | Discovery URL ending in `/.well-known/openid-configuration`, client ID, client secret; optionally button label and image |

Any provider that supports OpenID Connect and publishes a discovery document can be
added as **Custom**.

## Features

- **Sign in with OpenID Connect.** Uses the authorization code flow with `state`, `nonce`
  and PKCE. The ID token's signature is verified against the provider's published keys,
  and its issuer is checked against the configured provider.
- **Registration and account linking.** On first sign-in a user can create an account
  from the provider's details or connect an existing account. Disabled accounts cannot
  be linked.
- **Local login and registration.** The application's own login and registration forms
  can be offered alongside the providers, or hidden. When the login form is hidden,
  managers can still reach it, so a provider outage cannot lock them out.
- **Profile synchronisation.** Optionally update name and email from the provider on each
  sign-in, and prevent users from editing those fields.
- **API keys.** Optionally give each user who signs in through a provider a randomly
  generated API key.
- **Sign-out.** When the provider supports it, signing out also ends the session at the
  provider.

## Reporting problems

Please open an issue at https://github.com/pkp/openid/issues and include your
application version, the plugin release, and the provider you use. Report security
issues privately to PKP rather than in a public issue.

## Translations

Translations are managed on [PKP's Weblate](https://translate.pkp.sfu.ca/projects/plugins/openid/).

## Credits

This plugin was originally created by **Ronny Bölter** at the
[Leibniz Institute for Psychology (ZPID)](https://leibniz-psychology.org/), building on
the OAuth plugin written by the University of Pittsburgh's ULS development team at PKP's
2016 Fredericton Sprint. It is now maintained by the
[Public Knowledge Project](https://pkp.sfu.ca/), with contributions from the community.

## License

Distributed under the GNU GPL v3. See [LICENSE](LICENSE).
