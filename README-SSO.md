# SSO

A centralized sign-in and identity provider built with ASP.NET Core MVC.
It provides authentication for applications that integrate with it using
OpenID Connect.

This project is intended for creating a single sign-on using OpenID Connect standards.
It is purely for educational purposes.

## Technologies

-   **.NET 8 / ASP.NET Core MVC** --- application framework and MVC web
    interface.
-   **ASP.NET Core Identity** --- user accounts, password handling, and
    authentication management.
-   **OpenIddict 6** --- OpenID Connect and OAuth 2.0 server
    functionality.
-   **PostgreSQL** --- persistent storage for application and identity
    data.
-   **Entity Framework Core** --- database access and schema migrations.
-   **Docker / Docker Compose** --- containerized deployment of the
    application and database.
-   **Cloudflare Tunnel** --- publishes the application without
    requiring a directly exposed origin server.

## What it does

SSO acts as the central identity provider for connected applications. A
client application sends users to SSO when they need to sign in. After
successful authentication, SSO returns the user to the client through
the configured OpenID Connect flow.

The project exposes OpenID Connect endpoints, including:

-   `/.well-known/openid-configuration` --- provider discovery document.
-   `/connect/authorize` --- authorization endpoint.
-   `/connect/token` --- token endpoint.
-   `/connect/userinfo` --- user information endpoint.
-   `/connect/endsession` --- sign-out endpoint.

The exact endpoints and supported flows are defined by the application's
OpenIddict configuration.

## Configuration

Configure the application using its local configuration files and
environment variables. Do not commit real passwords, client secrets, or
certificate passwords to source control.

The production deployment uses environment variables for settings such
as:

-   PostgreSQL connection details.
-   Initial administrator account details.
-   Client secrets shared with registered client applications.
-   Signing and encryption certificate passwords.

The application also requires its signing and encryption certificates to
be available at the configured container path. Keep the private
certificate files and their passwords secure.

## Running locally

1.  Install the **.NET 8 SDK** and ensure PostgreSQL is available.

2.  Configure the database connection and other required settings using
    your local development configuration.

3.  Apply the project's Entity Framework Core migrations, if required by
    the current database.

4.  Run the application:

    ``` bash
    dotnet run
    ```

5.  Open the local HTTPS URL printed by ASP.NET Core.

Use the solution's existing launch settings and configuration as the
source of truth for local ports and required settings.

## Running with Docker Compose

The production deployment runs the SSO web application and PostgreSQL in
containers. Configure the required environment variables and certificate
files before starting the stack:

``` bash
docker compose up -d --build
```

To view application logs:

``` bash
docker logs sso --tail 100
```

The actual container names and published ports are defined in
`docker-compose.yml`.

## Integrating a client application

To connect another application:

1.  Register it as a client in SSO.
2.  Configure its client ID and client secret.
3.  Register the exact redirect URI used by the client, including the
    scheme (`https` in production), host, path, and any relevant port.
4.  Configure the client to use the SSO issuer and OpenID Connect
    discovery document.
5.  Ensure the client and SSO agree on the requested scopes and sign-out
    behaviour.

Redirect URIs must match the values registered in SSO exactly.

## Deployment notes

-   In production, use HTTPS for public application URLs and registered
    redirect URIs.
-   When running behind Cloudflare Tunnel or another reverse proxy,
    configure forwarded headers so ASP.NET Core can recognize the
    original request scheme and host.
-   Persist PostgreSQL data and ASP.NET Core Data Protection keys using
    Docker volumes.
-   Back up the database and protect certificates, secrets, and
    environment files.
