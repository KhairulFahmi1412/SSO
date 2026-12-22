
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using SSO.Models;

namespace SSO.Data;

public static class IdentitySeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();

        var roleManager = scope.ServiceProvider
            .GetRequiredService<RoleManager<IdentityRole>>();

        var userManager = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();

        var applicationManager = scope.ServiceProvider
            .GetRequiredService<IOpenIddictApplicationManager>();

        // Read administrator credentials from environment variables
        var adminEmail = Environment.GetEnvironmentVariable("SSO_ADMIN_EMAIL");
        var adminPassword = Environment.GetEnvironmentVariable("SSO_ADMIN_PASSWORD");
        var adminUsername = Environment.GetEnvironmentVariable("SSO_ADMIN_USERNAME");

        if (string.IsNullOrWhiteSpace(adminEmail) ||
            string.IsNullOrWhiteSpace(adminPassword) ||
            string.IsNullOrWhiteSpace(adminUsername))
        {
            throw new InvalidOperationException(
                "Missing SSO administrator credentials in environment variables.");
        }

        // Create roles if they don't exist
        string[] roles = { "Admin", "User" };

        foreach (var role in roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                var result = await roleManager.CreateAsync(
                    new IdentityRole(role));

                if (!result.Succeeded)
                {
                    throw new Exception(
                        $"Failed to create role {role}: " +
                        string.Join(", ", result.Errors.Select(e => e.Description)));
                }
            }
        }

        // Find any existing administrator
        var admins = await userManager.GetUsersInRoleAsync("Admin");
        var admin = admins.FirstOrDefault();

        // Create the administrator only if the account doesn't exist
        if (admin == null)
        {
            admin = new ApplicationUser
            {
                UserName = adminUsername,
                Email = adminEmail,
                EmailConfirmed = true
            };

            var result = await userManager.CreateAsync(admin, adminPassword);

            if (!result.Succeeded)
            {
                throw new Exception(
                    "Failed to create initial administrator: " +
                    string.Join(", ", result.Errors.Select(e => e.Description)));
            }
        }

        // Ensure the administrator has the Admin role
        if (!await userManager.IsInRoleAsync(admin, "Admin"))
        {
            var result = await userManager.AddToRoleAsync(admin, "Admin");

            if (!result.Succeeded)
            {
                throw new Exception(
                    "Failed to assign Admin role: " +
                    string.Join(", ", result.Errors.Select(e => e.Description)));
            }
        }

        // Register PAL as an OpenIddict client
        var existingApplication = await applicationManager
            .FindByClientIdAsync("pal");

        var clientSecret = Environment.GetEnvironmentVariable(
                "PAL_OIDC_CLIENT_SECRET");

        if (string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new InvalidOperationException(
                "Missing PAL_OIDC_CLIENT_SECRET environment variable.");
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = "pal",
            ClientSecret = clientSecret,
            DisplayName = "Player Avoid List",
            ClientType = OpenIddictConstants.ClientTypes.Confidential
        };

        // Redirect URI
        descriptor.RedirectUris.Add(
            new Uri("https://pal.kaifahmi.dev/signin-oidc"));

        descriptor.RedirectUris.Add(
            new Uri("https://localhost:7131/signin-oidc"));

        descriptor.PostLogoutRedirectUris.Add(
            new Uri("https://pal.kaifahmi.dev/signout-callback-oidc"));

        descriptor.PostLogoutRedirectUris.Add(
            new Uri("https://localhost:7131/signout-callback-oidc"));

        // Permissions
        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Authorization);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Token);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.EndSession);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.ResponseTypes.Code);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Profile);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Email);

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "roles");

        descriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "openid");

        // Require PKCE
        descriptor.Requirements.Add(
            OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange);

        if (existingApplication == null)
        {
            await applicationManager.CreateAsync(descriptor);
        }
        else
        {
            await applicationManager.UpdateAsync(
                existingApplication,
                descriptor);
        }

        //Registering CCTV 
        // Register CCTVMonitoring as an OpenIddict client
        var cctvApplication = await applicationManager
            .FindByClientIdAsync("cctv-monitoring");

        var cctvClientSecret = Environment.GetEnvironmentVariable(
            "CCTV_OIDC_CLIENT_SECRET");

        if (string.IsNullOrWhiteSpace(cctvClientSecret))
        {
            throw new InvalidOperationException(
                "Missing CCTV_OIDC_CLIENT_SECRET environment variable.");
        }

        var cctvDescriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = "cctv-monitoring",
            ClientSecret = cctvClientSecret,
            DisplayName = "CCTV Monitoring",
            ClientType = OpenIddictConstants.ClientTypes.Confidential
        };

        // Redirect URI
        // Redirect URIs - Visual Studio
        cctvDescriptor.RedirectUris.Add(
            new Uri("https://localhost:7153/signin-oidc"));

        cctvDescriptor.PostLogoutRedirectUris.Add(
            new Uri("https://localhost:7153/signout-callback-oidc"));

        // Redirect URIs - Docker development
        cctvDescriptor.RedirectUris.Add(
            new Uri("http://localhost:8084/signin-oidc"));

        cctvDescriptor.PostLogoutRedirectUris.Add(
            new Uri("http://localhost:8084/signout-callback-oidc"));

        // Redirect URIs - Production
        cctvDescriptor.RedirectUris.Add(
            new Uri("https://cctv.kaifahmi.dev/signin-oidc"));

        cctvDescriptor.PostLogoutRedirectUris.Add(
            new Uri("https://cctv.kaifahmi.dev/signout-callback-oidc"));

        // Permissions
        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Authorization);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Token);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.EndSession);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.ResponseTypes.Code);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Profile);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Email);

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "roles");

        cctvDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "openid");

        // Require PKCE
        cctvDescriptor.Requirements.Add(
            OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange);

        if (cctvApplication == null)
        {
            await applicationManager.CreateAsync(cctvDescriptor);
        }
        else
        {
            await applicationManager.UpdateAsync(
                cctvApplication,
                cctvDescriptor);
        }


        // Register Browser Music Player as an OpenIddict client
        var musicPlayerApplication = await applicationManager
            .FindByClientIdAsync("browser-music-player");

        var musicPlayerClientSecret = Environment.GetEnvironmentVariable(
            "MUSIC_PLAYER_OIDC_CLIENT_SECRET");

        if (string.IsNullOrWhiteSpace(musicPlayerClientSecret))
        {
            throw new InvalidOperationException(
                "Missing MUSIC_PLAYER_OIDC_CLIENT_SECRET environment variable.");
        }

        var musicPlayerDescriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = "browser-music-player",
            ClientSecret = musicPlayerClientSecret,
            DisplayName = "Browser Music Player",
            ClientType = OpenIddictConstants.ClientTypes.Confidential
        };

        // Production redirect URIs
        musicPlayerDescriptor.RedirectUris.Add(
            new Uri("https://music.kaifahmi.dev/signin-oidc"));

        musicPlayerDescriptor.PostLogoutRedirectUris.Add(
            new Uri("https://music.kaifahmi.dev/signout-callback-oidc"));

        // Local development redirect URIs
        musicPlayerDescriptor.RedirectUris.Add(
            new Uri("https://localhost:8085/signin-oidc"));

        musicPlayerDescriptor.PostLogoutRedirectUris.Add(
            new Uri("https://localhost:8085/signout-callback-oidc"));

        // Permissions
        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Authorization);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.Token);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Endpoints.EndSession);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.ResponseTypes.Code);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Profile);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Scopes.Email);

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "roles");

        musicPlayerDescriptor.Permissions.Add(
            OpenIddictConstants.Permissions.Prefixes.Scope + "openid");

        // Require PKCE
        musicPlayerDescriptor.Requirements.Add(
            OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange);

        if (musicPlayerApplication == null)
        {
            await applicationManager.CreateAsync(musicPlayerDescriptor);
        }
        else
        {
            await applicationManager.UpdateAsync(
                musicPlayerApplication,
                musicPlayerDescriptor);
        }

    }
}
