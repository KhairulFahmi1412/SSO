
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore;
using SSO.Data;
using SSO.Models;
using SSO.Services;
using System.Security.Cryptography.X509Certificates;

DotNetEnv.Env.Load();

var builder = WebApplication.CreateBuilder(args);

builder.Configuration.AddEnvironmentVariables();

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor |
        ForwardedHeaders.XForwardedProto |
        ForwardedHeaders.XForwardedHost;

    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();

    options.KnownNetworks.Add(
        new Microsoft.AspNetCore.HttpOverrides.IPNetwork(
            System.Net.IPAddress.Parse("172.19.0.0"),
            16
        )
    );
});

builder.Services.AddControllersWithViews();

//Turnstile service registration
builder.Services.AddHttpClient<TurnstileService>();

// PostgreSQL and OpenIddict database integration
builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseNpgsql(
        builder.Configuration.GetConnectionString("DefaultConnection"));

    options.UseOpenIddict();
});

// ASP.NET Core Identity
builder.Services
    .AddIdentity<ApplicationUser, IdentityRole>(options =>
    {
        options.Password.RequiredLength = 8;
        options.Password.RequireDigit = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireNonAlphanumeric = true;

        options.User.RequireUniqueEmail = true;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

builder.Services.AddOpenIddict()

    // OpenIddict Core
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore()
               .UseDbContext<ApplicationDbContext>();
    })

    // OpenIddict Server
    .AddServer(options =>
    {
        var issuer = builder.Environment.IsDevelopment()
            ? "https://localhost:7227/"
            : "https://sso.kaifahmi.dev/";

        options.SetIssuer(new Uri(issuer));

        // Enable the authorization and token endpoints.
        options.SetAuthorizationEndpointUris("/connect/authorize");
        options.SetTokenEndpointUris("/connect/token");

        options.SetUserInfoEndpointUris("/connect/userinfo");
        options.SetEndSessionEndpointUris("/connect/endsession");

        // Enable Authorization Code Flow.
        options.AllowAuthorizationCodeFlow();

        // Require Proof Key for Code Exchange (PKCE).
        options.RequireProofKeyForCodeExchange();

        options.RegisterScopes(
            OpenIddict.Abstractions.OpenIddictConstants.Scopes.OpenId,
            OpenIddict.Abstractions.OpenIddictConstants.Scopes.Profile,
            OpenIddict.Abstractions.OpenIddictConstants.Scopes.Email,


              "roles"
        );

        if (builder.Environment.IsDevelopment())
        {
            options.AddDevelopmentSigningCertificate();
            options.AddDevelopmentEncryptionCertificate();
        }
        else
        {
            var signingCertificate = new X509Certificate2(
                Path.Combine(builder.Environment.ContentRootPath, "certificates", "signing.pfx"),
                builder.Configuration["SSO_SIGNING_CERT_PASSWORD"],
                X509KeyStorageFlags.EphemeralKeySet);

            var encryptionCertificate = new X509Certificate2(
                Path.Combine(builder.Environment.ContentRootPath, "certificates", "encryption.pfx"),
                builder.Configuration["SSO_ENCRYPTION_CERT_PASSWORD"],
                X509KeyStorageFlags.EphemeralKeySet);

            options.AddSigningCertificate(signingCertificate);
            options.AddEncryptionCertificate(encryptionCertificate);
        }

        // Register ASP.NET Core host integration.
        options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableUserInfoEndpointPassthrough()
               .EnableEndSessionEndpointPassthrough();
    });

var app = builder.Build();

app.UseForwardedHeaders();

// Apply database migrations
using (var scope = app.Services.CreateScope())
{
    var dbContext = scope.ServiceProvider
        .GetRequiredService<ApplicationDbContext>();

    await dbContext.Database.MigrateAsync();
}

await IdentitySeeder.SeedAsync(app.Services);

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Account}/{action=Login}/{id?}");

app.Run();
