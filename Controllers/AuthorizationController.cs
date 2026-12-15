
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using SSO.Models;
using System.Security.Claims;

namespace SSO.Controllers;

public class AuthorizationController : Controller
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IUserClaimsPrincipalFactory<ApplicationUser> _claimsPrincipalFactory;

    public AuthorizationController(
        UserManager<ApplicationUser> userManager,
        IUserClaimsPrincipalFactory<ApplicationUser> claimsPrincipalFactory)
    {
        _userManager = userManager;
        _claimsPrincipalFactory = claimsPrincipalFactory;
    }

    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    public async Task<IActionResult> Authorize()
    {
        // Retrieve the OpenIddict authorization request
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException(
                "The OpenID Connect request cannot be retrieved.");

        // If the user isn't logged in, redirect to the login page
        if (User.Identity?.IsAuthenticated != true)
        {
            var properties = new AuthenticationProperties
            {
                RedirectUri = Request.PathBase +
                              Request.Path +
                              Request.QueryString
            };

            return Challenge(properties,
                IdentityConstants.ApplicationScheme);
        }

        // Retrieve the currently authenticated user
        var user = await _userManager.GetUserAsync(User);

        if (user == null)
        {
            return Challenge(
                IdentityConstants.ApplicationScheme);
        }

        // Create the claims principal
        var principal = await _claimsPrincipalFactory.CreateAsync(user);

        // Ensure the required OpenID Connect subject claim exists
        var userId = await _userManager.GetUserIdAsync(user);

        var identity = (ClaimsIdentity)principal.Identity!;

        identity.SetClaim(
            OpenIddictConstants.Claims.Subject,
            userId);

        // Set claim destinations
        foreach (var claim in principal.Claims)
        {
            claim.SetDestinations(
                OpenIddictConstants.Destinations.AccessToken,
                OpenIddictConstants.Destinations.IdentityToken
            );
        }

        // Set the requested scopes
        principal.SetScopes(request.GetScopes());

        // Return the authenticated principal to OpenIddict
        return SignIn(
            principal,
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("~/connect/userinfo")]
    [HttpPost("~/connect/userinfo")]
    public async Task<IActionResult> UserInfo()
    {
        var user = await _userManager.GetUserAsync(User);

        if (user == null)
        {
            return Unauthorized();
        }

        var claims = new Dictionary<string, object>
        {
            [OpenIddictConstants.Claims.Subject] =
                await _userManager.GetUserIdAsync(user)
        };

        if (User.HasClaim(OpenIddictConstants.Claims.Profile, ""))
        {
            claims[OpenIddictConstants.Claims.Name] =
                await _userManager.GetUserNameAsync(user) ?? "";
        }

        if (User.HasClaim(OpenIddictConstants.Claims.Email, ""))
        {
            claims[OpenIddictConstants.Claims.Email] =
                await _userManager.GetEmailAsync(user) ?? "";
        }

        return Ok(claims);
    }
}
