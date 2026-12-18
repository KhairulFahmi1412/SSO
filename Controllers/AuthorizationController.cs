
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
    private readonly SignInManager<ApplicationUser> _signInManager;

    public AuthorizationController(
        UserManager<ApplicationUser> userManager,
        IUserClaimsPrincipalFactory<ApplicationUser> claimsPrincipalFactory,
        SignInManager<ApplicationUser> signInManager)
    {
        _userManager = userManager;
        _claimsPrincipalFactory = claimsPrincipalFactory;
        _signInManager = signInManager;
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

        // Add the user's Identity roles as claims
        var roles = await _userManager.GetRolesAsync(user);

        var identity = (ClaimsIdentity)principal.Identity!;

        foreach (var role in roles)
        {
            identity.AddClaim(new Claim("role", role));
        }

        // Ensure the required OpenID Connect subject claim exists
        var userId = await _userManager.GetUserIdAsync(user);

        identity.SetClaim(
            OpenIddictConstants.Claims.Subject,
            userId);

        // Set the requested scopes before assigning claim destinations
        principal.SetScopes(request.GetScopes());

        // Set claim destinations selectively
        foreach (var claim in principal.Claims)
        {
            var destinations = new List<string>();

            if (claim.Type == OpenIddictConstants.Claims.Subject)
            {
                destinations.Add(
                    OpenIddictConstants.Destinations.IdentityToken);

                destinations.Add(
                    OpenIddictConstants.Destinations.AccessToken);
            }
            else if (claim.Type == ClaimTypes.Name &&
                     principal.HasScope(OpenIddictConstants.Scopes.Profile))
            {
                destinations.Add(
                    OpenIddictConstants.Destinations.IdentityToken);
            }
            else if (claim.Type == ClaimTypes.Email &&
                     principal.HasScope(OpenIddictConstants.Scopes.Email))
            {
                destinations.Add(
                    OpenIddictConstants.Destinations.IdentityToken);
            }
            else if (claim.Type == "role" &&
         principal.HasScope("roles"))
            {
                destinations.Add(
                    OpenIddictConstants.Destinations.IdentityToken);
            }

            claim.SetDestinations(destinations);
        }
        // Set the requested scopes
        //principal.SetScopes(request.GetScopes());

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
        // Retrieve the subject claim from the access token
        var userId = User.FindFirst(
            OpenIddictConstants.Claims.Subject)?.Value;

        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        // Find the Identity user using their subject ID
        var user = await _userManager.FindByIdAsync(userId);

        if (user == null)
        {
            return Unauthorized();
        }

        var claims = new Dictionary<string, object>
        {
            [OpenIddictConstants.Claims.Subject] = userId
        };

        // Only return profile information if the profile scope was granted
        if (User.HasScope(OpenIddictConstants.Scopes.Profile))
        {
            claims[OpenIddictConstants.Claims.Name] =
                await _userManager.GetUserNameAsync(user) ?? "";
        }

        // Only return email if the email scope was granted
        if (User.HasScope(OpenIddictConstants.Scopes.Email))
        {
            claims[OpenIddictConstants.Claims.Email] =
                await _userManager.GetEmailAsync(user) ?? "";
        }

        return Ok(claims);
    }

    [HttpGet("~/connect/endsession")]
    [HttpPost("~/connect/endsession")]
    public async Task<IActionResult> EndSession()
    {
        await _signInManager.SignOutAsync();

        return SignOut(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
