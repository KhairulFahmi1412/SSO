using SSO.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using SSO.Models;

namespace SSO.Controllers;

public class AccountController : Controller
{
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly TurnstileService _turnstileService;

    public AccountController(
        SignInManager<ApplicationUser> signInManager,
        TurnstileService turnstileService)
    {
        _signInManager = signInManager;
        _turnstileService = turnstileService;
    }

    [HttpGet]
    public IActionResult Login(string? returnUrl = null)
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }

            return RedirectToAction("Index", "Home");
        }

        ViewData["ReturnUrl"] = returnUrl;
        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(
        string emailOrUsername,
        string password,
        string? returnUrl = null,
        [FromForm(Name = "cf-turnstile-response")] string? turnstileToken = null)
    {
        ViewData["ReturnUrl"] = returnUrl;

        var isHuman = await _turnstileService.VerifyTokenAsync(turnstileToken);

        if (!isHuman)
        {
            ModelState.AddModelError(
                string.Empty,
                "Human verification failed. Please try again.");

            return View();
        }

        var user = await _signInManager.UserManager.FindByEmailAsync(emailOrUsername);

        if (user == null)
        {
            user = await _signInManager.UserManager.FindByNameAsync(emailOrUsername);
        }

        var result = user == null
            ? Microsoft.AspNetCore.Identity.SignInResult.Failed
            : await _signInManager.PasswordSignInAsync(
                user,
                password,
                isPersistent: true,
                lockoutOnFailure: true);

        if (result.Succeeded)
        {
            if (!string.IsNullOrEmpty(returnUrl) &&
                Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }

            return RedirectToAction("Index", "Home");
        }

        ModelState.AddModelError(
            string.Empty,
            "Invalid email or password.");

        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await _signInManager.SignOutAsync();

        return RedirectToAction("Login", "Account");
    }

    [HttpGet]
    public IActionResult ChangePassword()
    {
        if (User.Identity?.IsAuthenticated != true)
            return RedirectToAction(nameof(Login));

        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ChangePassword(
        string currentPassword,
        string newPassword,
        string confirmPassword)
    {
        if (User.Identity?.IsAuthenticated != true)
            return RedirectToAction(nameof(Login));

        if (string.IsNullOrWhiteSpace(currentPassword) ||
            string.IsNullOrWhiteSpace(newPassword) ||
            string.IsNullOrWhiteSpace(confirmPassword))
        {
            ModelState.AddModelError("", "All fields are required.");
            return View();
        }

        if (newPassword != confirmPassword)
        {
            ModelState.AddModelError(
                "confirmPassword",
                "The new passwords do not match.");

            return View();
        }

        var user = await _signInManager.UserManager.GetUserAsync(User);

        if (user == null)
            return RedirectToAction(nameof(Login));

        var result = await _signInManager.UserManager.ChangePasswordAsync(
            user,
            currentPassword,
            newPassword);

        if (result.Succeeded)
        {
            await _signInManager.RefreshSignInAsync(user);

            TempData["Success"] = "Your password has been changed successfully.";

            return RedirectToAction(nameof(ChangePassword));
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError("", error.Description);
        }

        return View();
    }
}
