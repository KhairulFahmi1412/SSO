
using Microsoft.AspNetCore.Identity;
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

        // Find the initial administrator by email
        var admin = await userManager.FindByEmailAsync(adminEmail);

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
    }
}
