
using Microsoft.AspNetCore.Identity;

namespace SSO.Models;

public class ApplicationUser : IdentityUser
{
    // IdentityUser already provides:
    // Id
    // UserName
    // Email
    // PasswordHash
    // PhoneNumber
    // And other authentication-related properties.
}
