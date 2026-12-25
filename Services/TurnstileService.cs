using System.Net.Http;
using System.Text.Json;

namespace SSO.Services;

public class TurnstileService
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IWebHostEnvironment _environment;

    public TurnstileService(
        HttpClient httpClient,
        IConfiguration configuration,
        IWebHostEnvironment environment)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _environment = environment;
    }

    public async Task<bool> VerifyTokenAsync(string? token)
    {

        if (_environment.IsDevelopment())
            return true;

        if (string.IsNullOrWhiteSpace(token))
            return false;

        var secretKey = _configuration["Turnstile:SecretKey"];

        if (string.IsNullOrWhiteSpace(secretKey))
            return false;

        var formData = new Dictionary<string, string>
        {
            { "secret", secretKey },
            { "response", token }
        };

        using var content = new FormUrlEncodedContent(formData);

        try
        {
            var response = await _httpClient.PostAsync(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                content);

            response.EnsureSuccessStatusCode();

            var json = await response.Content.ReadAsStringAsync();

            using var document = JsonDocument.Parse(json);

            var root = document.RootElement;

            var isSuccess =
                root.TryGetProperty("success", out var success) &&
                success.GetBoolean();

            var hostname =
                root.TryGetProperty("hostname", out var hostnameElement)
                    ? hostnameElement.GetString()
                    : null;

            var allowedHostnames = _environment.IsDevelopment()
                ? new[] { "localhost" }
                : new[] { "sso.kaifahmi.dev" };

            return isSuccess &&
                   allowedHostnames.Contains(
                       hostname,
                       StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}