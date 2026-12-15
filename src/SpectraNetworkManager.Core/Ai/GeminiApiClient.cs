using System.Text;
using System.Text.Json;

namespace SpectraNetworkManager.Core.Ai;

/// <summary>
/// Minimal HTTPS client for Google Gemini API structured JSON analysis (cloud reasoning engine).
/// Never invoked from browser extensions; credentials stay strictly inside local desktop AppSettings.
/// </summary>
public static class GeminiApiClient
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(35)
    };

    public static async Task<string?> GenerateJsonCompletionAsync(
        string systemInstruction,
        string userPrompt,
        string apiKey,
        string? model = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(apiKey) || string.IsNullOrWhiteSpace(userPrompt))
            return null;

        string safeModel = string.IsNullOrWhiteSpace(model) ? "gemini-2.5-flash" : model.Trim();
        var cleanModelSb = new StringBuilder(safeModel.Length);
        foreach (char ch in safeModel)
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '.' or '_')
                cleanModelSb.Append(ch);
        }
        string modelSlug = cleanModelSb.Length > 0 ? cleanModelSb.ToString() : "gemini-2.5-flash";

        var endpoint = new Uri($"https://generativelanguage.googleapis.com/v1beta/models/{modelSlug}:generateContent");

        var payload = new
        {
            systemInstruction = new
            {
                parts = new[] { new { text = systemInstruction } }
            },
            contents = new[]
            {
                new
                {
                    role = "user",
                    parts = new[] { new { text = userPrompt } }
                }
            },
            generationConfig = new
            {
                temperature = 0.15,
                maxOutputTokens = 1024,
                responseMimeType = "application/json"
            }
        };

        string requestJson = JsonSerializer.Serialize(payload);
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(requestJson, Encoding.UTF8, "application/json")
        };
        req.Headers.TryAddWithoutValidation("x-goog-api-key", apiKey.Trim());

        try
        {
            using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;

            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("candidates", out var cands) &&
                cands.ValueKind == JsonValueKind.Array &&
                cands.GetArrayLength() > 0)
            {
                var first = cands[0];
                if (first.TryGetProperty("content", out var content) &&
                    content.TryGetProperty("parts", out var parts) &&
                    parts.ValueKind == JsonValueKind.Array &&
                    parts.GetArrayLength() > 0 &&
                    parts[0].TryGetProperty("text", out var textProp))
                {
                    return textProp.GetString();
                }
            }
        }
        catch
        {
            return null;
        }

        return null;
    }
}
