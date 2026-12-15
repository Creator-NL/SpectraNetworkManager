using System.Text.Json.Serialization;

namespace SpectraGravity.Core.Models;

public class AIProfile
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("isBuiltIn")]
    public bool IsBuiltIn { get; set; }

    [JsonPropertyName("settings")]
    public AISettings Settings { get; set; } = new();
}
