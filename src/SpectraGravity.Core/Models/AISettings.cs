using System.Text.Json.Serialization;

namespace SpectraGravity.Core.Models;

public class AISettings
{
    [JsonPropertyName("aiName")]
    public string AIName { get; set; } = "Spectra System";

    [JsonPropertyName("userName")]
    public string UserName { get; set; } = "User";

    [JsonPropertyName("systemPrompt")]
    public string SystemPrompt { get; set; } = 
        "You are Spectra, an advanced neural companion and AI core. You assist the user with intelligence, precision, and empathy.";

    [JsonPropertyName("environmentContext")]
    public string EnvironmentContext { get; set; } = "";

    [JsonPropertyName("temperature")]
    public double Temperature { get; set; } = 0.70;

    [JsonPropertyName("topK")]
    public int TopK { get; set; } = 40;

    [JsonPropertyName("topP")]
    public double TopP { get; set; } = 0.90;

    [JsonPropertyName("minP")]
    public double MinP { get; set; } = 0.05;

    [JsonPropertyName("repeatPenalty")]
    public double RepeatPenalty { get; set; } = 1.10;

    [JsonPropertyName("maxTokens")]
    public int MaxTokens { get; set; } = 2048;

    [JsonPropertyName("contextLength")]
    public int ContextLength { get; set; } = 8192;

    [JsonPropertyName("gpuLayers")]
    public int GpuLayers { get; set; } = 99;

    [JsonPropertyName("computeMode")]
    public string ComputeMode { get; set; } = "Auto"; // "Auto", "Cpu", "Gpu"

    [JsonPropertyName("modelPath")]
    public string ModelPath { get; set; } = "";

    [JsonPropertyName("activeProfileName")]
    public string ActiveProfileName { get; set; } = "Spectra System";

    [JsonPropertyName("visionEnabled")]
    public bool VisionEnabled { get; set; } = false;

    [JsonPropertyName("sttEnabled")]
    public bool SttEnabled { get; set; } = false;

    [JsonPropertyName("ttsEnabled")]
    public bool TtsEnabled { get; set; } = false;

    [JsonPropertyName("activeTtsVoice")]
    public string ActiveTtsVoice { get; set; } = "Spectra";

    [JsonPropertyName("dynamicVram")]
    public bool DynamicVram { get; set; } = true;

    [JsonPropertyName("idleTimeoutMinutes")]
    public int IdleTimeoutMinutes { get; set; } = 5;
}
