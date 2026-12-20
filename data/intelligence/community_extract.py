"""Extract conservative, source-reported hints without retaining post bodies."""
import re

MODELS = {
    "Nvidia": r"\b(?:GeForce\s+)?(?:RTX|GTX)\s*\d{3,4}(?:\s+Ti)?(?:\s+SUPER)?\b",
    "Amd": r"\b(?:Radeon\s+)?RX\s*\d{3,4}(?:\s+XT[X]?|\s+GRE|\s+M)?\b",
    "Intel": r"\b(?:Intel\s+)?Arc(?:\(TM\))?\s*[AB]\s*\d{3}\b",
}
SYMPTOMS = {
    "DeviceLost": r"device[_ -]lost|device[_ -]removed|driver timeout|gpu reset|gpu hang",
    "Bsod": r"\bbsod\b|blue screen|video_tdr_failure",
    "BlackScreen": r"black screen|blank screen",
    "DisplayFlicker": r"flicker(?:ing)?",
    "Crash": r"\bcrash(?:es|ed|ing)?\b|\bfreeze[sd]?\b|\bfreezing\b",
    "Stuttering": r"\bstutter(?:ing|s)?\b",
    "FpsRegression": r"fps drop|frame rate drop|performance regression",
    "WifiDisconnect": r"wi-?fi.{0,25}disconnect|wireless.{0,25}disconnect",
    "InstallFailure": r"driver install(?:ation)? (?:fail|error)|failed to install (?:the )?driver",
    "AudioIssue": r"audio (?:dropout|crackl|stutter|delay)|no audio",
    "SleepWake": r"(?:wake|resume) from sleep|sleep.{0,20}(?:crash|hang)",
    "RenderingCorruption": r"rendering corruption|visual artifacts|graphical glitches|texture corruption",
}
WORKAROUNDS = {
    "Rollback": r"roll(?:ed|ing)?\s*back|downgrad(?:e|ed|ing)",
    "Disable feature": r"disabl(?:e|ed|ing)\s+(?:hdr|hags|sdfgi|dlss|frame generation|hardware acceleration)",
    "Switch graphics API": r"switch(?:ed|ing)?\s+(?:to\s+)?(?:directx\s*1[12]|d3d1[12]|vulkan|opengl|dx1[12])",
    "Clean installation": r"clean install|\bddu\b",
}


def extract_hints(title, body):
    text = title + "\n" + body
    models = {}
    for provider, pattern in MODELS.items():
        matches = sorted({" ".join(m.group().upper().split()) for m in re.finditer(pattern, text, re.I)})
        if matches:
            models[provider] = matches[:10]
    versions = sorted(set(re.findall(
        r"\b(?:gpu\s+|graphics\s+)?driver(?:s|\s+version)?\s*[:=\s#v`*]*\s*(\d{1,5}(?:\.\d{1,5}){1,3})\b", text, re.I)))
    return {
        "hardware_model_hints": models,
        "installed_version_hints": versions[:10],
        "os_family_hints": sorted({"Windows" + m.group(1) for m in re.finditer(r"\b(?:Windows\s*|Win)(10|11)\b", text, re.I)}),
        "os_build_hints": sorted(set(re.findall(r"\b(?:Windows\s+(?:10|11)\s+)?build\s*[:=]?\s*(\d{5})(?:\.\d+)?\b", text, re.I))),
        "symptom_hints": [name for name, pattern in SYMPTOMS.items() if re.search(pattern, text, re.I)],
        "workaround_mentions": [name for name, pattern in WORKAROUNDS.items() if re.search(pattern, text, re.I)],
        "api_hints": sorted({m.group().upper() for m in re.finditer(r"\b(?:Vulkan|DX1[12]|D3D1[12]|OpenGL|DirectX\s*1[12])\b", text, re.I)}),
    }
