// DagSeal Cloud client for Unity — v1.0.0 (beta) — https://dagseal.com/sdk
// Copy this file into Assets/Scripts. Needs Unity 2019.4+ (UnityWebRequest). No crypto wallet, no extra packages.
//
//   // On YOUR game server or a trusted build (never ship the API key inside a public client build):
//   StartCoroutine(DagSealClient.RegisterResult("https://cloud.dagseal.com", apiKey,
//       "Race X", player.AccountId, "1:01.204", replayPath,
//       r => leaderboard.SetProof(r.code, r.link),
//       err => Debug.LogError(err)));
//
//   // Anyone can check a code, free and without a key:
//   StartCoroutine(DagSealClient.Verify("https://cloud.dagseal.com", "DS-B385-1BB0-DB8A-A2FF",
//       v => Debug.Log(v.verdict), err => Debug.LogError(err)));
//
// The replay file never leaves the machine: only its SHA-256 fingerprint is sent.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
#if UNITY_5_3_OR_NEWER
using System.Collections;
using UnityEngine.Networking;
#endif

/// <summary>What DagSeal Cloud returns for a registered result.</summary>
[Serializable]
public class DagSealResult
{
    public string code;      // "DS-B385-1BB0-DB8A-A2FF" — show it next to the score
    public string link;      // page anyone can open to confirm the record
    public string manifest;  // exactly what was registered: keep it with the player's profile
    public string hash;      // SHA-256 of the manifest (64 hex)
    public string txHash;    // BlockDAG transaction
    public string txUrl;     // transaction in the public explorer
}

/// <summary>Answer of a free verification.</summary>
[Serializable]
public class DagSealVerification
{
    public string verdict;   // "authentic", "expired", "revoked", "blocked" or "not_found"
    public string code;
    public string link;
    public string txUrl;
}

/// <summary>Engine-independent helpers (also usable outside Unity).</summary>
public static class DagSealCore
{
    public static string Sha256Hex(byte[] data)
    {
        using (var sha = SHA256.Create())
        {
            var h = sha.ComputeHash(data);
            var sb = new StringBuilder(64);
            foreach (var b in h) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }

    public static string Sha256File(string path) => Sha256Hex(File.ReadAllBytes(path));

    /// <summary>"ds-b3851bb0db8aa2ff" → "DS-B385-1BB0-DB8A-A2FF"; null if it is not a code.</summary>
    public static string FormatCode(string code)
    {
        if (code == null) return null;
        var c = code.Trim();
        if (c.StartsWith("DS", StringComparison.OrdinalIgnoreCase)) c = c.Substring(2);
        var sb = new StringBuilder();
        foreach (var ch in c) if (Uri.IsHexDigit(ch)) sb.Append(char.ToUpperInvariant(ch));
        if (sb.Length != 16) return null;
        var s = sb.ToString();
        return "DS-" + s.Substring(0, 4) + "-" + s.Substring(4, 4) + "-" + s.Substring(8, 4) + "-" + s.Substring(12, 4);
    }

    public static string JsonString(string s)
    {
        if (s == null) return "null";
        var sb = new StringBuilder("\"");
        foreach (var ch in s)
        {
            switch (ch)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (ch < 0x20) sb.Append("\\u").Append(((int)ch).ToString("x4"));
                    else sb.Append(ch);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    /// <summary>Body of POST /v1/results. scoreJson is any JSON value; use JsonString("1:01.204") for text.</summary>
    public static string ResultBody(string game, string player, string scoreJson, string replaySha256, string mode = null)
    {
        if (string.IsNullOrEmpty(game) || string.IsNullOrEmpty(player)) throw new ArgumentException("DagSeal: game and player are required");
        var sb = new StringBuilder("{\"game\":").Append(JsonString(game)).Append(",\"player\":").Append(JsonString(player));
        if (!string.IsNullOrEmpty(scoreJson)) sb.Append(",\"score\":").Append(scoreJson);
        if (!string.IsNullOrEmpty(replaySha256)) sb.Append(",\"replaySha256\":").Append(JsonString(replaySha256));
        if (!string.IsNullOrEmpty(mode)) sb.Append(",\"mode\":").Append(JsonString(mode));
        return sb.Append('}').ToString();
    }

    /// <summary>Reads one top-level string field from a JSON answer (enough for DagSeal's flat answers).</summary>
    public static string Field(string json, string name)
    {
        if (json == null) return null;
        var key = "\"" + name + "\":";
        var i = json.IndexOf(key, StringComparison.Ordinal);
        if (i < 0) return null;
        i += key.Length;
        while (i < json.Length && json[i] == ' ') i++;
        if (i >= json.Length || json[i] != '"') return null;
        var sb = new StringBuilder();
        for (i++; i < json.Length; i++)
        {
            var ch = json[i];
            if (ch == '"') return sb.ToString();
            if (ch == '\\' && i + 1 < json.Length)
            {
                var n = json[++i];
                if (n == 'n') sb.Append('\n'); else if (n == 't') sb.Append('\t'); else if (n == 'r') sb.Append('\r');
                else if (n == 'u' && i + 4 < json.Length) { sb.Append((char)Convert.ToInt32(json.Substring(i + 1, 4), 16)); i += 4; }
                else sb.Append(n);
            }
            else sb.Append(ch);
        }
        return null;
    }

    public static DagSealResult ParseResult(string json) => new DagSealResult
    {
        code = Field(json, "code"), link = Field(json, "link"), manifest = Field(json, "manifest"),
        hash = Field(json, "hash"), txHash = Field(json, "txHash"), txUrl = Field(json, "txUrl")
    };

    public static DagSealVerification ParseVerification(string json) => new DagSealVerification
    {
        verdict = Field(json, "verdict"), code = Field(json, "code"), link = Field(json, "link"), txUrl = Field(json, "txUrl")
    };

    public static string ErrorText(long status, string body)
    {
        var m = Field(body, "message") ?? Field(body, "error");
        return "DagSeal: " + (m ?? ("HTTP " + status));
    }
}

#if UNITY_5_3_OR_NEWER
/// <summary>Unity coroutines for DagSeal Cloud.</summary>
public static class DagSealClient
{
    /// <summary>Registers a game result. score is shown as text (e.g. "1:01.204"); replayPath may be null.</summary>
    public static IEnumerator RegisterResult(string cloudUrl, string apiKey, string game, string player, string score,
        string replayPath, Action<DagSealResult> onDone, Action<string> onError, string mode = null)
    {
        return RegisterResultJson(cloudUrl, apiKey, game, player, score == null ? null : DagSealCore.JsonString(score), replayPath, onDone, onError, mode);
    }

    /// <summary>Same, with the score as raw JSON (e.g. "{\"time\":61.204,\"laps\":3}").</summary>
    public static IEnumerator RegisterResultJson(string cloudUrl, string apiKey, string game, string player, string scoreJson,
        string replayPath, Action<DagSealResult> onDone, Action<string> onError, string mode = null)
    {
        string body;
        try
        {
            var replayHash = string.IsNullOrEmpty(replayPath) ? null : DagSealCore.Sha256File(replayPath);
            body = DagSealCore.ResultBody(game, player, scoreJson, replayHash, mode);
        }
        catch (Exception e) { onError?.Invoke("DagSeal: " + e.Message); yield break; }

        using (var req = new UnityWebRequest(cloudUrl.TrimEnd('/') + "/v1/results", "POST"))
        {
            req.uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes(body));
            req.downloadHandler = new DownloadHandlerBuffer();
            req.SetRequestHeader("content-type", "application/json");
            req.SetRequestHeader("x-api-key", apiKey);
            yield return req.SendWebRequest();
            var text = req.downloadHandler.text;
            if (req.responseCode == 200 || req.responseCode == 202) onDone?.Invoke(DagSealCore.ParseResult(text));
            else onError?.Invoke(DagSealCore.ErrorText(req.responseCode, text));
        }
    }

    /// <summary>Free check of a DS-… code. No API key needed.</summary>
    public static IEnumerator Verify(string cloudUrl, string code, Action<DagSealVerification> onDone, Action<string> onError)
    {
        var c = DagSealCore.FormatCode(code);
        if (c == null) { onError?.Invoke("DagSeal: not a DS-… code"); yield break; }
        using (var req = UnityWebRequest.Get(cloudUrl.TrimEnd('/') + "/v1/verify?code=" + UnityWebRequest.EscapeURL(c)))
        {
            yield return req.SendWebRequest();
            var text = req.downloadHandler.text;
            if (req.responseCode == 200) onDone?.Invoke(DagSealCore.ParseVerification(text));
            else onError?.Invoke(DagSealCore.ErrorText(req.responseCode, text));
        }
    }
}
#endif
