using System.Globalization;

namespace REA.Independent.Windows;

/// <summary>
/// Conservative selector for the qualifier dimensions currently understood by this tool.
/// It deliberately refuses to rank a candidate set containing qualifiers it cannot compare.
/// </summary>
public sealed record ResourceConfigurationRequest(
    string? Locale = null,
    string? Orientation = null,
    bool? NightMode = null,
    int? SdkVersion = null,
    int? SmallestWidthDp = null,
    int? ScreenWidthDp = null,
    int? ScreenHeightDp = null,
    int? DensityDpi = null,
    string? LayoutDirection = null,
    string? ScreenSize = null,
    bool? LongScreen = null,
    string? UiMode = null,
    bool? RoundScreen = null,
    bool? WideColorGamut = null,
    bool? HighDynamicRange = null,
    int? MobileCountryCode = null,
    int? MobileNetworkCode = null);

public sealed record ResourceConfigurationSelection(
    ResourceValueInfo? Selected,
    IReadOnlyList<ResourceValueInfo> MatchingCandidates,
    string? Warning);

public static class ResourceConfigurationSelector
{
    public static ResourceConfigurationSelection SelectBest(
        IEnumerable<ResourceValueInfo> candidates,
        ResourceConfigurationRequest request)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        ArgumentNullException.ThrowIfNull(request);

        var values = candidates.ToArray();
        if (values.Length == 0)
            return new(null, [], "No resource candidates were supplied.");

        if (values.Select(x => x.ResourceId).Distinct().Count() != 1)
            return new(null, [], "Candidates must belong to the same resource ID.");

        var parsed = values.Select(value => (Value: value, Config: Parse(value.Configuration))).ToArray();
        var unsupported = parsed.SelectMany(x => x.Config.Unsupported).Distinct(StringComparer.Ordinal).ToArray();
        if (unsupported.Length > 0)
            return new(null, [], "Selection was not attempted because these qualifiers are not ranked yet: " +
                string.Join(", ", unsupported));

        var requestedLocale = NormalizeLocale(request.Locale);
        var requestedOrientation = NormalizeOrientation(request.Orientation);
        var requestedLayoutDirection = NormalizeLayoutDirection(request.LayoutDirection);
        var requestedScreenSize = NormalizeScreenSize(request.ScreenSize);
        var requestedUiMode = NormalizeUiMode(request.UiMode);
        var matches = new List<(ResourceValueInfo Value, ParsedConfiguration Config)>();

        foreach (var item in parsed)
        {
            var config = item.Config;
            if (config.MobileCountryCode.HasValue && config.MobileCountryCode != request.MobileCountryCode) continue;
            if (config.MobileNetworkCode.HasValue && config.MobileNetworkCode != request.MobileNetworkCode) continue;
            if (config.Locale is not null)
            {
                if (requestedLocale is null) continue;
                var requestedParts = requestedLocale.Split('-', 2, StringSplitOptions.None);
                string candidateLanguage = config.Locale.Length >= 2 ? config.Locale[..2] : config.Locale;
                int candidateRegionMarker = config.Locale.IndexOf("-r", StringComparison.Ordinal);
                string? candidateRegion = candidateRegionMarker == 2 ? config.Locale[(candidateRegionMarker + 2)..] : null;
                if (!string.Equals(candidateLanguage, requestedParts[0], StringComparison.OrdinalIgnoreCase))
                    continue;
                if (candidateRegion is not null &&
                    (requestedParts.Length < 2 || !string.Equals(candidateRegion, requestedParts[1], StringComparison.OrdinalIgnoreCase)))
                    continue;
            }
            if (config.LayoutDirection is not null &&
                !string.Equals(config.LayoutDirection, requestedLayoutDirection, StringComparison.Ordinal))
                continue;
            if (config.ScreenSize is not null &&
                (requestedScreenSize is null || ScreenSizeRank(config.ScreenSize) > ScreenSizeRank(requestedScreenSize)))
                continue;
            if (config.LongScreen.HasValue &&
                (!request.LongScreen.HasValue || config.LongScreen.Value != request.LongScreen.Value))
                continue;
            if (config.RoundScreen.HasValue &&
                (!request.RoundScreen.HasValue || config.RoundScreen.Value != request.RoundScreen.Value))
                continue;
            if (config.WideColorGamut.HasValue &&
                (!request.WideColorGamut.HasValue || config.WideColorGamut.Value != request.WideColorGamut.Value))
                continue;
            if (config.HighDynamicRange.HasValue &&
                (!request.HighDynamicRange.HasValue || config.HighDynamicRange.Value != request.HighDynamicRange.Value))
                continue;
            if (config.Orientation is not null &&
                !string.Equals(config.Orientation, requestedOrientation, StringComparison.Ordinal))
                continue;
            if (config.UiMode is not null &&
                !string.Equals(config.UiMode, requestedUiMode, StringComparison.Ordinal))
                continue;
            if (config.NightMode.HasValue &&
                (!request.NightMode.HasValue || config.NightMode.Value != request.NightMode.Value))
                continue;
            if (config.SmallestWidthDp.HasValue &&
                (!request.SmallestWidthDp.HasValue || config.SmallestWidthDp.Value > request.SmallestWidthDp.Value))
                continue;
            if (config.ScreenWidthDp.HasValue &&
                (!request.ScreenWidthDp.HasValue || config.ScreenWidthDp.Value > request.ScreenWidthDp.Value))
                continue;
            if (config.ScreenHeightDp.HasValue &&
                (!request.ScreenHeightDp.HasValue || config.ScreenHeightDp.Value > request.ScreenHeightDp.Value))
                continue;
            if (config.SdkVersion.HasValue &&
                (!request.SdkVersion.HasValue || config.SdkVersion.Value > request.SdkVersion.Value))
                continue;
            matches.Add((item.Value, config));
        }

        if (matches.Count == 0)
            return new(null, [], "No candidate matches the requested supported configuration.");

        // Android evaluates smallest-width before current width/height, then applies
        // density matching to the remaining compatible candidates.
        var ordered = matches
            .OrderByDescending(x => request.MobileCountryCode.HasValue && x.Config.MobileCountryCode.HasValue)
            .ThenByDescending(x => request.MobileNetworkCode.HasValue && x.Config.MobileNetworkCode.HasValue)
            .ThenByDescending(x => requestedLocale is not null && x.Config.Locale is not null)
            .ThenByDescending(x => LocaleSpecificity(x.Config.Locale))
            .ThenByDescending(x => requestedLayoutDirection is not null && x.Config.LayoutDirection is not null)
            .ThenByDescending(x => x.Config.SmallestWidthDp ?? 0)
            .ThenByDescending(x => x.Config.ScreenWidthDp.HasValue || x.Config.ScreenHeightDp.HasValue)
            .ThenByDescending(x => x.Config.ScreenWidthDp.HasValue && x.Config.ScreenHeightDp.HasValue)
            .ThenBy(x => (request.ScreenWidthDp ?? 0) - (x.Config.ScreenWidthDp ?? 0) +
                         (request.ScreenHeightDp ?? 0) - (x.Config.ScreenHeightDp ?? 0))
            .ThenByDescending(x => ScreenSizeRank(x.Config.ScreenSize))
            .ThenByDescending(x => x.Config.LongScreen.HasValue)
            .ThenByDescending(x => request.RoundScreen.HasValue && x.Config.RoundScreen.HasValue)
            .ThenByDescending(x => request.WideColorGamut.HasValue && x.Config.WideColorGamut.HasValue)
            .ThenByDescending(x => request.HighDynamicRange.HasValue && x.Config.HighDynamicRange.HasValue)
            .ThenByDescending(x => requestedOrientation is not null && x.Config.Orientation is not null)
            .ThenByDescending(x => requestedUiMode is not null && x.Config.UiMode is not null)
            .ThenByDescending(x => request.NightMode.HasValue && x.Config.NightMode.HasValue)
            .ThenByDescending(x => x.Config.SdkVersion ?? 0)
            .ToArray();

        // Density is a special case in Android matching: it is considered only
        // after the higher-precedence qualifiers have narrowed the candidate set.
        // In particular, an anydpi drawable must not override a more specific locale,
        // orientation, night-mode, or screen-size match.
        var bestNonDensity = ordered[0].Config;
        var bestPool = ordered.Where(x => SameNonDensityConfiguration(x.Config, bestNonDensity)).ToArray();
        var densityPool = bestPool.Where(x => x.Config.DensityKind == DensityKind.Any).ToArray();
        if (densityPool.Length > 0)
            return new(densityPool[0].Value, ordered.Select(x => x.Value).ToArray(), null);

        int requestedDensity = request.DensityDpi is > 0 ? request.DensityDpi.Value : 160;
        var scalable = bestPool.Where(x => x.Config.DensityKind is DensityKind.Numeric or DensityKind.Default or DensityKind.NoDensity).ToArray();
        if (scalable.Length > 0)
        {
            var best = scalable[0];
            int bestDensity = EffectiveDensity(best.Config);
            foreach (var candidate in scalable.Skip(1))
            {
                int candidateDensity = EffectiveDensity(candidate.Config);
                if (IsBetterDensity(candidateDensity, bestDensity, requestedDensity))
                {
                    best = candidate;
                    bestDensity = candidateDensity;
                }
            }
            return new(best.Value, ordered.Select(x => x.Value).ToArray(), null);
        }

        return new(ordered[0].Value, ordered.Select(x => x.Value).ToArray(), null);
    }

    private static ParsedConfiguration Parse(string configuration)
    {
        if (string.IsNullOrWhiteSpace(configuration) || configuration == "default")
            return new(null, null, null, null, null, null, null, DensityKind.Default, null, null, null, null, null, null, null, null, null, null, []);
        var tokens = configuration.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        string? locale = null, orientation = null, layoutDirection = null, screenSize = null;
        bool? longScreen = null, roundScreen = null, wideColorGamut = null, highDynamicRange = null;
        string? uiMode = null;
        bool? night = null;
        int? mobileCountryCode = null, mobileNetworkCode = null;
        int? sdk = null, smallestWidth = null, screenWidth = null, screenHeight = null, densityDpi = null;
        DensityKind densityKind = DensityKind.Default;
        var unsupported = new List<string>();
        foreach (var token in tokens)
        {
            if (token == "port" || token == "land" || token == "square") orientation = token;
            else if (token is "ldltr" or "ldrtl") layoutDirection = token;
            else if (token is "small" or "normal" or "large" or "xlarge") screenSize = token;
            else if (token == "long") longScreen = true;
            else if (token == "notlong") longScreen = false;
            else if (token == "round") roundScreen = true;
            else if (token == "notround") roundScreen = false;
            else if (token == "widecg") wideColorGamut = true;
            else if (token == "nowidecg") wideColorGamut = false;
            else if (token == "highdr") highDynamicRange = true;
            else if (token == "lowdr") highDynamicRange = false;
            else if (token is "desk" or "car" or "television" or "appliance" or "watch" or "vrheadset") uiMode = token;
            else if (token == "night") night = true;
            else if (token == "notnight") night = false;
            else if (token.StartsWith("mcc=", StringComparison.Ordinal) && int.TryParse(token.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int mcc)) mobileCountryCode = mcc;\n            else if (token.StartsWith("mnc=", StringComparison.Ordinal) && int.TryParse(token.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int mnc)) mobileNetworkCode = mnc;\n            else if (token.StartsWith("mcc=", StringComparison.Ordinal) && int.TryParse(token.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int mcc)) mobileCountryCode = mcc;
            else if (token.StartsWith("mnc=", StringComparison.Ordinal) && int.TryParse(token.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int mnc)) mobileNetworkCode = mnc;
            else if (token.StartsWith("sdk=", StringComparison.Ordinal))
            {
                var version = token[4..].Split('.')[0];
                if (int.TryParse(version, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed)) sdk = parsed;
                else unsupported.Add(token);
            }
            else if (token.StartsWith("sw", StringComparison.Ordinal) && token.EndsWith("dp", StringComparison.Ordinal) &&
                     int.TryParse(token.AsSpan(2, token.Length - 4), NumberStyles.None, CultureInfo.InvariantCulture, out int sw))
                smallestWidth = sw;
            else if (token.StartsWith("w", StringComparison.Ordinal) && token.EndsWith("dp", StringComparison.Ordinal) &&
                     int.TryParse(token.AsSpan(1, token.Length - 3), NumberStyles.None, CultureInfo.InvariantCulture, out int width))
                screenWidth = width;
            else if (token.StartsWith("h", StringComparison.Ordinal) && token.EndsWith("dp", StringComparison.Ordinal) &&
                     int.TryParse(token.AsSpan(1, token.Length - 3), NumberStyles.None, CultureInfo.InvariantCulture, out int height))
                screenHeight = height;
            else if (token == "anydpi") densityKind = DensityKind.Any;
            else if (token == "nodpi") densityKind = DensityKind.NoDensity;
            else if (token.StartsWith("density=", StringComparison.Ordinal))
            {
                var densityText = token[8..].EndsWith("dpi", StringComparison.Ordinal)
                    ? token[8..^3] : token[8..];
                if (int.TryParse(densityText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedDensity) && parsedDensity > 0)
                {
                    densityDpi = parsedDensity;
                    densityKind = DensityKind.Numeric;
                }
                else unsupported.Add(token);
            }
            else if (token == "qualified") { /* Empty known configuration payload: treat as default. */ }
            else if (IsLocale(token)) locale = token;
            else if (token.StartsWith("screen=", StringComparison.Ordinal) ||
                     token.StartsWith("script=", StringComparison.Ordinal) ||
                     token.StartsWith("variant=", StringComparison.Ordinal) ||
                     token is "qualified")
                unsupported.Add(token);
            else
                unsupported.Add(token);
        }
        return new(locale, orientation, night, sdk, smallestWidth, screenWidth, screenHeight,
            densityKind, densityDpi, layoutDirection, screenSize, longScreen, uiMode, roundScreen,
            wideColorGamut, highDynamicRange, mobileCountryCode, mobileNetworkCode, unsupported);
    }

    private static int ScreenSizeRank(string? size) => size switch
    {
        "small" => 1, "normal" => 2, "large" => 3, "xlarge" => 4, _ => 0
    };

    private static int LocaleSpecificity(string? locale) =>
        locale is null ? 0 : locale.Contains("-r", StringComparison.Ordinal) ? 2 : 1;

    private static bool SameNonDensityConfiguration(ParsedConfiguration left, ParsedConfiguration right) =>
        string.Equals(left.Locale, right.Locale, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.Orientation, right.Orientation, StringComparison.Ordinal) &&
        string.Equals(left.LayoutDirection, right.LayoutDirection, StringComparison.Ordinal) &&
        string.Equals(left.ScreenSize, right.ScreenSize, StringComparison.Ordinal) &&
        left.LongScreen == right.LongScreen &&
        string.Equals(left.UiMode, right.UiMode, StringComparison.Ordinal) &&
        left.RoundScreen == right.RoundScreen &&
        left.WideColorGamut == right.WideColorGamut &&
        left.HighDynamicRange == right.HighDynamicRange &&
        left.MobileCountryCode == right.MobileCountryCode &&
        left.MobileNetworkCode == right.MobileNetworkCode &&
        left.NightMode == right.NightMode &&
        left.SdkVersion == right.SdkVersion &&
        left.SmallestWidthDp == right.SmallestWidthDp &&
        left.ScreenWidthDp == right.ScreenWidthDp &&
        left.ScreenHeightDp == right.ScreenHeightDp;

    private static int EffectiveDensity(ParsedConfiguration configuration) =>
        configuration.DensityKind switch
        {
            DensityKind.Default => 160,
            DensityKind.NoDensity => 0xffff,
            _ => configuration.DensityDpi!.Value
        };

    private static bool IsBetterDensity(int candidate, int current, int requested)
    {
        if (candidate == current) return false;
        int high = Math.Max(candidate, current);
        int low = Math.Min(candidate, current);
        bool candidateIsHigh = candidate > current;
        if (requested >= high) return candidateIsHigh;
        if (low >= requested) return !candidateIsHigh;
        // AOSP's density comparator biases toward down-scaling over up-scaling.
        return ((2L * low) - requested) * high <= (long)requested * requested
            ? candidateIsHigh : !candidateIsHigh;
    }

    private static bool IsLocale(string token)
    {
        // Android's legacy directory notation is language ("en") or
        // language-region ("en-rUS"). Parse the marker explicitly.
        if (token.Length == 2)
            return token.All(char.IsAsciiLetter);

        int regionMarker = token.IndexOf("-r", StringComparison.Ordinal);
        return regionMarker == 2 && token.Length == 6 &&
            token[..2].All(char.IsAsciiLetter) && token[4..].All(char.IsAsciiLetter);
    }

    private static string? NormalizeLocale(string? locale)
    {
        if (string.IsNullOrWhiteSpace(locale)) return null;
        var value = locale.Trim().Replace('_', '-');
        var parts = value.Split('-', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts[0].Length != 2 || !parts[0].All(char.IsAsciiLetter)) return null;
        return parts.Length > 1 ? parts[0] + "-" + parts[1].TrimStart('r') : parts[0];
    }

    private static string? NormalizeLayoutDirection(string? direction) => direction?.Trim().ToLowerInvariant() switch
    {
        "ltr" or "ldltr" => "ldltr",
        "rtl" or "ldrtl" => "ldrtl",
        _ => null
    };

    private static string? NormalizeUiMode(string? mode) => mode?.Trim().ToLowerInvariant() switch
    {
        "desk" or "car" or "television" or "appliance" or "watch" or "vrheadset" => mode.Trim().ToLowerInvariant(),
        _ => null
    };

    private static string? NormalizeScreenSize(string? size) => size?.Trim().ToLowerInvariant() switch
    {
        "small" or "normal" or "large" or "xlarge" => size.Trim().ToLowerInvariant(),
        _ => null
    };

    private static string? NormalizeOrientation(string? orientation) =>
        orientation?.Trim().ToLowerInvariant() switch
        {
            "portrait" or "port" => "port",
            "landscape" or "land" => "land",
            "square" => "square",
            _ => null
        };

    private enum DensityKind { Default, Numeric, Any, NoDensity }

    private sealed record ParsedConfiguration(string? Locale, string? Orientation, bool? NightMode,
        int? SdkVersion, int? SmallestWidthDp, int? ScreenWidthDp, int? ScreenHeightDp,
        DensityKind DensityKind, int? DensityDpi, string? LayoutDirection, string? ScreenSize,
        bool? LongScreen, string? UiMode, bool? RoundScreen, bool? WideColorGamut,
        bool? HighDynamicRange, int? MobileCountryCode, int? MobileNetworkCode, IReadOnlyList<string> Unsupported);
}
