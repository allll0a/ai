using REA.Independent.Windows;
using Xunit;

namespace REA.Independent.Windows.Tests;

public class ResourceConfigurationSelectorTests
{
    private static ResourceValueInfo Candidate(string configuration, string value) =>
        new(0x7f010001, "string", "title", 0x03, value, Configuration: configuration);

    [Fact]
    public void PrefersExactLocaleAndOrientationOverDefaultFallback()
    {
        var candidates = new[]
        {
            Candidate("default", "default"),
            Candidate("en-rUS, port", "localized-portrait"),
            Candidate("en-rUS, land", "localized-landscape"),
            Candidate("fr-rFR", "french")
        };

        var result = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest("en-US", "portrait"));

        Assert.Null(result.Warning);
        Assert.Equal("localized-portrait", result.Selected!.Value);
        Assert.Equal(2, result.MatchingCandidates.Count);
    }

    [Fact]
    public void PrefersExactLocaleRegionOverLanguageOnlyFallback()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("en", "language-only"), Candidate("en-rUS", "region-exact"), Candidate("default", "base")],
            new ResourceConfigurationRequest(Locale: "en-US"));

        Assert.Null(result.Warning);
        Assert.Equal("region-exact", result.Selected!.Value);
    }

    [Fact]
    public void UsesHighestCompatibleSdkAndRejectsFutureSdk()
    {
        var candidates = new[]
        {
            Candidate("default", "base"),
            Candidate("sdk=29", "android-10"),
            Candidate("sdk=35", "future")
        };

        var result = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(SdkVersion: 33));

        Assert.Null(result.Warning);
        Assert.Equal("android-10", result.Selected!.Value);
        Assert.Equal(2, result.MatchingCandidates.Count);
    }

    [Fact]
    public void RefusesToGuessWhenUnsupportedQualifierIsPresent()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("default", "base"), Candidate("script=Latn", "scripted")],
            new ResourceConfigurationRequest());

        Assert.Null(result.Selected);
        Assert.Contains("script=Latn", result.Warning);
    }

    [Fact]
    public void RejectsCandidatesFromDifferentResourceIds()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("default", "one"), Candidate("default", "two") with { ResourceId = 0x7f010002 }],
            new ResourceConfigurationRequest());

        Assert.Null(result.Selected);
        Assert.Contains("same resource ID", result.Warning);
    }

    [Fact]
    public void PrefersLargestCompatibleDpScreenConfiguration()
    {
        var candidates = new[]
        {
            Candidate("default", "base"),
            Candidate("sw320dp", "compact"),
            Candidate("sw600dp", "tablet"),
            Candidate("sw720dp", "large-tablet"),
            Candidate("w700dp, h900dp", "bounded")
        };

        var result = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(SmallestWidthDp: 650, ScreenWidthDp: 800, ScreenHeightDp: 1000));

        Assert.Null(result.Warning);
        Assert.Equal("tablet", result.Selected!.Value);
        Assert.Equal(4, result.MatchingCandidates.Count);
    }

    [Fact]
    public void PrefersCombinedWidthAndHeightOverSingleExactWidth()
    {
        var candidates = new[]
        {
            Candidate("default", "base"),
            Candidate("w720dp", "width-only-exact"),
            Candidate("w700dp, h1200dp", "combined"),
            Candidate("w710dp, h1250dp", "combined-closer")
        };

        var result = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(ScreenWidthDp: 720, ScreenHeightDp: 1280));

        Assert.Null(result.Warning);
        Assert.Equal("combined-closer", result.Selected!.Value);
    }

    [Fact]
    public void PrefersAnyDpiOverScalableDensityBuckets()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("density=480dpi", "xxxhdpi"), Candidate("anydpi", "vector")],
            new ResourceConfigurationRequest(DensityDpi: 480));

        Assert.Null(result.Warning);
        Assert.Equal("vector", result.Selected!.Value);
    }

    [Fact]
    public void HigherPrecedenceLocaleMatchWinsBeforeAnyDpi()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("default", "base"), Candidate("en-rUS, density=480dpi", "localized"),
             Candidate("anydpi", "generic-vector")],
            new ResourceConfigurationRequest(Locale: "en-US", DensityDpi: 480));

        Assert.Null(result.Warning);
        Assert.Equal("localized", result.Selected!.Value);
    }

    [Fact]
    public void AnyDpiWinsWithinTheBestLocaleAndOrientationMatch()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("en-rUS, port, density=480dpi", "localized-bitmap"),
             Candidate("en-rUS, port, anydpi", "localized-vector"),
             Candidate("en-rUS, land, anydpi", "wrong-orientation")],
            new ResourceConfigurationRequest(Locale: "en-US", Orientation: "portrait", DensityDpi: 480));

        Assert.Null(result.Warning);
        Assert.Equal("localized-vector", result.Selected!.Value);
    }

    [Fact]
    public void UsesAndroidDensityScalingBiasForNearbyBuckets()
    {
        var candidates = new[]
        {
            Candidate("density=240dpi", "hdpi"),
            Candidate("density=480dpi", "xxhdpi")
        };

        var upscaleFavored = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(DensityDpi: 280));
        var downscaleFavored = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(DensityDpi: 320));

        Assert.Equal("hdpi", upscaleFavored.Selected!.Value);
        Assert.Equal("xxhdpi", downscaleFavored.Selected!.Value);
    }

    [Fact]
    public void TreatsUnqualifiedDensityAsMdpIAndRanksNodpiWithoutScaling()
    {
        var candidates = new[]
        {
            Candidate("default", "unqualified"),
            Candidate("nodpi", "not-scaled"),
            Candidate("density=240dpi", "hdpi")
        };

        var result = ResourceConfigurationSelector.SelectBest(candidates,
            new ResourceConfigurationRequest(DensityDpi: 240));

        Assert.Null(result.Warning);
        Assert.Equal("hdpi", result.Selected!.Value);
    }

    [Fact]
    public void RanksNodpiAgainstTheDefaultDensity()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("default", "base"), Candidate("nodpi", "raw")],
            new ResourceConfigurationRequest(DensityDpi: 320));

        Assert.Equal("raw", result.Selected!.Value);
    }

    [Fact]
    public void RequiresRequestedDpDimensionsForQualifiedCandidates()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("default", "base"), Candidate("sw600dp", "tablet")],
            new ResourceConfigurationRequest());

        Assert.Equal("base", result.Selected!.Value);
        Assert.Single(result.MatchingCandidates);
    }
    [Fact]
    public void MatchesRequestedUiModeWithoutFallingBackToOtherDeviceModes()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("car", "car-ui"), Candidate("watch", "watch-ui"), Candidate("default", "base")],
            new ResourceConfigurationRequest(UiMode: "car"));

        Assert.Null(result.Warning);
        Assert.Equal("car-ui", result.Selected!.Value);
        Assert.Equal(2, result.MatchingCandidates.Count);
    }

    [Fact]
    public void MatchesRoundScreenQualifier()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("round", "round-display"), Candidate("notround", "square-display"),
             Candidate("default", "base")],
            new ResourceConfigurationRequest(RoundScreen: true));

        Assert.Null(result.Warning);
        Assert.Equal("round-display", result.Selected!.Value);
        Assert.Equal(2, result.MatchingCandidates.Count);
    }

    [Fact]
    public void KeepsUiModeAndRoundScreenAheadOfDensitySelection()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("car, round, density=480dpi", "car-round-bitmap"),
             Candidate("car, round, anydpi", "car-round-vector"),
             Candidate("watch, round, anydpi", "watch-vector")],
            new ResourceConfigurationRequest(UiMode: "car", RoundScreen: true, DensityDpi: 480));

        Assert.Null(result.Warning);
        Assert.Equal("car-round-vector", result.Selected!.Value);
    }

    [Fact]
    public void MatchesWideColorGamutAndHdrQualifiers()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("widecg, highdr", "wide-hdr"),
             Candidate("nowidecg, lowdr", "standard-sdr"),
             Candidate("widecg, lowdr", "wide-sdr"),
             Candidate("default", "base")],
            new ResourceConfigurationRequest(WideColorGamut: true, HighDynamicRange: true));

        Assert.Null(result.Warning);
        Assert.Equal("wide-hdr", result.Selected!.Value);
        Assert.Equal(2, result.MatchingCandidates.Count);
    }

    [Fact]
    public void DoesNotLetColorModeOverrideHigherPriorityRoundQualifier()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("round, nowidecg, lowdr", "round-sdr"),
             Candidate("notround, widecg, highdr", "square-hdr")],
            new ResourceConfigurationRequest(RoundScreen: true, WideColorGamut: true, HighDynamicRange: true));

        Assert.Null(result.Warning);
        Assert.Equal("round-sdr", result.Selected!.Value);
    }

    [Fact]
    public void MatchesMobileCountryAndNetworkCodesBeforeLowerPriorityQualifiers()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("mcc=310, mnc=260, en-rUS", "carrier-localized"),
             Candidate("en-rUS, night", "language-night"),
             Candidate("default", "base")],
            new ResourceConfigurationRequest(Locale: "en-US", NightMode: true,
                MobileCountryCode: 310, MobileNetworkCode: 260));

        Assert.Null(result.Warning);
        Assert.Equal("carrier-localized", result.Selected!.Value);
    }

    [Fact]
    public void RejectsDifferentMobileCountryOrNetworkCode()
    {
        var result = ResourceConfigurationSelector.SelectBest(
            [Candidate("mcc=310, mnc=260", "other-carrier"), Candidate("default", "base")],
            new ResourceConfigurationRequest(MobileCountryCode: 311, MobileNetworkCode: 480));

        Assert.Null(result.Warning);
        Assert.Equal("base", result.Selected!.Value);
        Assert.Single(result.MatchingCandidates);
    }

}
