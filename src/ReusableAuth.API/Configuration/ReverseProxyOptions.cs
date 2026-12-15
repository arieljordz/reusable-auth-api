using System.ComponentModel.DataAnnotations;
using System.Net;
using Microsoft.Extensions.Options;

namespace ReusableAuth.API.Configuration;

/// <summary>
/// Running behind a TLS-terminating reverse proxy or load balancer, bound from the "ReverseProxy" section. When enabled,
/// the client IP (X-Forwarded-For) and scheme (X-Forwarded-Proto) are taken from the forwarding headers, but only from
/// the listed proxies: a header from anyone else is ignored, so clients cannot spoof their IP or claim HTTPS.
/// </summary>
public sealed class ReverseProxyOptions
{
    public const string SectionName = "ReverseProxy";

    public bool Enabled { get; set; }

    /// <summary>IP addresses of trusted proxies, for example "10.0.0.4".</summary>
    public List<string> KnownProxies { get; set; } = [];

    /// <summary>Networks of trusted proxies in CIDR form, for example "172.16.0.0/12" for a Docker bridge network.</summary>
    public List<string> KnownNetworks { get; set; } = [];

    /// <summary>How many proxies in front of the API to unwind (entries taken from the end of X-Forwarded-For).</summary>
    [Range(1, 10)]
    public int ForwardLimit { get; set; } = 1;

    internal static IEnumerable<string> GetErrors(ReverseProxyOptions options)
    {
        if (!options.Enabled)
        {
            yield break;
        }

        if (options.KnownProxies.Count == 0 && options.KnownNetworks.Count == 0)
        {
            yield return "ReverseProxy:Enabled needs at least one entry in KnownProxies or KnownNetworks.";
        }

        foreach (var proxy in options.KnownProxies.Where(proxy => !IPAddress.TryParse(proxy, out _)))
        {
            yield return $"ReverseProxy:KnownProxies entry '{proxy}' is not an IP address.";
        }

        foreach (var network in options.KnownNetworks.Where(network => !IPNetwork.TryParse(network, out _)))
        {
            yield return $"ReverseProxy:KnownNetworks entry '{network}' is not a network in CIDR form (for example 10.0.0.0/8).";
        }
    }
}

/// <summary>Fails startup with every problem in the "ReverseProxy" section.</summary>
internal sealed class ReverseProxyOptionsValidator : IValidateOptions<ReverseProxyOptions>
{
    public ValidateOptionsResult Validate(string? name, ReverseProxyOptions options)
    {
        var errors = ReverseProxyOptions.GetErrors(options).ToList();
        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}
