using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// Startup checks for <see cref="OpenIddictServerSettings"/>: generated keys only in Development, real certificates
/// everywhere else, and an HTTPS issuer.
/// </summary>
internal sealed class OpenIddictServerSettingsValidator(IHostEnvironment environment) : IValidateOptions<OpenIddictServerSettings>
{
    public ValidateOptionsResult Validate(string? name, OpenIddictServerSettings options)
    {
        var errors = GetErrors(options, environment.IsDevelopment()).ToList();
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    internal static IEnumerable<string> GetErrors(OpenIddictServerSettings options, bool isDevelopment)
    {
        if (options.Issuer is { } issuer
            && (!issuer.IsAbsoluteUri
                || !(issuer.Scheme == Uri.UriSchemeHttps || (issuer.Scheme == Uri.UriSchemeHttp && issuer.IsLoopback))
                || !string.IsNullOrEmpty(issuer.Query)
                || !string.IsNullOrEmpty(issuer.Fragment)))
        {
            yield return "OpenIddict:Server:Issuer must be an absolute HTTPS URL without query or fragment.";
        }

        if (options.KeySource != SigningKeySource.Certificates && !isDevelopment)
        {
            yield return $"OpenIddict:Server:KeySource '{options.KeySource}' is only allowed in Development. " +
                         "Configure SigningCertificates and EncryptionCertificates.";
        }

        if (options.KeySource == SigningKeySource.Certificates)
        {
            if (options.SigningCertificates.Count == 0)
            {
                yield return "OpenIddict:Server:SigningCertificates needs at least one certificate.";
            }

            if (options.EncryptionCertificates.Count == 0)
            {
                yield return "OpenIddict:Server:EncryptionCertificates needs at least one certificate.";
            }

            foreach (var certificate in options.SigningCertificates.Concat(options.EncryptionCertificates))
            {
                if (string.IsNullOrWhiteSpace(certificate.Path) == string.IsNullOrWhiteSpace(certificate.Thumbprint))
                {
                    yield return "Each OpenIddict:Server certificate needs exactly one of Path or Thumbprint.";
                    break;
                }
            }
        }
    }
}
