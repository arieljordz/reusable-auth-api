using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ReusableAuth.Infrastructure.Identity;

/// <summary>
/// Separate options so email verification tokens can live longer (24h) than password reset tokens (1h),
/// which use the default data protector provider.
/// </summary>
public sealed class EmailVerificationTokenProviderOptions : DataProtectionTokenProviderOptions
{
    public const string ProviderName = "EmailVerification";

    public EmailVerificationTokenProviderOptions()
    {
        Name = ProviderName;
        TokenLifespan = TimeSpan.FromHours(24);
    }
}

public sealed class EmailVerificationTokenProvider<TUser>(
    IDataProtectionProvider dataProtectionProvider,
    IOptions<EmailVerificationTokenProviderOptions> options,
    ILogger<DataProtectorTokenProvider<TUser>> logger)
    : DataProtectorTokenProvider<TUser>(dataProtectionProvider, options, logger)
    where TUser : class;
