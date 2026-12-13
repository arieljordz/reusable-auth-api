using System.ComponentModel.DataAnnotations;

namespace ReusableAuth.Infrastructure.Email;

public enum EmailProvider
{
    /// <summary>Writes each email as an .eml file to <see cref="EmailOptions.PickupDirectory"/>. Development only.</summary>
    PickupDirectory = 1,

    /// <summary>Sends through an SMTP server.</summary>
    Smtp = 2,
}

public enum SmtpSecurity
{
    StartTls = 1,
    SslOnConnect = 2,

    /// <summary>No encryption. Only for a local relay or a development mail catcher.</summary>
    None = 3,
}

/// <summary>Email delivery settings, bound from the "Email" section. Put SMTP credentials in secrets, never in appsettings.</summary>
public sealed class EmailOptions
{
    public const string SectionName = "Email";

    public EmailProvider Provider { get; set; } = EmailProvider.Smtp;

    [Required, EmailAddress]
    public string FromAddress { get; set; } = string.Empty;

    public string FromName { get; set; } = "ReusableAuth";

    /// <summary>Folder for <see cref="EmailProvider.PickupDirectory"/>, relative to the content root.</summary>
    public string PickupDirectory { get; set; } = "App_Data/emails";

    public SmtpSettings Smtp { get; set; } = new();

    public sealed class SmtpSettings
    {
        public string Host { get; set; } = string.Empty;

        [Range(1, 65535)]
        public int Port { get; set; } = 587;

        public SmtpSecurity Security { get; set; } = SmtpSecurity.StartTls;

        public string? Username { get; set; }

        public string? Password { get; set; }
    }
}
