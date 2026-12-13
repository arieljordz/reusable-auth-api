using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.IntegrationTests.Infrastructure;

public sealed partial class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _messages = new();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        _messages.Enqueue(message);
        return Task.CompletedTask;
    }

    public IReadOnlyList<EmailMessage> To(string address) =>
        _messages.Where(m => string.Equals(m.To, address, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>Extracts <c>userId</c> and <c>token</c> from the link in the latest email to the address with the subject.</summary>
    public (Guid UserId, string Token) LatestLink(string address, string subjectContains)
    {
        var message = To(address).Last(m => m.Subject.Contains(subjectContains, StringComparison.OrdinalIgnoreCase));
        var link = new Uri(LinkPattern().Match(message.TextBody).Value);
        var query = QueryHelpers.ParseQuery(link.Query);
        return (Guid.Parse(query["userId"]!), query["token"]!);
    }

    [GeneratedRegex(@"https://\S+")]
    private static partial Regex LinkPattern();
}
