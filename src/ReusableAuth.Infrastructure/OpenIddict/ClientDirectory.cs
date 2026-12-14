using OpenIddict.Abstractions;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.Infrastructure.OpenIddict;

internal sealed class ClientDirectory(IOpenIddictApplicationManager applicationManager) : IClientDirectory
{
    public async Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
        await applicationManager.FindByClientIdAsync(clientId, cancellationToken) is not null;
}
