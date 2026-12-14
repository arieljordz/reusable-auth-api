using Mapster;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Clients.DTOs;

namespace ReusableAuth.Application.Features.Clients.Queries;

/// <summary>Clients ordered by client id; <paramref name="Search"/> matches the start of the client id or display name.</summary>
public sealed record ListClientsQuery(string? Search = null, int Page = 1, int PageSize = PageRequest.DefaultPageSize)
    : IQuery<PagedResult<ClientDto>>, IPagedQuery;

public sealed record GetClientQuery(string ClientId) : IQuery<ClientDto>;

internal sealed class ListClientsQueryHandler(IClientService clients, TypeAdapterConfig mapping)
    : IQueryHandler<ListClientsQuery, PagedResult<ClientDto>>
{
    public async Task<PagedResult<ClientDto>> Handle(ListClientsQuery request, CancellationToken cancellationToken)
    {
        var page = await clients.ListAsync(request.Search?.Trim(), request.ToPageRequest(), cancellationToken);
        return page.Map(client => client.Adapt<ClientDto>(mapping));
    }
}

internal sealed class GetClientQueryHandler(IClientService clients, TypeAdapterConfig mapping)
    : IQueryHandler<GetClientQuery, ClientDto>
{
    public async Task<ClientDto> Handle(GetClientQuery request, CancellationToken cancellationToken)
    {
        var client = await clients.FindAsync(request.ClientId, cancellationToken)
            ?? throw new NotFoundException(ClientMessages.NotFound);
        return client.Adapt<ClientDto>(mapping);
    }
}
