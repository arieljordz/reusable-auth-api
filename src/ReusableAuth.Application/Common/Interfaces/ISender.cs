namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>Dispatches commands and queries to their handler through the pipeline behaviors.</summary>
public interface ISender
{
    Task<TResponse> Send<TResponse>(IRequest<TResponse> request, CancellationToken cancellationToken = default);
}
