using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>A request dispatched through <see cref="ISender"/> that produces <typeparamref name="TResponse"/>.</summary>
public interface IRequest<TResponse>;

/// <summary>A request that changes state.</summary>
public interface ICommand<TResponse> : IRequest<TResponse>;

/// <summary>A state-changing request with no result.</summary>
public interface ICommand : ICommand<Unit>;

/// <summary>A request that reads state and must not change it.</summary>
public interface IQuery<TResponse> : IRequest<TResponse>;
