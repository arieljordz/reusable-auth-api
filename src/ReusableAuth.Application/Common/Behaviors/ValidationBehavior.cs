using FluentValidation;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using AppValidationException = ReusableAuth.Application.Common.Exceptions.ValidationException;

namespace ReusableAuth.Application.Common.Behaviors;

/// <summary>
/// Runs every FluentValidation validator registered for the request before the handler.
/// Throws <see cref="AppValidationException"/> with all failures when any validator fails.
/// </summary>
public sealed class ValidationBehavior<TRequest, TResponse>(IEnumerable<IValidator<TRequest>> validators)
    : IPipelineBehavior<TRequest, TResponse>
    where TRequest : IRequest<TResponse>
{
    public async Task<TResponse> Handle(
        TRequest request,
        RequestHandlerDelegate<TResponse> next,
        CancellationToken cancellationToken)
    {
        var validatorList = validators as IValidator<TRequest>[] ?? validators.ToArray();
        if (validatorList.Length == 0)
        {
            return await next();
        }

        var context = new ValidationContext<TRequest>(request);
        var errors = new List<ApiError>();

        foreach (var validator in validatorList)
        {
            var result = await validator.ValidateAsync(context, cancellationToken);
            errors.AddRange(result.Errors
                .Where(failure => failure is not null)
                .Select(failure => new ApiError(FieldName.ToCamelCase(failure.PropertyName), failure.ErrorMessage)));
        }

        if (errors.Count > 0)
        {
            throw new AppValidationException(errors);
        }

        return await next();
    }
}
