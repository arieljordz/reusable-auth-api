using FluentValidation;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Common.Validation;

/// <summary>A query that returns one page of a collection.</summary>
public interface IPagedQuery
{
    int Page { get; }

    int PageSize { get; }

    string? Search { get; }
}

public static class PagingRules
{
    public const int SearchMaxLength = 100;

    public static PageRequest ToPageRequest(this IPagedQuery query) => new(query.Page, query.PageSize);

    /// <summary>Validates page, page size and search of any <see cref="IPagedQuery"/>.</summary>
    public static void ValidatePaging<T>(this AbstractValidator<T> validator)
        where T : IPagedQuery
    {
        validator.RuleFor(x => x.Page).GreaterThanOrEqualTo(1).WithMessage("Page must be 1 or greater.");
        validator.RuleFor(x => x.PageSize).InclusiveBetween(1, PageRequest.MaxPageSize)
            .WithMessage($"Page size must be between 1 and {PageRequest.MaxPageSize}.");
        validator.RuleFor(x => x.Search).MaximumLength(SearchMaxLength)
            .WithMessage($"Search must be at most {SearchMaxLength} characters.");
    }
}
