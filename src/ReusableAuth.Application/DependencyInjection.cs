using System.Reflection;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Behaviors;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Messaging;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.Application.Mapping;

namespace ReusableAuth.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        var assembly = typeof(DependencyInjection).Assembly;

        services.AddScoped<ISender, Sender>();
        services.AddRequestHandlers(assembly);

        // Behaviors run in registration order; validation is first so invalid input never reaches a handler.
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(ValidationBehavior<,>));

        services.AddValidatorsFromAssembly(assembly, includeInternalTypes: true);
        services.AddScoped<AccountNotifier>();
        services.AddScoped<AdministrationGuard>();
        services.AddSingleton(MappingConfig.Create(assembly));

        return services;
    }

    /// <summary>Registers every concrete <see cref="IRequestHandler{TRequest,TResponse}"/> in the assembly as scoped.</summary>
    public static IServiceCollection AddRequestHandlers(this IServiceCollection services, Assembly assembly)
    {
        var handlerTypes = assembly.DefinedTypes
            .Where(type => type is { IsClass: true, IsAbstract: false, IsGenericTypeDefinition: false });

        foreach (var implementation in handlerTypes)
        {
            var handlerInterfaces = implementation.ImplementedInterfaces
                .Where(i => i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IRequestHandler<,>));

            foreach (var handlerInterface in handlerInterfaces)
            {
                services.AddScoped(handlerInterface, implementation);
            }
        }

        return services;
    }
}
