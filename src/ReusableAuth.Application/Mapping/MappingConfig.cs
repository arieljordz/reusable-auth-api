using System.Reflection;
using Mapster;

namespace ReusableAuth.Application.Mapping;

/// <summary>
/// Builds the Mapster configuration from every <see cref="IRegister"/> in the given assemblies.
/// Handlers inject <see cref="TypeAdapterConfig"/> and call <c>source.Adapt&lt;TDestination&gt;(config)</c>.
/// </summary>
public static class MappingConfig
{
    public static TypeAdapterConfig Create(params Assembly[] assemblies)
    {
        var config = new TypeAdapterConfig();
        config.Scan(assemblies);
        return config;
    }
}
