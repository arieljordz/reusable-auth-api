using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Options;
using ReusableAuth.Infrastructure.Email;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Persistence;
using ReusableAuth.Infrastructure.Persistence.Context;
using ReusableAuth.Infrastructure.Persistence.Interceptors;
using ReusableAuth.Infrastructure.Repositories;
using ReusableAuth.Infrastructure.Security;
using ReusableAuth.Infrastructure.Services;

namespace ReusableAuth.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);

        services.AddPersistence();
        services.AddAccountServices();
        services.AddEmail();
        services.AddIdentityServices();
        services.AddOpenIddictServices();
        services.AddAuthorizationServices();
        services.AddAuditing();
        services.AddHealthChecks().AddCheck<DatabaseHealthCheck>(
            DatabaseHealthCheck.Name, tags: [DatabaseHealthCheck.ReadinessTag], timeout: TimeSpan.FromSeconds(5));

        return services;
    }

    private static IServiceCollection AddPersistence(this IServiceCollection services)
    {
        services.AddOptions<DatabaseOptions>()
            .BindConfiguration(DatabaseOptions.SectionName)
            .Configure<IConfiguration>((options, configuration) =>
                options.ConnectionString = configuration.GetConnectionString(DatabaseOptions.ConnectionStringName) ?? string.Empty)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddSingleton<AuditableEntityInterceptor>();

        services.AddDbContext<ApplicationDbContext>((serviceProvider, options) =>
        {
            var database = serviceProvider.GetRequiredService<IOptions<DatabaseOptions>>().Value;
            var environment = serviceProvider.GetRequiredService<IHostEnvironment>();

            options.UseSqlServer(database.ConnectionString, sql =>
            {
                sql.MigrationsAssembly(typeof(ApplicationDbContext).Assembly.FullName);
                sql.CommandTimeout(database.CommandTimeoutSeconds);
                if (database.MaxRetryCount > 0)
                {
                    sql.EnableRetryOnFailure(database.MaxRetryCount);
                }
            });

            options.AddInterceptors(serviceProvider.GetRequiredService<AuditableEntityInterceptor>());

            if (environment.IsDevelopment())
            {
                options.EnableDetailedErrors();
                options.EnableSensitiveDataLogging(database.EnableSensitiveDataLogging);
            }
        });

        services.AddScoped<ISessionRepository, SessionRepository>();

        return services;
    }

    /// <summary>The audit trail: recording, querying, and the maintenance job that also applies its retention.</summary>
    private static IServiceCollection AddAuditing(this IServiceCollection services)
    {
        services.AddScoped<IAuditLog, AuditLogWriter>();
        services.AddScoped<IAuditLogReader, AuditLogReader>();

        services.AddOptions<MaintenanceOptions>()
            .BindConfiguration(MaintenanceOptions.SectionName)
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.AddScoped<MaintenanceRunner>();
        services.AddHostedService<MaintenanceService>();

        return services;
    }

    /// <summary>Roles, permissions, client applications, and creating the first SuperAdmin.</summary>
    private static IServiceCollection AddAuthorizationServices(this IServiceCollection services)
    {
        services.AddScoped<IRoleService, RoleService>();
        services.AddScoped<IPermissionRepository, PermissionRepository>();
        services.AddScoped<IPermissionService, PermissionService>();
        services.AddMemoryCache();
        services.AddScoped<ClientDirectory>();
        services.AddScoped<IClientDirectory>(provider => provider.GetRequiredService<ClientDirectory>());
        services.AddScoped<IClientService, ClientService>();

        services.AddOptions<BootstrapOptions>()
            .BindConfiguration(BootstrapOptions.SectionName)
            .Validate(options => options.IsValid(), "Bootstrap:SuperAdminEmail must be an email address when set.")
            .ValidateOnStart();
        services.AddScoped<SuperAdminBootstrapper>();

        return services;
    }

    private static IServiceCollection AddAccountServices(this IServiceCollection services)
    {
        services.AddOptions<AccountOptions>()
            .BindConfiguration(AccountOptions.SectionName)
            .ValidateDataAnnotations()
            .Validate(
                options => AccountLinkGenerator.IsAllowedUrl(options.EmailVerificationUrl)
                           && AccountLinkGenerator.IsAllowedUrl(options.PasswordResetUrl),
                "Account:EmailVerificationUrl and Account:PasswordResetUrl must be absolute HTTPS URLs without a fragment " +
                "(HTTP is allowed only for localhost).")
            .ValidateOnStart();

        services.AddSingleton<IAccountLinkGenerator, AccountLinkGenerator>();

        services.AddDistributedMemoryCache();
        services.AddSingleton<IActionThrottle, DistributedCacheActionThrottle>();

        return services;
    }

    private static IServiceCollection AddEmail(this IServiceCollection services)
    {
        services.AddOptions<EmailOptions>()
            .BindConfiguration(EmailOptions.SectionName)
            .ValidateDataAnnotations()
            .Validate(
                options => options.Provider != EmailProvider.Smtp || !string.IsNullOrWhiteSpace(options.Smtp.Host),
                "Email:Smtp:Host is required when Email:Provider is Smtp.")
            .Validate(
                options => options.Provider != EmailProvider.PickupDirectory || !string.IsNullOrWhiteSpace(options.PickupDirectory),
                "Email:PickupDirectory is required when Email:Provider is PickupDirectory.")
            .ValidateOnStart();

        services.AddScoped<PickupDirectoryEmailSender>();
        services.AddScoped<SmtpEmailSender>();
        services.AddScoped<IEmailSender>(serviceProvider =>
            serviceProvider.GetRequiredService<IOptions<EmailOptions>>().Value.Provider switch
            {
                EmailProvider.PickupDirectory => serviceProvider.GetRequiredService<PickupDirectoryEmailSender>(),
                _ => serviceProvider.GetRequiredService<SmtpEmailSender>(),
            });

        return services;
    }
}
